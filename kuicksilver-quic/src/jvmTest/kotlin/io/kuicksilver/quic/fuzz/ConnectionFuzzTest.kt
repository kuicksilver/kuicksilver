// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.toByteArray
import io.kuicksilver.quic.Bbr
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.Cubic
import io.kuicksilver.quic.DatagramPacketWriter
import io.kuicksilver.quic.DatagramSender
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.IoCapabilities
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.PREFERRED_SOCKET
import io.kuicksilver.quic.PathId
import io.kuicksilver.quic.PathState
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.VersionProfile
import io.kuicksilver.quic.core.recoveryViolationForTest
import io.kuicksilver.quic.core.sizesForTest
import io.kuicksilver.quic.ksl
import io.kuicksilver.quic.wire.ConnectionId
import io.kuicksilver.quic.wire.RetryPacket
import io.kuicksilver.quic.wire.VersionNegotiationPacket
import io.kuicksilver.tls.QuicCrypto
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.TestInfo
import java.io.ByteArrayOutputStream
import kotlin.time.Duration.Companion.milliseconds

/**
 * Stateful connection fuzzer: a client and a server endpoint ([EndpointNet], virtual time) run a program of operations read
 * from the input — frames sealed by one side into packets of any level (raw bytes or structured frames with fuzzed fields),
 * application actions on either side (streams, resets, STOP_SENDING, reads, datagrams, key updates, close), network effects
 * (drop, duplicate, reorder, ECN marks, NAT rebinding), the path itself (a link MTU that turns into a black hole, routers that
 * answer with ICMP Packet Too Big, forged Packet Too Big, ECN bleaching, remarking and CE marking), the addresses (the server's
 * preferred address, a client migrating to a new socket, a stranger's copy of a server datagram), Retry and Version Negotiation
 * (incompatible and compatible, RFC 9368) inside the run, forged ones too, Stateless Resets (valid, retired, unused, random, from
 * the wrong address, too short, a server that lost its state) and time. The sockets' capabilities (DF, ECN marking and reading)
 * come from the input. Frames are injected into the sender's packet builder (`ConnectionCore.testInjectFrames`), so with
 * [connectionTls] they travel under the keys of a real TLS handshake and reach the receiver's frame handlers exactly as a peer's
 * would.
 *
 * After every step both cores must hold: no exception out of a core or endpoint, no crash isolated as
 * [QuicException.ConnectionLost.Internal], a Closed event for every closing connection, the flow-control and stream-state
 * invariants of `StreamManager.invariantViolationForTest`, the recovery bookkeeping, bounded per-connection collections
 * (`ConnectionCore.sizesForTest`), and the path, ECN, address and reset invariants of [ConnectionInvariants]. The input format
 * is [ConnProgram].
 */
@OptIn(ExperimentalKuicksilverApi::class)
class ConnectionFuzzTest {
    @BeforeEach fun nameTheCase(case: TestInfo) = fuzzCase(case)

    /** `connectionNull`: the program over a NullCryptoProvider pair (fast: no TLS, plaintext packets). */
    @FuzzTest(maxDuration = "60s")
    fun connectionNull(data: ByteArray) {
        ConnectionFuzz(data, NullCryptoProvider).run()
    }

    /** `connectionTls`: the program over a pair that completes a real TLS 1.3 handshake through ksl/OpenSSL. */
    @FuzzTest(maxDuration = "60s")
    fun connectionTls(data: ByteArray) {
        ConnectionFuzz(data, ksl).run()
    }
}

/**
 * The input format of [ConnectionFuzzTest], shared with the seed generator.
 *
 * `[flags][setup]?[op]*`. Flags: bit 0 ([LIVE]) — operations start with the first datagram (Initial and Handshake levels are
 * live) instead of after both sides completed the handshake; bit 1 ([SMALL]) — small limits (4 streams, 1 KiB stream and 4 KiB
 * connection windows, 2 connection IDs, 4 queued datagrams), so the limits are reachable; bit 2 ([NO_PMTUD]) — PMTUD off;
 * bit 3 ([DF]) — both sockets set DF (DPLPMTUD runs, RFC 8899); bit 4 ([ECN]) — both sockets mark and read ECN (validation runs,
 * RFC 9000 section 13.4.2); bit 5 ([RETRY]) — the server asks every new client for a Retry; bit 6 ([VN]) — the client offers v1
 * and v2 and starts with v1, the server offers v2 only (a Version Negotiation) or, with [COMPATIBLE], v2 then v1 (a compatible
 * upgrade, RFC 9368 section 2.3); bit 7 ([SETUP]) — a setup byte follows: bit 0 [PREFERRED] (the server offers a preferred
 * address), 1 [COMPATIBLE], 2 [CLIENT_NO_ECN_READ] / 3 [SERVER_NO_ECN_READ] the client's / server's socket reads no ECN,
 * 4 [CLIENT_NO_DF] / 5 [SERVER_NO_DF] the client's / server's socket has no DF, 6 [NO_ICMP_HINTS] no ICMP hints
 * (`QuicConfig.pmtudIcmpHints` off), 7 [BBR] BBR instead of CUBIC. Each bit's trace name is in tools/fuzz/formats/flags.txt.
 *
 * An op byte `o`: kind `o & 7`, side `(o >> 3) & 1` (0: the client acts or sends, so the server receives; 1: the
 * server), argument `o >> 4`:
 * - 0 RAW: `[u16 length][bytes]` written verbatim into the next packet of level `arg & 3` (0 Initial, 1 0-RTT,
 *   2 Handshake, 3 1-RTT); at most [MAX_FRAME] bytes.
 * - 1 FRAME: `[selector][fields]` — a well-formed frame from [FRAME_KINDS] whose fields are [num]s, into level `arg & 3`.
 * - 2 STEP: `arg * 5` ms pass, then one round (timers, delivery, polling); `arg & 8`: the applications read datagrams.
 * - 3 APP: action `arg & 7` on that side — 0 open a stream (`arg & 8`: unidirectional) and write [num] bytes, then
 *   `[fin]`; 1 write [num] bytes to stream `[index]`; 2 read up to [num] bytes from stream `[index]`; 3 reset stream
 *   `[index]` with code [num]; 4 STOP_SENDING on stream `[index]` with code [num]; 5 key update; 6 queue a datagram of
 *   [num] bytes; 7 close with application code [num].
 * - 4 NET: on the datagrams queued towards the other side — `arg & 3`: 0 drop the first, 1 duplicate it, 2 reverse the
 *   queue, 3 mark them ECT(0) (`arg & 4`: CE); `arg & 8`: they come from a new source address (NAT rebinding).
 * - 5 TICK: `arg * 100` ms (15: 3 s) pass, then one round.
 * - 6 BLOCK: `arg & 1` toggles dropping every datagram from that side to the other (`arg & 1 == 0`: one round). A
 *   blocked direction holds one side at an encryption level the other has left, so it still sends CRYPTO there
 *   (Initial or Handshake data past what TLS consumed: the sealed CRYPTO streams, RFC 9001 section 4.1.3).
 * - 7 PATH: `arg` 0 and 15 one round; otherwise one of the E_* operations on the path from that side (the side sends, or for
 *   [E_RESET], [E_PTB] receives): [E_MTU] `[m]` the link MTU becomes 1180 + 4m (255: 65527) — larger datagrams vanish; [E_ICMP]
 *   toggles a router that answers them with a Packet Too Big; [E_PTB] `[variant][mtu num][len]` a forged Packet Too Big to that
 *   side's endpoint (variant 0 quotes its latest datagram, 1 garbage, 2 a stranger's destination, 3 a truncated quote);
 *   [E_ECN_PATH] `[mode]` an [EcnPath] for the direction; [E_RESET] `[variant][size num]` a Stateless Reset to that side (0 the
 *   token of an ID it uses, from the address it uses it with; 1 a retired ID's; 2 an unused ID's; 3 a random token; 4 a valid
 *   token from a stranger; 5 a valid token in 20 bytes; 6 a valid token in a long header; 7 a valid token from a stranger with that
 *   side's own connection ID as destination); [E_CRASH] the server endpoint forgets its connection; [E_MIGRATE] `[variant]` the
 *   client opens a path from a new socket and probes it (0), switches to a validated one (1) or closes one (2), the variant taken
 *   modulo 3, but for a byte of exactly 3: the client's datagrams queued towards the server come from the server's active peer address
 *   to its active local address (the client's NAT maps back to the address the server went to, and a router sends them to that
 *   server address; before 0.3.0's fuzzer review the byte 3 meant 0), and for a byte of exactly 4: toggles losing the server's
 *   datagrams to the client's newest socket's address (one direction to one address broken; before, 4 meant 1); for a byte of
 *   exactly 5 ([MIGRATE_SERVER_ADDRESS]): the client's datagrams reach another of the server's addresses on its one socket, the
 *   first time [EndpointNet.SERVER_LOCAL_A], then by turns [EndpointNet.SERVER_LOCAL_B] and A again (before 0.3.0 final, 5 meant
 *   2); for a byte of
 *   exactly 254 ([MIGRATE_STORM]): a copy of each client datagram queued towards the server, from a fresh address, goes ahead of
 *   it (an off-path observer racing it; before 0.3.0 final, 254 meant 2); [E_STRANGER] the
 *   server's latest datagram reaches the client from an address it never used; [E_PREFERRED_LOSS] toggles losing everything sent
 *   to the preferred address; [E_CAPS] `[variant]` that side's socket (bit 1 on the server: its preferred-address socket) stops ECN marking (bit 0) or DF; on the client a byte of exactly 16 ([CAPS_CLIENT_SOCKET]) reads one more, `[b]`: client socket b shr 1 (modulo the sockets opened, the first one then the migration sockets in order) stops ECN marking (bit 0) or DF; [E_RETRY] `[variant]` a
 *   Retry to the client (0 the server's last one again, 1 a fresh valid one, 2 a bad integrity tag, 3 the client's own DCID as
 *   source, 4 an empty token); [E_VN] `[variant]` a Version Negotiation to the client (0 the server's last one, 1 one that offers
 *   only v2, 2 one that lists the client's version); [E_PTB_INFLIGHT] `[m]` a router's Packet Too Big claiming an MTU of
 *   1228 + 2m for the first datagram queued from that side; [E_PREFERRED_DOWN] the server's preferred-address socket goes down.
 *
 * Never reassign an opcode, a PATH code or a variant: the committed seeds, crash reproducers and campaign corpora are programs in
 * this format, and an input whose operation changes meaning stops testing what it was kept for (a crash reproducer no longer
 * reproduces). A new operation takes a value that no committed input uses (check with the corpus replay before and after).
 *
 * A [num] is one byte `b` < 0xf8 for its own value, else `b - 0xf7` big-endian bytes masked to 62 bits.
 */
internal object ConnProgram {
    const val MAX_FRAME = 1000
    const val MAX_OPS = 400

    /** Flag: operations start with the first datagram. */
    const val LIVE = 1

    /** Flag: small limits. */
    const val SMALL = 2

    /** Flag: PMTUD off. */
    const val NO_PMTUD = 4

    /** Flag: the sockets set DF. */
    const val DF = 8

    /** Flag: the sockets mark and read ECN. */
    const val ECN = 16

    /** Flag: the server sends a Retry. */
    const val RETRY = 32

    /** Flag: version negotiation (the server prefers v2). */
    const val VN = 64

    /** Flag: a setup byte follows the flags ([SETUP_NAMES]). */
    const val SETUP = 128

    /**
     * Every flag by the name its trace gives it ([FuzzTrace]); a flag the decoder reads is listed here (FuzzTraceTest). The
     * trace names only the flags set, so an input without the flags added later keeps its fingerprint.
     */
    val FLAG_NAMES =
        mapOf(
            LIVE to "live",
            SMALL to "small",
            NO_PMTUD to "noPmtud",
            DF to "df",
            ECN to "ecn",
            RETRY to "retry",
            VN to "vn",
            SETUP to "setup",
        )

    const val PREFERRED = 1
    const val COMPATIBLE = 2
    const val CLIENT_NO_ECN_READ = 4
    const val SERVER_NO_ECN_READ = 8
    const val CLIENT_NO_DF = 16
    const val SERVER_NO_DF = 32
    const val NO_ICMP_HINTS = 64
    const val BBR = 128

    /** Every bit of the setup byte by the name its trace gives it ([FuzzTrace]; FuzzTraceTest). */
    val SETUP_NAMES =
        mapOf(
            PREFERRED to "preferred",
            COMPATIBLE to "compatible",
            CLIENT_NO_ECN_READ to "clientNoEcnRead",
            SERVER_NO_ECN_READ to "serverNoEcnRead",
            CLIENT_NO_DF to "clientNoDf",
            SERVER_NO_DF to "serverNoDf",
            NO_ICMP_HINTS to "noIcmpHints",
            BBR to "bbr",
        )

    const val E_MTU = 1
    const val E_ICMP = 2
    const val E_PTB = 3
    const val E_ECN_PATH = 4
    const val E_RESET = 5
    const val E_CRASH = 6
    const val E_MIGRATE = 7
    const val E_STRANGER = 8
    const val E_PREFERRED_LOSS = 9
    const val E_CAPS = 10
    const val E_RETRY = 11
    const val E_VN = 12
    const val E_PTB_INFLIGHT = 13
    const val E_PREFERRED_DOWN = 14

    /** The byte of [E_MIGRATE] that redirects the client's queued datagrams to the server's active path. */
    const val MIGRATE_REDIRECT = 3

    /** The byte of [E_MIGRATE] that toggles losing the server's datagrams to the client's newest socket. */
    const val MIGRATE_DROP_TO_NEW_SOCKET = 4

    /**
     * The byte of [E_MIGRATE] that moves the client's datagrams to another of the server's addresses on its one socket (a wildcard
     * socket with several, [EndpointNet.serverLocal]): from none told to [EndpointNet.SERVER_LOCAL_A], then between it and
     * [EndpointNet.SERVER_LOCAL_B]. A challenge that reaches another address than its path's is answered from there (RFC 9000
     * section 8.2.2). Before 0.3.0 final the byte meant closePath (no committed input's E_MIGRATE had it when it was given this
     * meaning).
     */
    const val MIGRATE_SERVER_ADDRESS = 5

    /**
     * The byte of [E_MIGRATE] for a migration storm: an off-path observer's copy of each of the client's datagrams queued towards the
     * server, from a fresh address each, reaches the server ahead of it (RFC 9000 section 21.1.3.2). Before 0.3.0 final the byte meant
     * closePath (254 modulo 3).
     */
    const val MIGRATE_STORM = 254

    /**
     * The byte of the client's [E_CAPS] that narrows a socket it names in a further byte, the first or a migration socket (0.3.0; no
     * committed input's client [E_CAPS] had this byte or the next one when it was given this meaning).
     */
    const val CAPS_CLIENT_SOCKET = 16

    /** Frame selectors of the FRAME op. */
    val FRAME_KINDS =
        listOf(
            "PADDING",
            "PING",
            "ACK",
            "ACK_ECN",
            "RESET_STREAM",
            "STOP_SENDING",
            "CRYPTO",
            "NEW_TOKEN",
            "STREAM",
            "MAX_DATA",
            "MAX_STREAM_DATA",
            "MAX_STREAMS_BIDI",
            "MAX_STREAMS_UNI",
            "DATA_BLOCKED",
            "STREAM_DATA_BLOCKED",
            "STREAMS_BLOCKED_BIDI",
            "STREAMS_BLOCKED_UNI",
            "NEW_CONNECTION_ID",
            "RETIRE_CONNECTION_ID",
            "PATH_CHALLENGE",
            "PATH_RESPONSE",
            "CONNECTION_CLOSE",
            "CONNECTION_CLOSE_APP",
            "HANDSHAKE_DONE",
            "DATAGRAM",
            "DATAGRAM_LEN",
            "UNKNOWN",
        )

    fun num(v: Long): ByteArray {
        if (v in 0 until 0xf8) return byteArrayOf(v.toByte())
        var n = 1
        while (n < 8 && (v ushr (8 * n)) != 0L) n++
        return ByteArray(n + 1) { if (it == 0) (0xf7 + n).toByte() else (v ushr (8 * (n - it))).toByte() }
    }

    /** Builds programs for the seed corpus; [setup] is written when [flags] has [SETUP]. */
    class Builder(
        flags: Int,
        setup: Int = 0,
    ) {
        private val out =
            ByteArrayOutputStream().also {
                it.write(flags)
                if (flags and SETUP != 0) it.write(setup)
            }

        private fun op(
            kind: Int,
            side: Int,
            arg: Int,
        ) = out.write(kind or (side shl 3) or (arg shl 4))

        fun raw(
            side: Int,
            level: Int,
            bytes: ByteArray,
        ) = apply {
            op(0, side, level)
            out.write(bytes.size ushr 8)
            out.write(bytes.size and 0xff)
            out.write(bytes)
        }

        fun frame(
            side: Int,
            level: Int,
            kind: String,
            vararg fields: Long,
        ) = apply {
            op(1, side, level)
            out.write(FRAME_KINDS.indexOf(kind).also { require(it >= 0) })
            for (f in fields) out.write(num(f))
        }

        /** A FRAME op with selector [index] and its fields as given (STREAM bits, NEW_CONNECTION_ID length and seed bytes). */
        fun frameRaw(
            side: Int,
            level: Int,
            index: Int,
            vararg parts: ByteArray,
        ) = apply {
            op(1, side, level)
            out.write(index)
            for (b in parts) out.write(b)
        }

        fun step(
            ms5: Int = 1,
            readDatagrams: Boolean = false,
        ) = apply { op(2, 0, ms5 or if (readDatagrams) 8 else 0) }

        fun steps(n: Int) = apply { repeat(n) { step() } }

        fun app(
            side: Int,
            action: Int,
            vararg bytes: ByteArray,
            uni: Boolean = false,
        ) = apply {
            op(3, side, action or if (uni) 8 else 0)
            for (b in bytes) out.write(b)
        }

        fun net(
            side: Int,
            arg: Int,
        ) = apply { op(4, side, arg) }

        fun tick(hundredMs: Int) = apply { op(5, 0, hundredMs) }

        /** Toggles dropping the datagrams from [side] to the other side. */
        fun block(side: Int) = apply { op(6, side, 1) }

        /** A PATH operation [e] (one of the E_* constants) with its argument bytes. */
        fun path(
            side: Int,
            e: Int,
            vararg bytes: ByteArray,
        ) = apply {
            require(e in 1..14)
            op(7, side, e)
            for (b in bytes) out.write(b)
        }

        fun build(): ByteArray = out.toByteArray()
    }
}

/** One run of a [ConnProgram] over an [EndpointNet] with [crypto]; [tamper] (negative controls) runs before the checks of every round. */
@OptIn(ExperimentalKuicksilverApi::class)
internal class ConnectionFuzz(
    private val data: ByteArray,
    private val crypto: QuicCrypto,
    private val tamper: ((EndpointNet) -> Unit)? = null,
    /** Told the offset of every PATH operation (kind 7, argument neither 0 nor 15) as it runs ([ConnectionProgramRewriter]). */
    private val pathOpSeen: ((offset: Int) -> Unit)? = null,
    /**
     * Called with the network and a digest of everything on the wire and given to the applications (every datagram either side
     * sent, every stream byte and datagram an application read) once the program and its closing rounds ran: FuzzTraceTest
     * compares runs by what it sees.
     */
    private val observe: ((EndpointNet, String) -> Unit)? = null,
) {
    private val seen = if (observe != null) java.security.MessageDigest.getInstance("SHA-256") else null

    private fun see(
        tag: Int,
        b: ByteArray,
        n: Int = b.size,
    ) {
        val d = seen ?: return
        d.update(tag.toByte())
        d.update(n.toString().toByteArray())
        d.update(b, 0, maxOf(0, minOf(n, b.size)))
    }

    private var p = 0
    private val flags = if (data.isEmpty()) 0 else data[0].toInt() and 0xff
    private var setup = 0

    private fun u8(): Int = if (p < data.size) data[p++].toInt() and 0xff else 0

    private fun num(): Long {
        val b = u8()
        if (b < 0xf8) return b.toLong()
        var v = 0L
        repeat(b - 0xf7) { v = (v shl 8) or u8().toLong() }
        return v and ((1L shl 62) - 1)
    }

    private fun varint(
        o: ByteArrayOutputStream,
        v: Long,
    ) {
        val x = v and ((1L shl 62) - 1)
        when {
            x < 64 -> {
                o.write(x.toInt())
            }

            x < 16384 -> {
                o.write(0x40 or (x ushr 8).toInt())
                o.write(x.toInt() and 0xff)
            }

            x < (1L shl 30) -> {
                for (i in 3 downTo 0) o.write(((x ushr (8 * i)) and 0xff).toInt() or if (i == 3) 0x80 else 0)
            }

            else -> {
                for (i in 7 downTo 0) o.write(((x ushr (8 * i)) and 0xff).toInt() or if (i == 7) 0xc0 else 0)
            }
        }
    }

    private fun pattern(n: Int): ByteArray = ByteArray(n) { (it * 7 + 3).toByte() }

    /** The kind of the frame [frame] built last, for the trace. */
    private var frameKind = ""

    /** A well-formed frame of the selected kind with fuzzed fields. */
    private fun frame(): ByteArray {
        val o = ByteArrayOutputStream()
        val kinds = ConnProgram.FRAME_KINDS
        val kind = kinds[u8() % kinds.size]
        frameKind = kind
        when (kind) {
            "PADDING" -> {
                repeat(minOf(num(), 64L).toInt() + 1) { o.write(0) }
            }

            "PING" -> {
                o.write(0x01)
            }

            "ACK", "ACK_ECN" -> {
                val ecn = kind == "ACK_ECN"
                o.write(if (ecn) 0x03 else 0x02)
                varint(o, num()) // largest acknowledged
                varint(o, num()) // ack delay
                val ranges = minOf(num(), 32L)
                varint(o, ranges)
                varint(o, num()) // first range
                repeat(ranges.toInt()) {
                    varint(o, num()) // gap
                    varint(o, num()) // range length
                }
                if (ecn) repeat(3) { varint(o, num()) }
            }

            "RESET_STREAM" -> {
                o.write(0x04)
                varint(o, num())
                varint(o, num())
                varint(o, num())
            }

            "STOP_SENDING" -> {
                o.write(0x05)
                varint(o, num())
                varint(o, num())
            }

            "CRYPTO" -> {
                o.write(0x06)
                varint(o, num())
                val n = minOf(num(), 600L).toInt()
                varint(o, n.toLong())
                o.write(pattern(n))
            }

            "NEW_TOKEN" -> {
                o.write(0x07)
                val n = minOf(num(), 300L).toInt()
                varint(o, n.toLong())
                o.write(pattern(n))
            }

            "STREAM" -> {
                val bits = u8() and 0x07 // OFF, LEN, FIN
                o.write(0x08 or bits)
                varint(o, num())
                if (bits and 0x04 != 0) varint(o, num())
                val n = minOf(num(), 700L).toInt()
                if (bits and 0x02 != 0) varint(o, n.toLong())
                o.write(pattern(n))
            }

            "MAX_DATA" -> {
                o.write(0x10)
                varint(o, num())
            }

            "MAX_STREAM_DATA" -> {
                o.write(0x11)
                varint(o, num())
                varint(o, num())
            }

            "MAX_STREAMS_BIDI" -> {
                o.write(0x12)
                varint(o, num())
            }

            "MAX_STREAMS_UNI" -> {
                o.write(0x13)
                varint(o, num())
            }

            "DATA_BLOCKED" -> {
                o.write(0x14)
                varint(o, num())
            }

            "STREAM_DATA_BLOCKED" -> {
                o.write(0x15)
                varint(o, num())
                varint(o, num())
            }

            "STREAMS_BLOCKED_BIDI" -> {
                o.write(0x16)
                varint(o, num())
            }

            "STREAMS_BLOCKED_UNI" -> {
                o.write(0x17)
                varint(o, num())
            }

            "NEW_CONNECTION_ID" -> {
                o.write(0x18)
                varint(o, num()) // sequence
                varint(o, num()) // retire prior to
                val len = u8() % 24 // up to 23: lengths above 20 are invalid
                o.write(len)
                val seed = u8()
                repeat(len) { o.write(seed + it * 13) }
                repeat(16) { o.write(seed xor it) }
            }

            "RETIRE_CONNECTION_ID" -> {
                o.write(0x19)
                varint(o, num())
            }

            "PATH_CHALLENGE", "PATH_RESPONSE" -> {
                o.write(if (kind == "PATH_CHALLENGE") 0x1a else 0x1b)
                val seed = u8()
                repeat(8) { o.write(seed + it) }
            }

            "CONNECTION_CLOSE", "CONNECTION_CLOSE_APP" -> {
                val app = kind == "CONNECTION_CLOSE_APP"
                o.write(if (app) 0x1d else 0x1c)
                varint(o, num())
                if (!app) varint(o, num())
                val n = minOf(num(), 200L).toInt()
                varint(o, n.toLong())
                o.write(pattern(n))
            }

            "HANDSHAKE_DONE" -> {
                o.write(0x1e)
            }

            "DATAGRAM" -> {
                o.write(0x30)
                o.write(pattern(minOf(num(), 900L).toInt()))
            }

            "DATAGRAM_LEN" -> {
                o.write(0x31)
                val n = minOf(num(), 900L).toInt()
                varint(o, n.toLong())
                o.write(pattern(n))
            }

            else -> {
                varint(o, num()) // an unknown or reserved type
                o.write(pattern(minOf(num(), 32L).toInt()))
            }
        }
        return o.toByteArray().let { if (it.size > ConnProgram.MAX_FRAME) it.copyOf(ConnProgram.MAX_FRAME) else it }
    }

    private class Side(
        val streams: ArrayList<Long> = ArrayList(),
        val datagrams: ArrayDeque<ByteArray> = ArrayDeque(),
    ) : DatagramSender {
        override fun onTransmit(packet: DatagramPacketWriter) {
            while (true) {
                val d = datagrams.firstOrNull() ?: return
                if (d.size > packet.maxPayload) {
                    datagrams.removeFirst() // never fits: dropped, as an application would
                    continue
                }
                if (!packet.write(d, 0, d.size)) return
                datagrams.removeFirst()
            }
        }

        override fun hasPending(): Boolean = datagrams.isNotEmpty()
    }

    private val small = flags and ConnProgram.SMALL != 0
    private val vn = flags and ConnProgram.VN != 0
    private val compatible get() = vn && setup and ConnProgram.COMPATIBLE != 0

    /** The CUBIC controllers wrapped to check that a larger datagram size never raises the window (RFC 8899 section 3). */
    val violations = ArrayList<String>()

    private fun config(server: Boolean): QuicConfig =
        QuicConfig
            .Builder()
            .apply {
                expert { resetStreamAt = true } // so the fuzzer reaches RESET_STREAM_AT handling too
                if (small) {
                    maxBidiStreams = 4
                    expert { maxUniStreams = 4 }
                    flowControl { initialStreamWindow = 1024 }
                    flowControl { maxStreamWindow = 8192 }
                    flowControl { initialConnectionWindow = 4096 }
                    flowControl { maxConnectionWindow = 16384 }
                    expert { activeConnectionIdLimit = 2 }
                    datagrams { receiveQueue = 4 }
                    flowControl { maxSendBuffer = 65_536 }
                }
                if (flags and ConnProgram.NO_PMTUD != 0) pathMtu { discovery = false }
                if (setup and ConnProgram.NO_ICMP_HINTS != 0) pathMtu { icmpHints = false }
                if (vn) {
                    versions =
                        when {
                            !server -> listOf(VersionProfile.V1, VersionProfile.V2)
                            compatible -> listOf(VersionProfile.V2, VersionProfile.V1)
                            else -> listOf(VersionProfile.V2)
                        }
                }
                congestionController =
                    if (setup and ConnProgram.BBR != 0) {
                        { Bbr() }
                    } else {
                        { MtuCheckedCc(Cubic(), violations) }
                    }
            }.build()

    private fun caps(side: Int): IoCapabilities {
        val noDf = setup and (if (side == 0) ConnProgram.CLIENT_NO_DF else ConnProgram.SERVER_NO_DF) != 0
        val df = flags and ConnProgram.DF != 0 && !noDf
        val ecn = flags and ConnProgram.ECN != 0
        return IoCapabilities(ecnSend = ecn, ecnReceive = ecn, gsoMaxSegments = 1, gro = false, df = df, batch = 1)
    }

    private val sides = arrayOf(Side(), Side())

    /** BLOCK: datagrams from side 0 (client) / 1 (server) to the other are dropped. */
    private val blocked = BooleanArray(2)
    lateinit var net: EndpointNet
        private set
    private lateinit var checks: ConnectionInvariants
    private var rebind = 0

    fun run() {
        if (data.isEmpty()) return
        KslLoader.ensureLoaded()
        p = 1
        fuzzOp { "flags ${ConnProgram.FLAG_NAMES.filterKeys { flags and it != 0 }.values}" }
        if (flags and ConnProgram.SETUP != 0) {
            setup = u8()
            fuzzOp { "setup ${ConnProgram.SETUP_NAMES.filterKeys { setup and it != 0 }.values}" }
        }
        val ecnRead =
            BooleanArray(2) { side ->
                flags and ConnProgram.ECN != 0 &&
                    setup and (if (side == 0) ConnProgram.CLIENT_NO_ECN_READ else ConnProgram.SERVER_NO_ECN_READ) == 0
            }
        val clientQuic = config(server = false)
        val serverQuic = config(server = true)
        checks = ConnectionInvariants(crypto === NullCryptoProvider, serverQuic.versions)
        net =
            EndpointNet(
                clientQuic,
                serverQuic,
                crypto,
                retry = flags and ConnProgram.RETRY != 0,
                preferred = setup and ConnProgram.PREFERRED != 0,
                caps = arrayOf(caps(0), caps(1)),
                ecnRead = ecnRead,
                observer = checks,
            )
        checks.net = net
        QuicReach.begin()
        try {
            net.client.datagramSender = sides[0]
            net.onServerCreated = { it.datagramSender = sides[1] }
            net.filterToServer = { f ->
                see(0, f.bytes)
                !blocked[0]
            }
            net.filterToClient = { f ->
                see(1, f.bytes)
                !blocked[1]
            }
            if (flags and ConnProgram.LIVE == 0) handshake()
            var ops = 0
            while (p < data.size && ops++ < ConnProgram.MAX_OPS) {
                val at = p
                val o = u8()
                // an operation whose branch traces nothing is named by its byte, never by the text of the one before
                if (FuzzTrace.on) op = "untraced operation $o"
                operation(o)
                fuzzOp { "@$at $op ->@$p" }
            }
            repeat(8) {
                net.advance(10.milliseconds)
                step()
            }
            checks.finish()
            observe?.invoke(net, seen?.digest()?.joinToString("") { "%02x".format(it) }.orEmpty())
        } finally {
            QuicReach.end()
            net.close()
        }
    }

    /** CorePair's handshake: rounds 5 ms apart until both sides completed, at most 15 s. */
    private fun handshake() {
        repeat(3000) {
            step()
            if (checks.completed[0] && checks.completed[1]) return
            net.advance(5.milliseconds)
        }
    }

    private fun core(side: Int): ConnectionCore? = net.core(side)

    /** What the operation being run was decoded to, for its trace ([fuzzOp]): set by each kind. */
    private var op = ""

    private inline fun traced(text: () -> String) {
        if (FuzzTrace.on) op = text()
    }

    private fun operation(o: Int) {
        val kind = o and 7
        val side = (o ushr 3) and 1
        val arg = o ushr 4
        when (kind) {
            0 -> {
                val n = minOf((u8() shl 8) or u8(), ConnProgram.MAX_FRAME, data.size - p)
                val bytes = data.copyOfRange(p, p + n)
                p += n
                traced { "RAW ${name(side)} level=${arg and 3} bytes=${bytes.size}:${bytes.contentHashCode()}" }
                inject(side, arg and 3, bytes)
                checks.fakeFrames[side] = true // raw bytes may hold any frame, an ACK of what never arrived among them
            }

            1 -> {
                val f = frame()
                traced { "FRAME ${name(side)} level=${arg and 3} $frameKind bytes=${f.size}:${f.contentHashCode()}" }
                inject(side, arg and 3, f)
                if (f.isNotEmpty() && (f[0].toInt() == 0x02 || f[0].toInt() == 0x03)) checks.fakeFrames[side] = true
            }

            2 -> {
                val ms = arg * 5
                val read = arg and 8 != 0
                traced { "STEP ${ms}ms readDatagrams=$read" }
                net.advance(ms.milliseconds)
                if (read) readDatagrams()
                step()
            }

            3 -> {
                app(side, arg)
            }

            4 -> {
                net(side, arg)
            }

            5 -> {
                val ms = if (arg == 15) 3_000 else arg * 100
                traced { "TICK ${ms}ms" }
                net.advance(ms.milliseconds)
                step()
            }

            6 -> {
                traced { if (arg and 1 != 0) "BLOCK ${name(side)} toggle" else "BLOCK round" }
                if (arg and 1 != 0) blocked[side] = !blocked[side] else step()
            }

            else -> {
                if (arg == 0 || arg == 15) {
                    traced { "ROUND" }
                    step()
                } else {
                    pathOpSeen?.invoke(p - 1)
                    path(side, arg)
                }
            }
        }
    }

    private fun inject(
        side: Int,
        level: Int,
        bytes: ByteArray,
    ) {
        val c = core(side) ?: return
        if (bytes.isEmpty() || c.testInjectFrames.size >= 64) return
        c.testInjectFrames += level to bytes
    }

    /** The stream index byte the application call read last, for the trace (which stream it names depends on the run). */
    private var index = -1

    private fun stream(side: Int): Long? {
        val s = sides[side].streams
        val i = u8()
        index = i
        return if (s.isEmpty()) null else s[i % s.size]
    }

    /** Application calls may refuse with IllegalStateException/IllegalArgumentException (their documented contract). */
    private inline fun api(block: () -> Unit) {
        try {
            block()
        } catch (_: IllegalStateException) {
        } catch (_: IllegalArgumentException) {
        }
    }

    private fun app(
        side: Int,
        arg: Int,
    ) {
        val c = core(side)
        if (c == null) {
            traced { "APP ${name(side)} none (no connection: reads nothing)" }
            return
        }
        when (arg and 7) {
            0 -> {
                val n = minOf(num(), 20_000L).toInt()
                val fin = u8() and 1 != 0
                traced { "APP ${name(side)} open ${if (arg and 8 == 0) "bidi" else "uni"} write=$n fin=$fin" }
                api {
                    val id = c.openStream(bidi = arg and 8 == 0)
                    sides[side].streams += id
                    c.writeStream(id, ByteArray(n) { it.toByte() }, 0, n, fin)
                }
            }

            1 -> {
                val id = stream(side)
                val n = minOf(num(), 20_000L).toInt()
                traced { "APP ${name(side)} write stream#$index $n" }
                if (id != null) api { c.writeStream(id, ByteArray(n) { (it * 3).toByte() }, 0, n, false) }
            }

            2 -> {
                val id = stream(side)
                val n = minOf(num(), 65_536L).toInt()
                traced { "APP ${name(side)} read stream#$index $n" }
                if (id != null) {
                    api {
                        val into = ByteArray(maxOf(n, 1))
                        see(2 + side, into, c.readStream(id, into, 0, n))
                    }
                }
            }

            3 -> {
                val id = stream(side)
                val code = num()
                traced { "APP ${name(side)} reset stream#$index code=$code" }
                if (id != null) api { c.resetStream(id, code) }
            }

            4 -> {
                val id = stream(side)
                val code = num()
                traced { "APP ${name(side)} stopSending stream#$index code=$code" }
                if (id != null) api { c.stopSending(id, code) }
            }

            5 -> {
                traced { "APP ${name(side)} keyUpdate" }
                c.initiateKeyUpdate(net.now)
            }

            6 -> {
                val n = minOf(num(), 1500L).toInt()
                traced { "APP ${name(side)} datagram $n" }
                if (sides[side].datagrams.size < 16) sides[side].datagrams += ByteArray(n) { 0x5a }
            }

            else -> {
                val code = num()
                traced { "APP ${name(side)} close code=$code" }
                api { c.close(code, "fuzz", net.now) }
            }
        }
    }

    private fun net(
        side: Int,
        arg: Int,
    ) {
        val q = if (side == 0) net.toServer else net.toClient
        traced {
            val what = listOf("dropFirst", "duplicateFirst", "reverse", if (arg and 4 != 0) "markCe" else "markEct0")[arg and 3]
            "NET towards ${name(1 - side)} $what rebind=${arg and 8 != 0 && side == 0}"
        }
        when (arg and 3) {
            0 -> {
                q.removeFirstOrNull()
            }

            1 -> {
                q.firstOrNull()?.let { if (q.size < 64) q.addFirst(it) }
            }

            2 -> {
                q.reverse()
            }

            else -> {
                val mark = if (arg and 4 != 0) Ecn.Ce else Ecn.Ect0
                for (i in q.indices) q[i] = Flight(q[i].bytes, q[i].from, q[i].to, mark)
            }
        }
        if (arg and 8 != 0 && side == 0 && net.serverCore != null) {
            rebind++
            val from = InetSocketAddress("10.0.${rebind / 200}.${rebind % 200 + 3}", 40000 + rebind)
            net.aliasClient(from)
            for (i in q.indices) q[i] = Flight(q[i].bytes, from, q[i].to, q[i].ecn)
        }
    }

    // ---- PATH operations ----

    private fun path(
        side: Int,
        e: Int,
    ) {
        when (e) {
            ConnProgram.E_MTU -> {
                val m = u8()
                val mtu = if (m == 255) 65_527 else 1180 + 4 * m
                traced { "PATH ${name(side)} linkMtu $mtu" }
                net.linkMtu[side] = mtu
            }

            ConnProgram.E_ICMP -> {
                traced { "PATH ${name(side)} icmp toggle" }
                net.icmp[side] = !net.icmp[side]
            }

            ConnProgram.E_PTB -> {
                forgedPtb(side)
            }

            ConnProgram.E_ECN_PATH -> {
                val e = EcnPath.entries[u8() % EcnPath.entries.size]
                traced { "PATH ${name(side)} ecnPath $e" }
                net.ecnPath[side] = e
            }

            ConnProgram.E_RESET -> {
                forgedReset(side)
            }

            ConnProgram.E_CRASH -> {
                traced { "PATH ${name(side)} serverLosesState" }
                net.loseServerState()
            }

            ConnProgram.E_MIGRATE -> {
                migrate()
            }

            ConnProgram.E_STRANGER -> {
                traced { "PATH ${name(side)} stranger repeats the server's last datagram" }
                net.lastSent[1]?.let { f -> if (net.toClient.size < 64) net.toClient += Flight(f.bytes, EndpointNet.STRANGER, f.to, f.ecn) }
            }

            ConnProgram.E_PREFERRED_LOSS -> {
                traced { "PATH ${name(side)} preferredUnreachable toggle" }
                net.preferredUnreachable = !net.preferredUnreachable
            }

            ConnProgram.E_CAPS -> {
                val v = u8()
                if (side == 0 && v == ConnProgram.CAPS_CLIENT_SOCKET) {
                    clientSocketCaps()
                    return
                }
                val preferred = side == 1 && v and 2 != 0
                traced {
                    "PATH ${name(
                        side,
                    )} caps ${if (preferred) "preferred socket" else "socket"} ${if (v and 1 != 0) "noEcn" else "noDf"}"
                }
                val had = if (preferred) net.preferredCaps else net.caps[side]
                val caps =
                    if (v and 1 != 0) {
                        IoCapabilities(false, had.ecnReceive, had.gsoMaxSegments, had.gro, had.df, had.batch)
                    } else {
                        IoCapabilities(had.ecnSend, had.ecnReceive, had.gsoMaxSegments, had.gro, false, had.batch)
                    }
                if (preferred) net.preferredCaps = caps else net.caps[side] = caps
                // what the endpoint runtime does when a socket loses a feature (EndpointLoop.followCapabilities)
                val socket = if (preferred) PREFERRED_SOCKET else PathId.Initial
                for (c in net.endpoint(side).connections()) c.updateSocketCapabilities(socket, caps)
            }

            ConnProgram.E_RETRY -> {
                forgedRetry()
            }

            ConnProgram.E_VN -> {
                forgedVn()
            }

            ConnProgram.E_PTB_INFLIGHT -> {
                val m = u8()
                traced { "PATH ${name(side)} ptbInFlight mtu=${1228 + 2 * m}" }
                val q = if (side == 0) net.toServer else net.toClient
                q.firstOrNull()?.let { f -> net.packetTooBig(side, f, 1228 + 2 * m, net.socketOf(side, f)) }
            }

            ConnProgram.E_PREFERRED_DOWN -> {
                traced { "PATH ${name(side)} preferredDown" }
                net.preferredDown()
            }

            else -> {
                traced { "PATH ${name(side)} round (code $e)" }
                step()
            }
        }
    }

    /** A Packet Too Big to [side]'s endpoint that no router sent. */
    private fun forgedPtb(side: Int) {
        val v = u8() % 4
        val mtu = minOf(num(), 70_000L).toInt()
        val len = u8()
        traced { "PATH ${name(side)} forgedPtb variant=$v mtu=$mtu len=$len" }
        val f = net.lastSent[side] ?: return
        when (v) {
            0 -> {
                net.packetTooBig(side, f, mtu, net.socketOf(side, f))
            }

            1 -> {
                net.packetTooBig(
                    side,
                    Flight(ByteArray(f.bytes.size) { (it * 31 + len).toByte() }, f.from, f.to),
                    mtu,
                    net.socketOf(side, f),
                )
            }

            2 -> {
                net.packetTooBig(side, Flight(f.bytes, f.from, EndpointNet.STRANGER), mtu, net.socketOf(side, f))
            }

            else -> {
                net.packetTooBig(side, f, mtu, net.socketOf(side, f), quoteLength = len % 40)
            }
        }
    }

    /** A Stateless Reset to [side] (RFC 9000 section 10.3): which token, from where, in what shape, as the variant says. */
    private fun forgedReset(side: Int) {
        val v = u8() % 8
        val size = (num() % 1300).toInt()
        traced { "PATH ${name(side)} forgedReset variant=$v size=$size" }
        val c = core(side) ?: return
        val (token, from, to) = checks.resetToken(side, c, v) ?: return
        val n =
            when (v) {
                5 -> 20
                else -> maxOf(21, size)
            }
        val b = ByteArray(n) { (it * 41 + size).toByte() }
        b[0] =
            when (v) {
                6 -> (0xc0 or (size and 0x3f)).toByte()
                else -> (0x40 or (size and 0x3f)).toByte()
            }
        if (v == 7 && n >= 1 + c.localCid.length + 16) c.localCid.toByteArray().copyInto(b, 1)
        token.copyInto(b, n - 16)
        val src = if (v == 4 || v == 7) checks.stranger(side) else from
        val q = if (side == 0) net.toClient else net.toServer
        if (q.size < 64) q += Flight(b, src, to)
    }

    /**
     * [ConnProgram.CAPS_CLIENT_SOCKET] `[b]`: the client socket number b shr 1, modulo the sockets opened (the first, then each
     * migration socket in order), stops ECN marking (bit 0) or DF, as the endpoint runtime follows a socket that loses a feature.
     */
    private fun clientSocketCaps() {
        val b = u8()
        traced { "PATH client caps clientSocket#${b shr 1} ${if (b and 1 != 0) "noEcn" else "noDf"}" }
        val sockets = net.clientSocketIds()
        val socket = sockets[(b shr 1) % sockets.size]
        val had = net.capsOf(0, socket)
        val caps =
            if (b and 1 != 0) {
                IoCapabilities(false, had.ecnReceive, had.gsoMaxSegments, had.gro, had.df, had.batch)
            } else {
                IoCapabilities(had.ecnSend, had.ecnReceive, had.gsoMaxSegments, had.gro, false, had.batch)
            }
        net.setClientSocketCaps(socket, caps)
        for (c in net.endpoint(0).connections()) c.updateSocketCapabilities(socket, caps)
        if (socket != PathId.Initial &&
            net.client.paths.all
                .any { it.socket == socket }
        ) {
            QuicReach.hit("migration.socketCapsLost")
        }
    }

    private fun migrate() {
        val c = net.client
        val v = u8()
        traced {
            val what =
                when (v) {
                    ConnProgram.MIGRATE_REDIRECT -> "redirect"
                    ConnProgram.MIGRATE_DROP_TO_NEW_SOCKET -> "dropToNewSocket toggle"
                    ConnProgram.MIGRATE_SERVER_ADDRESS -> "serverAddress"
                    ConnProgram.MIGRATE_STORM -> "storm"
                    else -> listOf("addPath", "switchPath", "closePath")[v % 3]
                }
            "PATH migrate $what"
        }
        if (v == ConnProgram.MIGRATE_REDIRECT) {
            redirect()
            return
        }
        if (v == ConnProgram.MIGRATE_STORM) {
            storm()
            return
        }
        if (v == ConnProgram.MIGRATE_SERVER_ADDRESS) {
            net.serverLocal = if (net.serverLocal == EndpointNet.SERVER_LOCAL_A) EndpointNet.SERVER_LOCAL_B else EndpointNet.SERVER_LOCAL_A
            return
        }
        if (v == ConnProgram.MIGRATE_DROP_TO_NEW_SOCKET) {
            // the server's datagrams to the client's newest socket are lost, or delivered again
            net.newestClientSocketAddress?.let { if (!net.droppedClientAddresses.remove(it)) net.droppedClientAddresses += it }
            return
        }
        when (v % 3) {
            0 -> {
                api {
                    val id = c.addPath(c.remoteAddress, net.now)
                    net.addClientSocket(id)
                    c.setPathCapabilities(id, net.caps[0])
                    c.probePath(id, net.now)
                }
            }

            1 -> {
                c.paths.all.firstOrNull { it !== c.paths.active && it.state == PathState.Validated && !it.preferred }?.let {
                    api { c.switchPath(it.id, net.now) }
                }
            }

            else -> {
                c.paths.all
                    .firstOrNull { it !== c.paths.active && !it.preferred }
                    ?.let { api { c.closePath(it.id) } }
            }
        }
    }

    /** The client's queued datagrams come from the server's active peer address to the server's active local address. */
    private var stormAddresses = 0

    /** [ConnProgram.MIGRATE_STORM]: a copy of each queued client datagram, from a fresh address, goes ahead of it. */
    private fun storm() {
        val q = net.toServer
        val n = minOf(q.size, 16)
        for (i in 0 until n) {
            val f = q[2 * i]
            val k = stormAddresses++
            q.add(
                2 * i,
                Flight(f.bytes, InetSocketAddress("10.66.${(k / 250) % 250}.${k % 250 + 1}", 50000 + k % 1000), f.to, f.ecn),
            )
        }
    }

    private fun redirect() {
        val s = net.serverCore ?: return
        val to = if (s.path.socket == PREFERRED_SOCKET) EndpointNet.PREFERRED else EndpointNet.SERVER
        val from = s.path.remote
        net.aliasClient(from)
        val q = net.toServer
        for (i in q.indices) q[i] = Flight(q[i].bytes, from, to, q[i].ecn)
    }

    private fun forgedRetry() {
        val v = u8() % 5
        traced { "PATH forgedRetry variant=$v" }
        val c = net.client
        val bytes =
            if (v == 0) {
                net.lastRetry ?: return
            } else {
                val scid = if (v == 3) c.remoteCid else ConnectionId(ByteArray(8) { (0x60 + it).toByte() })
                val token = if (v == 4) ByteArray(0) else ByteArray(24) { (it + 1).toByte() }
                val out = PacketBuffer.allocate(256)
                try {
                    val n = RetryPacket.write(out, c.version, c.localCid, scid, token, c.odcid, crypto, 0)
                    out.toByteArray(n).also { if (v == 2) it[it.size - 1] = (it[it.size - 1] + 1).toByte() }
                } finally {
                    out.close()
                }
            }
        checks.forgedRetry(bytes)
        if (net.toClient.size < 64) net.toClient += Flight(bytes, EndpointNet.SERVER, EndpointNet.CLIENT)
    }

    private fun forgedVn() {
        val v = u8() % 3
        traced { "PATH forgedVn variant=$v" }
        val c = net.client
        val bytes =
            if (v == 0) {
                net.lastVn ?: return
            } else {
                val versions = if (v == 1) intArrayOf(VersionProfile.V2.version, 0x1a2a3a4a) else intArrayOf(c.version.version, 0x0a0a0a0a)
                val dcid = PacketBuffer.allocate(20)
                val scid = PacketBuffer.allocate(20)
                val out = PacketBuffer.allocate(256)
                try {
                    val l = c.localCid.toByteArray()
                    val o = c.odcid.toByteArray()
                    dcid.copyFrom(l, 0, 0, l.size)
                    scid.copyFrom(o, 0, 0, o.size)
                    val n = VersionNegotiationPacket.write(out, dcid, 0, l.size, scid, 0, o.size, versions, 0x11, 256)
                    out.toByteArray(n)
                } finally {
                    dcid.close()
                    scid.close()
                    out.close()
                }
            }
        checks.forgedVn(bytes, v)
        if (net.toClient.size < 64) net.toClient += Flight(bytes, EndpointNet.SERVER, EndpointNet.CLIENT)
    }

    private fun readDatagrams() {
        val buf = ByteArray(65_536)
        for (side in 0..1) {
            val c = core(side) ?: continue
            var n = 0
            while (n++ < 64) {
                val k = c.readDatagram(buf, 0)
                if (k < 0) break
                see(4 + side, buf, k) // the application consumes them
            }
        }
    }

    private fun step() {
        for (side in 0..1) {
            val c = core(side) ?: continue
            // injections at a level whose keys are gone (or never came) would block the queue
            while (true) {
                val head = c.testInjectFrames.firstOrNull() ?: break
                if (c.writeKeys[head.first] != null) break
                c.testInjectFrames.removeFirst()
            }
        }
        checks.beginRound()
        net.step()
        for (e in net.serverEvents) if (e is ConnectionEvent.StreamOpened) sides[1].streams += e.id
        for (e in net.clientEvents) if (e is ConnectionEvent.StreamOpened) sides[0].streams += e.id
        tamper?.invoke(net)
        checkInvariants()
        net.clientEvents.clear()
        net.serverEvents.clear()
        for (s in sides) if (s.streams.size > 512) s.streams.subList(0, s.streams.size - 512).clear()
    }

    private val closedSeen = BooleanArray(2)

    private fun checkInvariants() {
        violations.firstOrNull()?.let { throw IllegalStateException(it) }
        for (side in 0..1) {
            val c = core(side) ?: continue
            val events = if (side == 0) net.clientEvents else net.serverEvents
            for (e in events) {
                checks.event(side, c, e)
                if (e !is ConnectionEvent.Closed) continue
                closedSeen[side] = true
                (e.reason as? QuicException.ConnectionLost.Internal)?.let {
                    throw IllegalStateException("${name(side)}: the connection crashed: ${it.message}", it.cause ?: it)
                }
            }
            val gone = side == 1 && net.serverLostState
            if (!gone && (c.state == ConnectionState.Closing || c.state == ConnectionState.Draining || c.state == ConnectionState.Closed)) {
                check(closedSeen[side]) { "${name(side)} reached ${c.state} without a Closed event" }
            }
            c.streams.invariantViolationForTest()?.let { throw IllegalStateException("${name(side)}: $it") }
            c.streams.sendCreditViolationForTest()?.let { throw IllegalStateException("${name(side)}: $it") }
            c.recoveryViolationForTest()?.let { throw IllegalStateException("${name(side)}: $it") }
            val sizes = c.sizesForTest()
            for ((key, value) in sizes) {
                val bound = sizeBound(key, c)
                check(value in 0..bound) { "${name(side)}: $key = $value outside 0..$bound" }
            }
            QuicReach.observe(c)
        }
        checks.round()
    }

    private fun name(side: Int) = if (side == 0) "client" else "server"
}

/**
 * A congestion controller that checks RFC 8899 section 3 around every MTU update of its delegate: "An update to the PLPMTU (or
 * MPS) MUST NOT increase the congestion window measured in bytes".
 */
@OptIn(ExperimentalKuicksilverApi::class)
internal class MtuCheckedCc(
    private val d: io.kuicksilver.quic.CongestionController,
    private val violations: MutableList<String>,
) : io.kuicksilver.quic.CongestionController by d {
    override fun onMtuUpdate(maxDatagramSize: Int) {
        val before = d.cwnd
        d.onMtuUpdate(maxDatagramSize)
        if (d.cwnd > before && violations.size < 4) {
            violations += "an MTU update to $maxDatagramSize raised the congestion window from $before to ${d.cwnd} (RFC 8899 section 3)"
        }
    }
}
