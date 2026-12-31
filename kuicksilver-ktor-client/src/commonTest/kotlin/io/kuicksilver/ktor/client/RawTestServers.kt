// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.BoundDatagramSocket
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.ServerSocket
import io.ktor.network.sockets.aSocket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.LineEnding
import io.ktor.utils.io.close
import io.ktor.utils.io.copyTo
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.readLine
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.ktor.network.bindTcp
import io.kuicksilver.ktor.network.setCloseTimeout
import io.kuicksilver.ktor.network.tlsServer
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.tlsConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import kotlinx.io.readByteArray
import kotlin.time.Duration.Companion.seconds

/** Reads a request head and its Content-Length body; returns the request line ("" at end of stream). */
internal suspend fun readRequest(input: ByteReadChannel): String {
    val line = input.readLine(LineEnding.Lenient) ?: return ""
    var length = 0
    while (true) {
        val h = input.readLine(LineEnding.Lenient) ?: break
        if (h.isEmpty()) break
        if (h.startsWith("Content-Length:", ignoreCase = true)) length = h.substringAfter(':').trim().toInt()
    }
    if (length > 0) input.readByteArray(length)
    return line
}

/** A UDP socket on 127.0.0.1:[port] (0: a free one) with its port. */
internal suspend fun udpOn(
    selector: SelectorManager,
    port: Int,
) = aSocket(selector).udp().bind(InetSocketAddress("127.0.0.1", port)).let { it to (it.localAddress as InetSocketAddress).port }

/** A TCP listener on 127.0.0.1:[port] (0: a free one) with its port. */
internal suspend fun tcpOn(
    selector: SelectorManager,
    port: Int,
) = bindTcp(selector, "127.0.0.1", port).let { it to (it.localAddress as InetSocketAddress).port }

/** How long the server's close of a connection may wait for the client to take what the handler wrote ([tlsWithSilentUdp]). */
private val SERVER_CLOSE_BOUND = 10.seconds

/**
 * A TLS (HTTP/1.1) listener on 127.0.0.1 that runs [handler] once per accepted connection with its index, then closes it
 * in order (what the handler wrote, then close_notify, within [SERVER_CLOSE_BOUND]) before the raw socket;
 * with [silentUdp] the UDP port of the same number is bound too and never answers (QUIC blocked): the UDP side binds a
 * free port and TCP takes that number, or the other way round ([bindOnSamePort]; a free port of one says nothing about its twin). With
 * [listener] (not closed here) it serves on that socket instead of binding one. Connections are accepted once
 * [acceptAfter] completed (they wait in the backlog until then). [block] gets the port.
 */
internal suspend fun tlsH1WithSilentUdp(
    silentUdp: Boolean = true,
    listener: ServerSocket? = null,
    acceptAfter: kotlinx.coroutines.Deferred<Unit>? = null,
    handler: suspend CoroutineScope.(index: Int, input: ByteReadChannel, output: ByteWriteChannel) -> Unit,
    block: suspend (Int) -> Unit,
) = tlsWithSilentUdp(listOf("http/1.1"), silentUdp, listener, acceptAfter, { i, _, input, output -> handler(i, input, output) }, block)

/**
 * [tlsH1WithSilentUdp] with the server's ALPN list [alpn] (its own order of preference picks the protocol, RFC 7301
 * section 3.2): [handler] also gets the protocol the connection negotiated (null without one).
 */
internal suspend fun tlsWithSilentUdp(
    alpn: List<String>,
    silentUdp: Boolean = true,
    listener: ServerSocket? = null,
    acceptAfter: kotlinx.coroutines.Deferred<Unit>? = null,
    handler: suspend CoroutineScope.(index: Int, negotiated: String?, input: ByteReadChannel, output: ByteWriteChannel) -> Unit,
    block: suspend (Int) -> Unit,
) {
    require(listener == null || !silentUdp) { "a given listener comes with its own UDP side" }
    val serverAlpn = alpn
    val tls =
        tlsConfig(TlsRole.Server) {
            identity = ClientFixtures.identity()
            this.alpn = serverAlpn
        }
    val selector = SelectorManager(Dispatchers.IO)
    var udp: BoundDatagramSocket? = null
    val tcp: ServerSocket
    try {
        tcp =
            when {
                listener != null -> {
                    listener
                }

                silentUdp -> {
                    bindOnSamePort(
                        first = { p -> udpOn(selector, p) },
                        releaseFirst = { it.close() },
                        second = { p -> tcpOn(selector, p) },
                        releaseSecond = { it.close() },
                    ).let { (u, t, _) ->
                        udp = u
                        t
                    }
                }

                else -> {
                    bindTcp(selector, "127.0.0.1", 0)
                }
            }
    } catch (e: Throwable) {
        selector.close()
        throw e
    }
    val bound = (tcp.localAddress as InetSocketAddress).port
    try {
        coroutineScope {
            val server =
                launch {
                    acceptAfter?.await()
                    var index = 0
                    while (true) {
                        val raw = tcp.accept()
                        val i = index++
                        launch {
                            runCatching {
                                val s = raw.tlsServer(tls)
                                @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                                s.setCloseTimeout(SERVER_CLOSE_BOUND)
                                try {
                                    handler(i, s.negotiatedAlpn, s.openReadChannel(), s.openWriteChannel(autoFlush = true))
                                } finally {
                                    // the TLS socket's close is graceful and runs on its own: what the handler queued, then
                                    // close_notify, then the raw socket. Closing the raw socket before that is over cut the
                                    // server's writer short (the session failed, the connection was reset), so the client saw
                                    // a reset where the test meant a whole response; its own bound ends it otherwise
                                    s.close()
                                    s.socketContext.join()
                                }
                            }
                            raw.close() // a no-op after the close above; a failed handshake's socket ends here
                        }.invokeOnCompletion { raw.close() } // also one cancelled before it began
                    }
                }
            block(bound)
            server.cancel()
        }
    } finally {
        udp?.close()
        if (listener == null) tcp.close()
        selector.close()
    }
}

/**
 * An HTTP/3 server on 127.0.0.1:[port] (0: a free UDP port) that answers every request 200 "h3" with [headers]; with
 * [earlyData] it accepts 0-RTT. Nothing listens on the TCP port of the same number.
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal suspend fun CoroutineScope.h3Origin(
    headers: List<Pair<String, String>> = emptyList(),
    earlyData: Boolean = false,
    port: Int = 0,
): Http3Endpoint {
    val tls =
        tlsConfig(TlsRole.Server) {
            alpn = listOf(Http3Endpoint.H3)
            identity = ClientFixtures.identity()
        }
    val ep =
        Http3Endpoint.bind(
            InetSocketAddress("127.0.0.1", port),
            QuicEndpointConfig
                .Builder()
                .apply {
                    server = QuicServerConfig.Builder(tls).apply { acceptEarlyData = earlyData }.build()
                }.build(),
        )
    launch {
        runCatching {
            while (true) {
                val conn = ep.accept()
                launch {
                    runCatching {
                        while (true) {
                            val r = conn.acceptRequest()
                            launch {
                                runCatching {
                                    r.body.discardAll()
                                    val w = r.respond(200, Http3Headers(headers))
                                    w.output.writeStringUtf8("h3")
                                    w.finish()
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    return ep
}

private suspend fun ByteReadChannel.discardAll() {
    val b = ByteArray(4096)
    while (readAvailable(b, 0, b.size) >= 0) continue
}

/** Control of a [udpRelay]. */
internal class UdpRelay(
    /** With `tcpTwin`: a TCP listener on 127.0.0.1 at the relay's port number, bound with it and accepting nothing yet. */
    val tcp: ServerSocket?,
) {
    /** While true every datagram is dropped, both ways: QUIC is blocked on the path. */
    @kotlin.concurrent.Volatile var blocked: Boolean = false

    /** How many more datagrams of the server reach the client; the rest are dropped (a handshake that starts, then stalls). */
    @kotlin.concurrent.Volatile var serverDatagramsLeft: Int = Int.MAX_VALUE

    /** Completed by the first datagram from the client dropped while [blocked]. */
    val dropped: kotlinx.coroutines.CompletableDeferred<Unit> = kotlinx.coroutines.CompletableDeferred()

    /**
     * While true, the relay answers the first client Initial the way an msquic server does before its listener accepted the
     * connection ([msquicProvisionalInitial]): an ACK-only Initial from the client's own DCID reaches the client before the
     * server sees the datagram; the server's own answer, from its real SCID, follows. Only the first connection gets it,
     * unless [provisionalForEveryConnection].
     *
     * An msquic server sends the provisional Initial itself, as its packet 0, so the client's acknowledgment of it is one of
     * a packet that server sent. Here the relay forges it in the place of the server, which has sent nothing yet when its
     * first Initial is read: the ACK frames of that connection's client Initials (all for packet 0: the client discards
     * every packet from the server's real SCID, RFC 9000 section 7.2) become PADDING on the way to the server. Passed on,
     * one read before the server's own packet 0 went out is an acknowledgment of a packet never sent, which the server
     * closes the connection for (PROTOCOL_VIOLATION, section 13.1) from its real SCID: a CONNECTION_CLOSE the client must
     * discard, so the attempt ran into the handshake timeout (a loaded host, whose server read the ClientHello and the
     * client's resent one, with that ACK, in one batch; [provisionalAckFirst] forces the order).
     */
    @kotlin.concurrent.Volatile var msquicProvisionalScid: Boolean = false

    /** With [msquicProvisionalScid]: every new connection (a client Initial to a DCID not seen yet) gets a provisional Initial. */
    @kotlin.concurrent.Volatile var provisionalForEveryConnection: Boolean = false

    /**
     * With [msquicProvisionalScid], as msquic really does: only a connection whose ClientHello needs 3 or more datagrams (a
     * resumption with ML-KEM and GREASE ECH: about 2.4 KB, where a full one is about 1.7 KB) gets the provisional Initial
     * (msquic acknowledges after 2 ack-eliciting packets, before it has the whole ClientHello). The relay reads the
     * ClientHello's length from the first Initial (its CRYPTO frame at offset 0, opened with the client's Initial keys)
     * and answers that first datagram; it does not count datagrams, so a resent full ClientHello (a probe timeout on a
     * loaded host) gets none. Every such connection gets one.
     */
    @kotlin.concurrent.Volatile var onlyLargeClientHellos: Boolean = false

    /** While set and not complete, the server's datagrams wait in the relay (the client sees only what the relay forges). */
    @kotlin.concurrent.Volatile var holdServerDatagrams: kotlinx.coroutines.Deferred<Unit>? = null

    /** How many provisional Initials the relay sent ([msquicProvisionalScid]). */
    @kotlin.concurrent.Volatile var provisionalInitialsSent: Int = 0

    /**
     * With [msquicProvisionalScid]: the client datagrams of a connection that got a provisional Initial wait in the relay,
     * from its first Initial on, until the client sends one that acknowledges the provisional Initial; that one reaches the
     * server first, then the others in their order. So the server gets the acknowledgment of the relay's packet 0 before it
     * has sent any packet of its own (a server that read the ClientHello and the acknowledgment in one receive batch, as on
     * a loaded host). Once per relay.
     */
    @kotlin.concurrent.Volatile var provisionalAckFirst: Boolean = false

    /** The first DCIDs (hex) of the connections the relay answered with a provisional Initial. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private val provisionalDcids = kotlin.concurrent.atomics.AtomicReference(emptySet<String>())

    /** Notes that the connection of first DCID [dcid] got a provisional Initial. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    fun addProvisional(dcid: String) {
        while (true) {
            val now = provisionalDcids.load()
            if (dcid in now || provisionalDcids.compareAndSet(now, now + dcid)) return
        }
    }

    /** Whether the connection of first DCID [dcid] got a provisional Initial. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    fun answeredProvisionally(dcid: String): Boolean = dcid in provisionalDcids.load()

    /** Client Initial datagrams per first DCID, and the server's SCIDs (a DCID that is one of those is no first DCID). */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private val initials = io.kuicksilver.native.SharedMap<String, Int>()

    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private val serverScids = kotlin.concurrent.atomics.AtomicReference(emptySet<String>())

    /** Counts a client Initial datagram to [dcid]; returns how many there were to it, 0 when [dcid] is a server's SCID. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    fun countInitial(dcid: String): Int {
        while (true) {
            if (dcid in serverScids.load()) return 0
            val now = initials.load()
            val n = (now[dcid] ?: 0) + 1
            if (initials.compareAndSet(now, now + (dcid to n))) return n
        }
    }

    /** Notes a server SCID. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    fun addServerScid(scid: String) {
        while (true) {
            val now = serverScids.load()
            if (scid in now || serverScids.compareAndSet(now, now + scid)) return
        }
    }

    /** Datagrams of the server passed on to the client. */
    @kotlin.concurrent.Volatile var serverDatagramsForwarded: Int = 0
}

/** The DCID (or with [scid] the SCID) of the long-header packet at the start of [d], in hex; null for a short header. */
private fun longHeaderCid(
    d: ByteArray,
    scid: Boolean,
): String? {
    if (d.size < 7 || d[0].toInt() and 0x80 == 0) return null
    val dcidLen = d[5].toInt() and 0xff
    if (d.size < 7 + dcidLen) return null
    val off = if (scid) 7 + dcidLen else 6
    val len = if (scid) d[6 + dcidLen].toInt() and 0xff else dcidLen
    if (d.size < off + len) return null
    return d.copyOfRange(off, off + len).joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
}

/** A ClientHello longer than this does not fit 2 Initial datagrams of 1200 bytes (about 1100 bytes of CRYPTO each). */
private const val LARGE_CLIENT_HELLO = 2200

/**
 * The length of the ClientHello (its TLS handshake header) in the client Initial at the start of [datagram]: the packet is
 * opened with the client's Initial keys (RFC 9001 section 5.2) and its CRYPTO frame at offset 0 read. Null when it is no
 * v1 or v2 client Initial, does not open, or carries no CRYPTO frame at offset 0.
 */
internal fun clientHelloLength(datagram: ByteArray): Int? {
    if (msquicProvisionalInitial(datagram) == null) return null // the same header checks: a v1 or v2 client Initial
    val version =
        ((datagram[1].toInt() and 0xff) shl 24) or ((datagram[2].toInt() and 0xff) shl 16) or ((datagram[3].toInt() and 0xff) shl 8) or
            (datagram[4].toInt() and 0xff)
    var p = 5
    val dcidLen = datagram[p].toInt() and 0xff
    val dcid = datagram.copyOfRange(p + 1, p + 1 + dcidLen)
    p += 1 + dcidLen
    p += 1 + (datagram[p].toInt() and 0xff) // SCID

    fun varint(): Long {
        val len = 1 shl ((datagram[p].toInt() and 0xff) ushr 6)
        var v = (datagram[p].toLong() and 0x3f)
        for (k in 1 until len) v = (v shl 8) or (datagram[p + k].toLong() and 0xff)
        p += len
        return v
    }
    val tokenLength = varint().toInt() // read before p is added to: varint() moves p itself
    p += tokenLength
    val length = varint().toInt()
    val pnOffset = p
    if (pnOffset + length > datagram.size || length < 20) return null
    // the server's read keys are the client's write keys
    val (read, write) =
        io.kuicksilver.tls.KslQuicCrypto
            .initialProtectors(dcid, version, TlsRole.Server)
    val buf =
        io.kuicksilver.native.PacketBuffer
            .allocate(pnOffset + length)
    try {
        buf.copyFrom(datagram, 0, 0, pnOffset + length)
        val mask = ByteArray(5)
        read.headerMask(buf, pnOffset + 4, mask)
        val first = (buf[0].toInt() and 0xff) xor (mask[0].toInt() and 0x0f)
        val pnLen = (first and 0x03) + 1
        var pn = 0L
        for (i in 0 until pnLen) pn = (pn shl 8) or ((buf[pnOffset + i].toInt() xor mask[1 + i].toInt()).toLong() and 0xff)
        buf[0] = first.toByte()
        for (i in 0 until pnLen) buf[pnOffset + i] = (buf[pnOffset + i].toInt() xor mask[1 + i].toInt()).toByte()
        val payloadStart = pnOffset + pnLen
        val n =
            try {
                read.open(pn, buf, 0, payloadStart, buf, payloadStart, pnOffset + length - payloadStart)
            } catch (_: Throwable) {
                return null
            }
        val plain = ByteArray(n) { buf[payloadStart + it] }
        p = 0

        // frames: PADDING and PING are skipped, a CRYPTO frame at offset 0 gives the length, anything else ends the search
        fun pv(): Long {
            val len = 1 shl ((plain[p].toInt() and 0xff) ushr 6)
            var v = (plain[p].toLong() and 0x3f)
            for (k in 1 until len) v = (v shl 8) or (plain[p + k].toLong() and 0xff)
            p += len
            return v
        }
        while (p < plain.size) {
            when (pv()) {
                0L, 1L -> {}

                6L -> {
                    val offset = pv()
                    val len = pv().toInt()
                    if (offset == 0L && len >= 4 && plain[p].toInt() == 1) {
                        return ((plain[p + 1].toInt() and 0xff) shl 16) or ((plain[p + 2].toInt() and 0xff) shl 8) or
                            (plain[p + 3].toInt() and 0xff)
                    }
                    p += len
                }

                else -> {
                    return null
                }
            }
        }
        return null
    } finally {
        buf.close()
        read.close()
        write.close()
    }
}

/** The QUIC v2 version number (RFC 9369 section 3.1). */
private const val QUIC_V2 = 0x6b3343cf

/**
 * [datagram] with every ACK frame of its client Initial packets replaced by PADDING of the same length, each such packet
 * sealed again with the client's Initial keys (RFC 9001 section 5.2: anyone who sees the DCID can), and whether there was
 * any ACK frame. Packets that do not open, other packet types and a datagram without an ACK frame stay as they are. The
 * packet number is read as sent (truncated): a client's Initials of a handshake are numbered far below its encoding's limit.
 */
internal fun withoutInitialAcks(datagram: ByteArray): Pair<ByteArray, Boolean> {
    val out = datagram.copyOf()
    var found = false
    var at = 0
    while (at + 7 <= out.size && out[at].toInt() and 0x80 != 0) {
        val version =
            ((out[at + 1].toInt() and 0xff) shl 24) or ((out[at + 2].toInt() and 0xff) shl 16) or
                ((out[at + 3].toInt() and 0xff) shl 8) or (out[at + 4].toInt() and 0xff)
        // the long-header type bits (not header-protected): Initial is 0b00 in QUIC v1, 0b01 in v2 (RFC 9369 section 3.2)
        val type = (out[at].toInt() ushr 4) and 0x03
        val initial =
            when (version) {
                1 -> type == 0
                QUIC_V2 -> type == 1
                else -> return out to found
            }
        var p = at + 5
        val dcidLen = out[p].toInt() and 0xff
        if (p + 1 + dcidLen >= out.size) break
        val dcid = out.copyOfRange(p + 1, p + 1 + dcidLen)
        p += 1 + dcidLen
        p += 1 + (out[p].toInt() and 0xff)

        fun varint(): Long {
            val len = 1 shl ((out[p].toInt() and 0xff) ushr 6)
            var v = (out[p].toLong() and 0x3f)
            for (k in 1 until len) v = (v shl 8) or (out[p + k].toLong() and 0xff)
            p += len
            return v
        }
        if (initial) {
            val token = varint().toInt() // read before p is added to: varint() moves p itself
            p += token
        }
        val length = varint().toInt()
        val pnOffset = p
        val end = pnOffset + length
        if (end > out.size || length < 20) break
        if (initial && stripInitialAcks(out, at, pnOffset, end, dcid, version)) found = true
        at = end
    }
    return out to found
}

/** Replaces the ACK frames of the client Initial at `[start, end)` of [d] by PADDING and seals it again; whether it had any. */
private fun stripInitialAcks(
    d: ByteArray,
    start: Int,
    pnOffset: Int,
    end: Int,
    dcid: ByteArray,
    version: Int,
): Boolean {
    // the server's read keys open the client's packets; the client's write keys seal them again
    val (serverRead, serverWrite) =
        io.kuicksilver.tls.KslQuicCrypto
            .initialProtectors(dcid, version, TlsRole.Server)
    val (clientRead, clientWrite) =
        io.kuicksilver.tls.KslQuicCrypto
            .initialProtectors(dcid, version, TlsRole.Client)
    val size = end - start
    val pnAt = pnOffset - start
    val buf =
        io.kuicksilver.native.PacketBuffer
            .allocate(size)
    try {
        buf.copyFrom(d, start, 0, size)
        val mask = ByteArray(5)
        serverRead.headerMask(buf, pnAt + 4, mask)
        val first = (buf[0].toInt() and 0xff) xor (mask[0].toInt() and 0x0f)
        val pnLen = (first and 0x03) + 1
        var pn = 0L
        for (i in 0 until pnLen) pn = (pn shl 8) or ((buf[pnAt + i].toInt() xor mask[1 + i].toInt()).toLong() and 0xff)
        buf[0] = first.toByte()
        for (i in 0 until pnLen) buf[pnAt + i] = (buf[pnAt + i].toInt() xor mask[1 + i].toInt()).toByte()
        val payloadStart = pnAt + pnLen
        val n =
            try {
                serverRead.open(pn, buf, 0, payloadStart, buf, payloadStart, size - payloadStart)
            } catch (_: Throwable) {
                return false
            }
        val plain = ByteArray(n) { buf[payloadStart + it] }
        var p = 0

        fun pv(): Long {
            val len = 1 shl ((plain[p].toInt() and 0xff) ushr 6)
            var v = (plain[p].toLong() and 0x3f)
            for (k in 1 until len) v = (v shl 8) or (plain[p + k].toLong() and 0xff)
            p += len
            return v
        }
        var found = false
        // the frames an Initial may carry (RFC 9000 section 12.4): PADDING, PING, ACK, CRYPTO, CONNECTION_CLOSE
        loop@ while (p < plain.size) {
            val frameStart = p
            when (pv()) {
                0L, 1L -> {}

                2L, 3L -> {
                    val type3 = plain[frameStart].toInt() == 3
                    pv() // largest acknowledged
                    pv() // ACK delay
                    val ranges = pv()
                    pv() // first range
                    for (i in 0 until ranges) {
                        pv()
                        pv()
                    }
                    if (type3) repeat(3) { pv() }
                    plain.fill(0, frameStart, p)
                    found = true
                }

                6L -> {
                    pv()
                    val len = pv().toInt()
                    p += len
                }

                0x1cL -> {
                    pv()
                    pv()
                    val len = pv().toInt()
                    p += len
                }

                else -> {
                    break@loop
                }
            }
        }
        if (!found) return false
        buf.copyFrom(plain, 0, payloadStart, plain.size)
        clientWrite.seal(pn, buf, 0, payloadStart, buf, payloadStart, plain.size)
        clientWrite.headerMask(buf, pnAt + 4, mask)
        buf[0] = ((buf[0].toInt() and 0xff) xor (mask[0].toInt() and 0x0f)).toByte()
        for (i in 0 until pnLen) buf[pnAt + i] = (buf[pnAt + i].toInt() xor mask[1 + i].toInt()).toByte()
        for (i in 0 until size) d[start + i] = buf[i]
        return true
    } finally {
        buf.close()
        serverRead.close()
        serverWrite.close()
        clientRead.close()
        clientWrite.close()
    }
}

/**
 * The provisional answer an msquic server gives a ClientHello it has only part of (msquic#3762, #4905; docs/spec/interop.md):
 * a server Initial of the same QUIC version (v1 or v2) to the client Initial at the start of [datagram] from the client's
 * own DCID, with an ACK of the client's packet 0 and PADDING, sealed with the server's Initial keys (RFC 9001 section 5.2);
 * null when [datagram] does not start with a v1 or v2 client Initial.
 */
internal fun msquicProvisionalInitial(datagram: ByteArray): ByteArray? {
    if (datagram.size < 7) return null
    val version =
        ((datagram[1].toInt() and 0xff) shl 24) or ((datagram[2].toInt() and 0xff) shl 16) or ((datagram[3].toInt() and 0xff) shl 8) or
            (datagram[4].toInt() and 0xff)
    // the Initial's long-header type bits: 0b00 in QUIC v1, 0b01 in v2 (RFC 9369 section 3.2)
    val initialBits =
        when (version) {
            1 -> 0xc0
            QUIC_V2 -> 0xd0
            else -> return null
        }
    if (datagram[0].toInt() and 0xf0 != initialBits) return null
    val dcidLen = datagram[5].toInt() and 0xff
    if (datagram.size < 7 + dcidLen) return null
    val dcid = datagram.copyOfRange(6, 6 + dcidLen)
    val scidLen = datagram[6 + dcidLen].toInt() and 0xff
    if (datagram.size < 7 + dcidLen + scidLen) return null
    val clientScid = datagram.copyOfRange(7 + dcidLen, 7 + dcidLen + scidLen)
    val payload = byteArrayOf(0x02, 0, 0, 0, 0) + ByteArray(30) // ACK of packet 0, PADDING
    val pnLength = 2
    val length = pnLength + payload.size + 16
    val header =
        byteArrayOf(
            (initialBits or 0x01).toByte(),
            (version ushr 24).toByte(),
            (version ushr 16).toByte(),
            (version ushr 8).toByte(),
            version.toByte(),
            clientScid.size.toByte(),
        ) + clientScid + byteArrayOf(dcid.size.toByte()) + dcid +
            byteArrayOf(0, (0x40 or (length shr 8)).toByte(), length.toByte())
    val pnOffset = header.size
    val bytes = header + ByteArray(length) // packet number 0 in two bytes
    payload.copyInto(bytes, pnOffset + pnLength)
    val (read, write) =
        io.kuicksilver.tls.KslQuicCrypto
            .initialProtectors(dcid, version, TlsRole.Server)
    val buf =
        io.kuicksilver.native.PacketBuffer
            .allocate(bytes.size)
    try {
        buf.copyFrom(bytes, 0, 0, bytes.size)
        val payloadStart = pnOffset + pnLength
        write.seal(0, buf, 0, payloadStart, buf, payloadStart, payload.size)
        val mask = ByteArray(5)
        write.headerMask(buf, pnOffset + 4, mask)
        buf[0] = ((buf[0].toInt() and 0xff) xor (mask[0].toInt() and 0x0f)).toByte()
        for (i in 0 until pnLength) buf[pnOffset + i] = (buf[pnOffset + i].toInt() xor mask[1 + i].toInt()).toByte()
        return ByteArray(bytes.size) { buf[it] }
    } finally {
        buf.close()
        read.close()
        write.close()
    }
}

/**
 * A UDP relay from a free port of 127.0.0.1 to 127.0.0.1:[target] (for one client address at a time); [block] gets its port
 * and its [UdpRelay] switch. Without [tcpTwin] nothing of ours listens on the TCP port of the same number; with it that
 * port is bound together with the relay's ([bindOnSamePort]) and handed over as [UdpRelay.tcp], for a test that serves
 * HTTP/1.1 on the relay's port later: binding TCP on that number only then failed with "Address already in use" whenever
 * another process held it.
 */
internal suspend fun udpRelay(
    target: Int,
    tcpTwin: Boolean = false,
    block: suspend (port: Int, relay: UdpRelay) -> Unit,
) {
    val selector = SelectorManager(Dispatchers.IO)
    val (front, tcp) =
        try {
            if (tcpTwin) {
                bindOnSamePort(
                    first = { p -> udpOn(selector, p) },
                    releaseFirst = { it.close() },
                    second = { p -> tcpOn(selector, p) },
                    releaseSecond = { it.close() },
                ).let { (u, t, _) -> u to t }
            } else {
                aSocket(selector).udp().bind(InetSocketAddress("127.0.0.1", 0)) to null
            }
        } catch (e: Throwable) {
            selector.close()
            throw e
        }
    val back =
        try {
            aSocket(selector).udp().bind(InetSocketAddress("127.0.0.1", 0))
        } catch (e: Throwable) {
            front.close()
            tcp?.close()
            selector.close()
            throw e
        }
    val relay = UdpRelay(tcp)
    val to = InetSocketAddress("127.0.0.1", target)
    var client: io.ktor.network.sockets.SocketAddress? = null
    try {
        coroutineScope {
            val up =
                launch {
                    val heldForAck = mutableListOf<ByteArray>()
                    var ackFirstDone = false
                    while (true) {
                        val d = front.receive()
                        if (relay.blocked) {
                            d.packet.close()
                            relay.dropped.complete(Unit)
                            continue
                        }
                        client = d.address
                        var packet: kotlinx.io.Source = d.packet
                        if (relay.msquicProvisionalScid) {
                            val bytes = d.packet.readByteArray()
                            val dcid = longHeaderCid(bytes, scid = false)
                            val provisional = if (dcid != null) msquicProvisionalInitial(bytes) else null
                            val n = if (provisional != null) relay.countInitial(dcid!!) else 0
                            val due =
                                if (relay.onlyLargeClientHellos) {
                                    n == 1 && (clientHelloLength(bytes) ?: 0) > LARGE_CLIENT_HELLO
                                } else {
                                    n == 1 && (relay.provisionalForEveryConnection || relay.provisionalInitialsSent == 0)
                                }
                            if (due) {
                                provisional?.let {
                                    relay.addProvisional(dcid!!)
                                    front.send(
                                        io.ktor.network.sockets
                                            .Datagram(kotlinx.io.Buffer().apply { write(it) }, d.address),
                                    )
                                    relay.provisionalInitialsSent++
                                }
                            }
                            var forwarded = bytes
                            if (dcid != null && relay.answeredProvisionally(dcid)) {
                                // the provisional Initial is the relay's packet 0 in the server's Initial space, which the
                                // server never sent: its acknowledgments stay here (msquicProvisionalScid says why)
                                val (stripped, acks) = withoutInitialAcks(bytes)
                                forwarded = stripped
                                if (relay.provisionalAckFirst && !ackFirstDone) {
                                    if (!acks) {
                                        heldForAck += forwarded
                                        continue
                                    }
                                    ackFirstDone = true
                                    back.send(
                                        io.ktor.network.sockets
                                            .Datagram(kotlinx.io.Buffer().apply { write(forwarded) }, to),
                                    )
                                    for (h in heldForAck) {
                                        back.send(
                                            io.ktor.network.sockets
                                                .Datagram(kotlinx.io.Buffer().apply { write(h) }, to),
                                        )
                                    }
                                    heldForAck.clear()
                                    continue
                                }
                            }
                            packet = kotlinx.io.Buffer().apply { write(forwarded) }
                        }
                        back.send(
                            io.ktor.network.sockets
                                .Datagram(packet, to),
                        )
                    }
                }
            val down =
                launch {
                    while (true) {
                        val d = back.receive()
                        val c = client
                        if (relay.blocked || c == null || relay.serverDatagramsLeft <= 0) {
                            d.packet.close()
                            continue
                        }
                        relay.holdServerDatagrams?.await()
                        if (relay.serverDatagramsLeft != Int.MAX_VALUE) relay.serverDatagramsLeft--
                        relay.serverDatagramsForwarded++
                        if (relay.msquicProvisionalScid) {
                            val scid = longHeaderCid(d.packet.peek().readByteArray(), scid = true)
                            if (scid != null) relay.addServerScid(scid)
                        }
                        front.send(
                            io.ktor.network.sockets
                                .Datagram(d.packet, c),
                        )
                    }
                }
            block((front.localAddress as InetSocketAddress).port, relay)
            up.cancel()
            down.cancel()
        }
    } finally {
        front.close()
        back.close()
        tcp?.close()
        selector.close()
    }
}

/** What a [tlsH2WithSilentUdp] server saw: connections accepted, their ALPN, and the ones that have ended. */
internal class H2ServerLog {
    private val lock = kotlinx.coroutines.sync.Mutex()
    val accepted = kotlinx.coroutines.channels.Channel<String?>(kotlinx.coroutines.channels.Channel.UNLIMITED)
    val ended = kotlinx.coroutines.channels.Channel<Int>(kotlinx.coroutines.channels.Channel.UNLIMITED)

    @kotlin.concurrent.Volatile var acceptCount: Int = 0

    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private val seen = kotlin.concurrent.atomics.AtomicReference<List<String?>>(emptyList())

    /**
     * The ALPN of every connection so far: a snapshot, safe to read from the test's thread (a plain list written by the
     * server's threads could be read stale there).
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    val protocols: List<String?> get() = seen.load()

    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    suspend fun accept(alpn: String?) {
        lock.lock()
        try {
            acceptCount++
            while (true) {
                val old = seen.load()
                if (seen.compareAndSet(old, old + alpn)) break
            }
        } finally {
            lock.unlock()
        }
        accepted.send(alpn)
    }
}

/**
 * An HTTP/2 server on 127.0.0.1 over TLS with ALPN [alpn] (`h2` first: picked whenever the client offers it): every
 * connection that negotiated `h2` runs our server runtime with [settings] and hands each request to [onRequest] (which
 * must answer it), the stream released after; a connection that negotiated anything else goes to [h1] (default: closed at
 * once). With [silentUdp] the UDP twin port is bound and silent (QUIC blocked). [block] gets the port and the log.
 */
@OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal suspend fun tlsH2WithSilentUdp(
    settings: io.kuicksilver.http2.Http2Settings = io.kuicksilver.http2.Http2Settings.Default,
    alpn: List<String> = listOf("h2", "http/1.1"),
    silentUdp: Boolean = false,
    h1: suspend CoroutineScope.(index: Int, input: ByteReadChannel, output: ByteWriteChannel) -> Unit = { _, _, _ -> },
    onConnection: suspend (index: Int, connection: io.kuicksilver.http2.runtime.H2ServerConnection) -> Unit = { _, _ -> },
    onRequest: suspend CoroutineScope.(connection: Int, request: io.kuicksilver.http2.runtime.H2ServerStream) -> Unit,
    // RFC 8441 section 3: SETTINGS_ENABLE_CONNECT_PROTOCOL = 1, and Extended CONNECT requests are taken
    enableConnectProtocol: Boolean = false,
    // the server's frames (its SETTINGS first) reach the client only once this completes
    holdOutputUntil: kotlinx.coroutines.Deferred<Unit>? = null,
    block: suspend (port: Int, log: H2ServerLog) -> Unit,
) {
    val log = H2ServerLog()
    tlsWithSilentUdp(alpn, silentUdp, handler = { index, negotiated, input, output ->
        log.accept(negotiated)
        if (negotiated != "h2") return@tlsWithSilentUdp h1(index, input, output)
        val out =
            if (holdOutputUntil == null) {
                output
            } else {
                io.ktor.utils.io.ByteChannel().also { gate ->
                    launch {
                        holdOutputUntil.await()
                        runCatching { gate.copyTo(output) }
                        output.flushAndClose()
                    }
                }
            }
        val conn =
            io.kuicksilver.http2.runtime.H2ServerConnection.start(input, out, settings, this, closeTransport = {
                // a clean close (the last frames are flushed, then close_notify), as a server ends a connection
                out.close(null)
            }, enableConnectProtocol = enableConnectProtocol)
        onConnection(index, conn)
        val requests =
            launch {
                for (r in conn.requests) {
                    launch {
                        try {
                            onRequest(index, r)
                        } catch (e: kotlinx.coroutines.CancellationException) {
                            throw e
                        } catch (_: Throwable) {
                            // the client went away mid-answer: nothing to do
                        } finally {
                            r.release()
                        }
                    }
                }
            }
        try {
            conn.awaitClosed()
            // the socket closes when this returns: first let the client close its side (it does once it saw our last
            // frames), so our close_notify is out before the socket goes; closing at once sometimes cut the TLS
            // output and the client saw a truncation instead of our SETTINGS and GOAWAY
            kotlinx.coroutines.withTimeoutOrNull(5_000) { runCatching { input.readBuffer() } }
        } finally {
            requests.cancel()
            log.ended.trySend(index)
        }
    }) { port -> block(port, log) }
}

/**
 * A raw HTTP/2 server by hand: reads the client preface, sends an empty SETTINGS, acknowledges the client's, answers
 * every request with `:status 200` and END_STREAM and every PING with its ACK; with [answerOnce] it answers only the first
 * request and then nothing at all (a dead peer that still holds the connection). Returns when the client closes.
 */
internal suspend fun rawH2Server(
    input: ByteReadChannel,
    output: ByteWriteChannel,
    answerOnce: Boolean = false,
    // the first answer leaves its stream open (a long poll); completing this sends its last DATA ("done", END_STREAM)
    finishFirst: kotlinx.coroutines.Deferred<Unit>? = null,
    // SETTINGS_MAX_CONCURRENT_STREAMS in the server's SETTINGS (null: none, no limit)
    maxConcurrentStreams: Int? = null,
    // the first request is answered only once this completes, right after a GOAWAY (NO_ERROR) whose last stream is that
    // request's; the server then answers nothing more and never closes the connection itself (it reads until the client does)
    goAwayAfterFirst: kotlinx.coroutines.Deferred<Unit>? = null,
    // called as the first request's HEADERS arrive (with goAwayAfterFirst)
    onFirst: () -> Unit = {},
    // the field section of the plain answers: `:status` 200 (HPACK static index 8)
    answerHead: ByteArray = byteArrayOf(0x88.toByte()),
) = coroutineScope {
    val writeLock = kotlinx.coroutines.sync.Mutex()

    fun frame(
        type: Int,
        flags: Int,
        stream: Int,
        payload: ByteArray = ByteArray(0),
    ): ByteArray =
        byteArrayOf(
            (payload.size shr 16).toByte(),
            (payload.size shr 8).toByte(),
            payload.size.toByte(),
            type.toByte(),
            flags.toByte(),
            (stream ushr 24).toByte(),
            (stream shr 16).toByte(),
            (stream shr 8).toByte(),
            stream.toByte(),
        ) + payload
    try {
        input.readByteArray(24) // PRI * HTTP/2.0...
        val limit =
            maxConcurrentStreams?.let {
                byteArrayOf(0, 3, (it ushr 24).toByte(), (it shr 16).toByte(), (it shr 8).toByte(), it.toByte())
            } ?: ByteArray(0)
        output.writeFully(frame(4, 0, 0, limit))
        output.flush()
        var answered = 0
        var goneAway = false
        while (true) {
            val head = input.readByteArray(9)
            val len = ((head[0].toInt() and 0xff) shl 16) or ((head[1].toInt() and 0xff) shl 8) or (head[2].toInt() and 0xff)
            val type = head[3].toInt() and 0xff
            val flags = head[4].toInt() and 0xff
            val stream =
                ((head[5].toInt() and 0x7f) shl 24) or ((head[6].toInt() and 0xff) shl 16) or
                    ((head[7].toInt() and 0xff) shl 8) or (head[8].toInt() and 0xff)
            val payload = input.readByteArray(len)
            val live = !answerOnce || answered == 0
            when {
                type == 4 && flags and 1 == 0 -> {
                    writeLock.withLock { output.writeFully(frame(4, 1, 0)) }
                }

                type == 1 && answered == 0 && goAwayAfterFirst != null -> {
                    answered++
                    goneAway = true
                    onFirst()
                    launch {
                        goAwayAfterFirst.await()
                        val goAway =
                            byteArrayOf(
                                (stream ushr 24).toByte(),
                                (stream shr 16).toByte(),
                                (stream shr 8).toByte(),
                                stream.toByte(),
                                0,
                                0,
                                0,
                                0,
                            )
                        writeLock.withLock {
                            output.writeFully(frame(7, 0, 0, goAway))
                            output.writeFully(frame(1, 0x5, stream, byteArrayOf(0x88.toByte())))
                            output.flush()
                        }
                    }
                }

                // above the GOAWAY's last stream: not processed
                type == 1 && goneAway -> {}

                type == 1 && live && answered == 0 && finishFirst != null -> {
                    answered++
                    writeLock.withLock { output.writeFully(frame(1, 0x4, stream, byteArrayOf(0x88.toByte()))) } // stays open
                    launch {
                        finishFirst.await()
                        writeLock.withLock {
                            output.writeFully(frame(0, 0x1, stream, "done".encodeToByteArray()))
                            output.flush()
                        }
                    }
                }

                type == 1 && live -> {
                    // END_HEADERS | END_STREAM
                    writeLock.withLock { output.writeFully(frame(1, 0x5, stream, answerHead)) }
                    answered++
                }

                type == 6 && flags and 1 == 0 && live -> {
                    writeLock.withLock { output.writeFully(frame(6, 1, 0, payload)) }
                }
            }
            writeLock.withLock { output.flush() }
        }
    } catch (_: Throwable) {
        // the client closed the connection
    }
    coroutineContext[kotlinx.coroutines.Job]?.children?.forEach { it.cancel() }
}

/** A body that takes over the connection, which the engine never sends (it completes at once if it ever ran). */
internal fun protocolUpgradeBody(): io.ktor.http.content.OutgoingContent =
    object : io.ktor.http.content.OutgoingContent.ProtocolUpgrade() {
        override suspend fun upgrade(
            input: ByteReadChannel,
            output: ByteWriteChannel,
            engineContext: kotlin.coroutines.CoroutineContext,
            userContext: kotlin.coroutines.CoroutineContext,
        ): kotlinx.coroutines.Job = kotlinx.coroutines.Job().also { it.complete() }
    }

/** [body] inside a ContentWrapper, as a plugin wraps one. */
internal fun wrappedBody(body: io.ktor.http.content.OutgoingContent): io.ktor.http.content.OutgoingContent =
    object : io.ktor.http.content.OutgoingContent.ContentWrapper(body) {
        override fun copy(delegate: io.ktor.http.content.OutgoingContent): io.ktor.http.content.OutgoingContent.ContentWrapper =
            wrappedBody(delegate) as io.ktor.http.content.OutgoingContent.ContentWrapper
    }

/** The attributes of the last request an engine got ([seeing]: the [io.ktor.client.request.HttpRequestData] itself). */
internal class SeenAttributes {
    @kotlin.concurrent.Volatile var attributes: io.ktor.util.Attributes? = null
}

/** An engine event listener that keeps each call's request attributes in [seen], to read what the engine left on them. */
internal fun seeing(seen: SeenAttributes) =
    object : KuicksilverEventListener() {
        override fun callStart(request: io.ktor.client.request.HttpRequestData) {
            seen.attributes = request.attributes
        }
    }
