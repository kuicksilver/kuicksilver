// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, ExperimentalAtomicApi::class)

package io.kuicksilver.tls

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.Ksl
import io.kuicksilver.native.KslConst
import io.kuicksilver.native.KslException
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.PacketBuffer
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/**
 * The accelerated UDP socket of `ksl` (ADR-0006): one Linux socket with batched send and receive, UDP GSO and GRO
 * done inside C, ECN marks per datagram, DF in probe mode (never the kernel's path MTU cache: quic-go CVE-2024-53259) and
 * SO_REUSEPORT. Slots are [PacketBuffer]s read and written in place; GRO segments are split into consecutive slots by C, so the
 * caller never sees offsets (threat-model 3.12: segments of different senders never share a slot run).
 *
 * Thread safety: one thread sends and one receives; [shutdown] and [close] may be called from any thread. A receive blocked in
 * [receive] is woken by [shutdown] (and so by [close]) and answers 0; the native object is freed only once no receiver is inside.
 * Where `ksl_udp` is not available (any target but Linux, Android, Apple and Windows) or cannot open its socket, [supported] is false and [open] throws [KslException.Internal] with
 * [KslConst.E_NOT_SUPPORTED]: the portable io is used there.
 */
@InternalKuicksilverApi
public class KslUdpSocket private constructor(
    internal val handle: Long,
) : AutoCloseable {
    /** `ADDR_LEN` bytes: family (4|6), port BE, 16 address bytes (IPv4 in the first 4), one pad byte. */
    public val localAddress: ByteArray = Ksl.udpGet(handle, KslConst.UDP_GET_LOCAL)

    /** The kernel's file descriptor (for a poller). */
    public val fd: Int = Ksl.udpGet(handle, KslConst.UDP_GET_FD).let { be32(it, 0) }

    /** The AF_INET descriptor of a [SPLIT] socket (IPv4 goes through it, IPv6 through [fd]), or -1. */
    public val fd2: Int = Ksl.udpGet(handle, KslConst.UDP_GET_FD2).let { be32(it, 0) }
    private var lastCaps: ByteArray = Ksl.udpGet(handle, KslConst.UDP_GET_CAPS)

    /** The capability bytes, re-read while the socket is open; the last reading after [shutdown] (the native object may be gone). */
    private fun caps(): ByteArray {
        if (!enter()) return lastCaps
        try {
            lastCaps = Ksl.udpGet(handle, KslConst.UDP_GET_CAPS)
            return lastCaps
        } finally {
            leave()
        }
    }

    /** Flags in effect now ([ECN], [GSO], [GRO], [DF], [REUSEPORT], [PKTINFO]); GSO and ECN can drop out after a send the kernel refused (EIO/EINVAL), so re-read after a short send. */
    public val grantedFlags: Int get() = be32(caps(), 0)

    /** Segments one GSO send may carry (0 when GSO is off). */
    public val gsoMaxSegments: Int get() = caps().let { ((it[4].toInt() and 0xff) shl 8) or (it[5].toInt() and 0xff) }

    /** Slots the C layer batches per syscall. */
    public val batch: Int get() = caps().let { ((it[6].toInt() and 0xff) shl 8) or (it[7].toInt() and 0xff) }

    /** Counters of the socket (diagnostics, allocates): send syscalls, receive syscalls, times GSO was switched off after a kernel refusal. */
    public class Stats(
        public val sendSyscalls: Long,
        public val receiveSyscalls: Long,
        public val gsoFallbacks: Long,
    )

    @kotlin.concurrent.Volatile
    private var lastLinkLocalDropped = 0L

    /**
     * Datagrams [receive] dropped so far because they came from an IPv6 link-local address: the address format has no scope id, so none
     * of them could be answered. Any thread; after [close] the last value read.
     */
    public val linkLocalDropped: Long get() {
        if (!enter()) return lastLinkLocalDropped
        try {
            val b = Ksl.udpGet(handle, KslConst.UDP_GET_LINK_LOCAL)
            return ((be32(b, 0).toLong() shl 32) or (be32(b, 4).toLong() and 0xffffffffL)).also { lastLinkLocalDropped = it }
        } finally {
            leave()
        }
    }

    private var lastStats: Stats = Stats(0, 0, 0)
    public val stats: Stats get() {
        if (!enter()) return lastStats
        try {
            lastStats =
                Ksl.udpGet(handle, KslConst.UDP_GET_STATS).let {
                    Stats(
                        be32(it, 0).toLong() and 0xffffffffL,
                        be32(it, 4).toLong() and 0xffffffffL,
                        be32(it, 8).toLong() and 0xffffffffL,
                    )
                }
            return lastStats
        } finally {
            leave()
        }
    }

    // bit 30 = shut down, bit 29 = closed, bits 0..28 = callers inside a native call (receivers, senders, a shutdown)
    private val state = AtomicInt(0)
    public val isClosed: Boolean get() = state.load() and SHUT != 0

    /**
     * Sends `n` datagrams: `bufs[i][0, lens[i])` to `addrs[i * ADDR_LEN, +ADDR_LEN)` with mark `ecn[i]` (0 not-ECT, 1 ECT(1), 2 ECT(0), 3 CE).
     * Consecutive slots to one address with one mark and equal length (the last may be shorter) leave as one GSO send. Returns the
     * datagrams handed to the kernel; a datagram the path refuses as too large (EMSGSIZE) is skipped and counted, the caller's PMTUD
     * learns from its loss; so is one the destination makes unsendable (port 0, a link-local IPv6 address: the address format has no
     * scope id, and datagrams from link-local peers are dropped on receive). 0 after [shutdown]. Throws [KslException.Internal] on a socket error.
     * [srcs] (null: none) names each slot's source address at `srcs[i * ADDR_LEN, +ADDR_LEN)`, family 0 for the kernel's choice; it
     * is acted on only with [PKTINFO] granted (a wildcard socket), and slots with different sources never share a GSO send.
     */
    public fun send(
        bufs: Array<PacketBuffer>,
        lens: IntArray,
        addrs: ByteArray,
        ecn: ByteArray,
        n: Int,
        srcs: ByteArray? = null,
    ): Int {
        if (!enter()) return 0
        try {
            return Ksl.udpSend(handle, bufs, lens, addrs, srcs, ecn, n)
        } catch (
            e: KslException.Internal,
        ) {
            if (isClosed) return 0 else throw e
        } finally {
            leave()
        }
    }

    /**
     * Receives up to `n` datagrams into the first slots, waiting at most [timeoutMs] (0 polls, negative waits without limit) for the
     * first one; `lens`, `addrs` and `ecn` describe the filled slots. Returns 0 on timeout and after [shutdown] (check [isClosed]).
     * [timeoutMs] is one deadline for the whole call: datagrams dropped meanwhile do not restart it, and a call that already filled
     * a slot or has [timeoutMs] 0 returns after at most 64 dropped datagrams in a row, so a non-negative timeout bounds the call
     * whatever the peer sends. A datagram larger than its slot, or than the receive scratch, is dropped whole, never truncated;
     * empty datagrams and (with the address format having no scope id) IPv6 link-local sources are dropped too. Throws [KslException.Internal]
     * (errno in [KslException.Internal.alert]) when `poll`/`recvmsg` fails on a socket that was not shut down: a broken socket is
     * never reported as an endless run of timeouts. [dsts] (null: not wanted) receives the address each datagram was sent to, the
     * port this socket's; all zero (family 0) without [PKTINFO] granted.
     */
    public fun receive(
        bufs: Array<PacketBuffer>,
        lens: IntArray,
        addrs: ByteArray,
        ecn: ByteArray,
        n: Int,
        timeoutMs: Int,
        dsts: ByteArray? = null,
    ): Int {
        if (!enter()) return 0
        try {
            val r = Ksl.udpRecv(handle, bufs, lens, addrs, dsts, ecn, n, timeoutMs)
            if (r >= 0 || isClosed) return r.coerceAtLeast(0)
            val e = Ksl.udpGet(handle, KslConst.UDP_GET_ERROR)
            throw KslException.Internal(KslConst.E_BAD_ARG, be32(e, 0), if (e.size > 4) e.decodeToString(4) else "ksl_udp_recv failed")
        } finally {
            leave()
        }
    }

    /**
     * The oldest ICMP Packet Too Big the socket queued (Linux and Android, with [DF]; never elsewhere): true when one was taken,
     * [quote] (at least [PTB_QUOTE] bytes) then holds the start of our datagram the message quoted, `meta[0]` its length,
     * `meta[1]` the MTU the message reports, and [dst] ([ADDR_LEN] bytes) where that datagram went. False after [shutdown].
     * ICMP is spoofable: a hint to validate (RFC 8899 section 4.6, RFC 9000 section 14.2.1).
     */
    public fun takePacketTooBig(
        quote: ByteArray,
        meta: IntArray,
        dst: ByteArray,
    ): Boolean {
        if (!enter()) return false
        try {
            return Ksl.udpTakePtb(handle, quote, meta, dst)
        } finally {
            leave()
        }
    }

    /**
     * Whether an ICMP port or host unreachable for a datagram this socket sent was queued (Linux and Android, with [DF]; never
     * elsewhere), the oldest first: [dst] ([ADDR_LEN] bytes) its destination, [quote] (at least [PTB_QUOTE] bytes) the start of
     * the payload it quoted, `info[0]` that length and `info[1]` [UNREACH_PORT] or [UNREACH_HOST]. Spoofable like any ICMP.
     */
    public fun takeUnreachable(
        dst: ByteArray,
        quote: ByteArray,
        info: IntArray,
    ): Boolean {
        if (!enter()) return false
        try {
            return Ksl.udpTakeUnreachable(handle, dst, quote, info)
        } finally {
            leave()
        }
    }

    /**
     * Datagrams [send] lost because the system refused them so far: those of [emsgsize], and the ones a destination, a source that
     * left this host, a filter, a missing route or an interface refused. [send] counts them as sent; a full send buffer is no
     * refusal. `lastErrno[0]`: the errno (Winsock code) of the latest one, 0 when that was EMSGSIZE.
     */
    public fun refused(lastErrno: IntArray): Long {
        if (!enter()) return 0
        try {
            return Ksl.udpRefused(handle, lastErrno)
        } finally {
            leave()
        }
    }

    /** Datagrams [send] lost to EMSGSIZE so far (larger than the path MTU the kernel knows), the latest one's length in `lastSize[0]`. */
    public fun emsgsize(lastSize: IntArray): Long {
        if (!enter()) return 0
        try {
            return Ksl.udpEmsgsize(handle, lastSize)
        } finally {
            leave()
        }
    }

    /**
     * A send-only clone of this socket (`ksl_udp_sender`): the same port and [grantedFlags], its own send scratch, so another thread
     * sends on this socket while this one's sender sends too (one sender thread per object). [receive] on the clone throws
     * [KslException.Internal] ([KslConst.E_NOT_SUPPORTED] in [KslException.Internal.alert]): this socket's receiver alone reads.
     * Closing the clone ends the clone only; after this socket's [shutdown] a [send] on the clone throws [KslException.Internal]
     * (a socket error: EPIPE, on Windows WSAESHUTDOWN), and the descriptor
     * closes with the last [close] of the group, in any order. Take clones before this socket sends, or from its sender thread.
     * Throws [IllegalStateException] after [shutdown].
     */
    public fun sender(): KslUdpSocket {
        check(enter()) { "the socket is shut down" }
        try {
            return KslUdpSocket(Ksl.udpSender(handle))
        } finally {
            leave()
        }
    }

    /**
     * Wakes a blocked [receive] and closes the socket; every later [send]/[receive] answers 0. Idempotent: a second call,
     * also one racing the first, returns at once, possibly before the first one's native call has woken the receiver.
     */
    public fun shutdown() {
        // the shutting thread is counted in with the same step that shuts: a [close] racing it waits for the native shutdown
        // to leave the object before freeing it (counted after the flag, a close could free it under `ksl_udp_shutdown`)
        while (true) {
            val s = state.load()
            if (s and SHUT != 0) return
            if (state.compareAndSet(s, (s or SHUT) + 1)) break
        }
        try {
            beforeNativeShutdownForTest?.invoke()
            Ksl.udpShutdown(handle)
        } finally {
            leave()
        }
    }

    /** Runs between [shutdown]'s flag and its native call when set (tests: a close that races the shutdown). */
    @kotlin.concurrent.Volatile internal var beforeNativeShutdownForTest: (() -> Unit)? = null

    /** [shutdown], then frees the native object once every caller inside (receiver, sender, a shutdown) has left it. Idempotent. */
    override fun close() {
        shutdown()
        var looks = 0
        while (true) {
            val s = state.load()
            if (s and CLOSED !=
                0
            ) {
                return
            }
            if (s and COUNT != 0) {
                // a caller still inside: the shutdown woke a receiver, which leaves within microseconds, but a sender in a large
                // batch or a descheduled thread can take longer, so after a short spin the closing thread sleeps between looks
                // instead of burning its core (a loop thread) meanwhile
                if (++looks > CLOSE_SPINS) sleepBetweenLooks()
                closeLooksForTest = looks
                continue
            }
            if (state.compareAndSet(s, s or CLOSED)) break
        }
        Ksl.udpClose(handle)
    }

    /**
     * The waits [receive] began for a datagram (each poll, counted before it blocks; the same on every platform): a test
     * knows a receive reached its native wait, where only a [shutdown] or a datagram ends it.
     */
    internal val waitsForTest: Long get() =
        if (!enter()) {
            -1
        } else {
            try {
                be32(Ksl.udpGet(handle, KslConst.UDP_GET_WAITS), 0).toLong() and 0xffffffffL
            } finally {
                leave()
            }
        }

    private fun sleepBetweenLooks() {
        sleepMillis(1)
        closeSleptForTest?.invoke()
    }

    /** Runs after each sleep of a [close] that waits for a caller still inside (tests). */
    @kotlin.concurrent.Volatile internal var closeSleptForTest: (() -> Unit)? = null

    /** How often the last [close] looked at a caller still inside (tests). */
    internal var closeLooksForTest = 0

    /** Counts a caller in as a native call does (tests); false after [shutdown]. */
    internal fun enterForTest(): Boolean = enter()

    /** Counts the caller of [enterForTest] out (tests). */
    internal fun leaveForTest(): Unit = leave()

    /** Counts a native call on [handle] in, so [close] waits for it; false after [shutdown]. Pair with [leave]. */
    internal fun enter(): Boolean {
        while (true) {
            val s = state.load()
            if (s and SHUT !=
                0
            ) {
                return false
            }
            if (state.compareAndSet(s, s + 1)) return true
        }
    }

    internal fun leave() {
        state.addAndFetch(-1)
    }

    public companion object {
        public const val ECN: Int = KslConst.UDP_ECN
        public const val GSO: Int = KslConst.UDP_GSO
        public const val GRO: Int = KslConst.UDP_GRO
        public const val DF: Int = KslConst.UDP_DF
        public const val REUSEPORT: Int = KslConst.UDP_REUSEPORT

        /** Granted on a wildcard bind only: [receive] reports each datagram's destination and [send] sends from a named source (RFC 9000 section 9). */
        public const val PKTINFO: Int = KslConst.UDP_PKTINFO

        /**
         * Granted only, with [DF]: a half of the socket refused probe mode and has DF in DO mode (a seccomp filter, gVisor;
         * Windows without `IP_MTU_DISCOVER`; Apple, which has no modes), so a forged ICMP message can make the system refuse
         * sends to a peer (counted by [emsgsize]; the caller fails the path).
         */
        public const val DF_DO: Int = KslConst.UDP_DF_DO

        /**
         * Granted only, with [DF]: a wildcard was asked with [DF], its dual-stack socket got no DF for a lasting reason (RFC 9000
         * section 14) and an IPv6-only one got none either, so the socket is AF_INET with DF: it reaches no IPv6 destination (IPv6
         * is the family without DF).
         */
        public const val V4_ONLY: Int = KslConst.UDP_V4_ONLY

        /**
         * Asked with a wildcard: two sockets on one port, IPV6_V6ONLY on `::` and AF_INET on 0.0.0.0 ([fd], [fd2]). Granted, also
         * unasked, where a wildcard asked with [DF] got no DF on the IPv4 half of its dual-stack socket for a lasting reason:
         * both families keep DF. Linux, Android and Apple.
         */
        public const val SPLIT: Int = KslConst.UDP_SPLIT

        /**
         * Granted only, with [DF]: as [SPLIT], but the AF_INET socket got no DF or did not open, so the socket is IPv6-only: it
         * reaches no IPv4 destination (IPv4 is the family without DF).
         */
        public const val V6_ONLY: Int = KslConst.UDP_V6_ONLY

        /**
         * Asked with 0.0.0.0: one AF_INET socket, IPv4 alone, instead of the dual-stack one ([SPLIT] is then ignored). Granted
         * when the socket is so; without meaning for any other address.
         */
        public const val INET: Int = KslConst.UDP_INET
        public const val ADDR_LEN: Int = KslConst.UDP_ADDR_LEN
        public const val MAX_BATCH: Int = KslConst.UDP_MAX_BATCH
        public const val PTB_QUOTE: Int = KslConst.UDP_PTB_QUOTE
        public const val UNREACH_PORT: Int = KslConst.UNREACH_PORT
        public const val UNREACH_HOST: Int = KslConst.UNREACH_HOST
        private const val SHUT = 1 shl 30
        private const val CLOSED = 1 shl 29
        private const val COUNT = CLOSED - 1

        /** Looks at a caller still inside before [close] sleeps between them. */
        private const val CLOSE_SPINS = 100

        /** True where `ksl_udp` works (Linux, Android, Apple, Windows): learned once by opening a loopback socket. */
        public val supported: Boolean get() = unsupportedReason == null

        /**
         * Why [supported] is false (the message of the refused loopback open, for example a sandbox's EPERM), or null when the
         * socket works; learned once per process.
         */
        public val unsupportedReason: String? by lazy {
            KslLoader.ensureLoaded()
            probeFailure { Ksl.udpClose(Ksl.udpOpen(encodeAddress(byteArrayOf(127, 0, 0, 1), 0), 0)) }
        }

        /** Runs the loopback [open] of [supported]: any refusal (not built for the platform, a sandbox that refuses bind) means unsupported, so callers take the portable socket. */
        internal fun probe(open: () -> Unit): Boolean = probeFailure(open) == null

        /** [probe], answering the refusal's message (null when [open] succeeded). */
        internal fun probeFailure(open: () -> Unit): String? =
            try {
                open()
                null
            } catch (e: KslException) {
                e.message ?: e.toString()
            } catch (e: kotlinx.io.IOException) {
                e.message ?: e.toString()
            }

        /**
         * Opens and binds to [addr] (see [encodeAddress]) with the wanted [flags]; what the kernel granted is in [grantedFlags].
         * A refused bind (the port in use, an address not on this host) throws a `kotlinx.io.IOException` naming the bind, as
         * a socket's bind failure is elsewhere: a caller that tries another port for a taken one can tell it from a failure of
         * the native layer ([KslException]).
         */
        public fun open(
            addr: ByteArray,
            flags: Int,
        ): KslUdpSocket {
            KslLoader.ensureLoaded()
            return try {
                KslUdpSocket(Ksl.udpOpen(addr, flags))
            } catch (e: KslException.Internal) {
                // ksl_udp_open says which step failed in its code: KSL_E_BIND for a refused bind
                if (e.packed == KslConst.E_BIND) throw kotlinx.io.IOException("UDP ${e.message}", e)
                throw e
            }
        }

        /**
         * [open], or null when `ksl` refuses the socket (bind refused, limits, a sandbox), with the reason passed to [failed]:
         * the caller falls back to the portable socket. Programming errors (a malformed [addr]) still throw.
         */
        public fun openOrNull(
            addr: ByteArray,
            flags: Int,
            failed: (Throwable) -> Unit = {},
        ): KslUdpSocket? =
            try {
                open(addr, flags)
            } catch (e: KslException) {
                failed(e)
                null
            } catch (e: kotlinx.io.IOException) {
                failed(e)
                null
            }

        /**
         * The system error number of a failed [send] or [receive] ([KslException.Internal.alert]), or null for any other
         * exception: callers above this module classify socket errors without importing `kuicksilver-native`.
         */
        public fun errnoOf(e: Throwable): Int? = (e as? KslException.Internal)?.alert

        /** Encodes an IPv4 (4 bytes) or IPv6 (16 bytes) address and port into the `ADDR_LEN`-byte wire form. */
        public fun encodeAddress(
            ip: ByteArray,
            port: Int,
        ): ByteArray {
            require(ip.size == 4 || ip.size == 16) { "4 or 16 address bytes" }
            require(port in 0..65535)
            val a = ByteArray(ADDR_LEN)
            a[0] =
                if (ip.size ==
                    4
                ) {
                    4
                } else {
                    6
                }
            ; a[1] = (port ushr 8).toByte()
            a[2] = port.toByte()
            ip.copyInto(a, 3)
            return a
        }

        public fun portOf(addr: ByteArray): Int = ((addr[1].toInt() and 0xff) shl 8) or (addr[2].toInt() and 0xff)

        /** The 4 or 16 address bytes of an encoded address. */
        public fun ipOf(addr: ByteArray): ByteArray = addr.copyOfRange(3, if (addr[0].toInt() == 4) 7 else 19)

        private fun be32(
            b: ByteArray,
            off: Int,
        ): Int =
            ((b[off].toInt() and 0xff) shl 24) or ((b[off + 1].toInt() and 0xff) shl 16) or ((b[off + 2].toInt() and 0xff) shl 8) or
                (b[off + 3].toInt() and 0xff)
    }
}
