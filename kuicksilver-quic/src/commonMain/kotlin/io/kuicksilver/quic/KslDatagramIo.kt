// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    ExperimentalKuicksilverApi::class,
    InternalKuicksilverApi::class,
    kotlin.concurrent.atomics.ExperimentalAtomicApi::class,
)

package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.tls.KslUdpSocket
import io.kuicksilver.tls.KslUdpWaiter
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield

/**
 * The accelerated transport (ADR-0006): one [KslUdpSocket] of `ksl` on Linux, Android, Apple and Windows. Batches go to C as the
 * slots' own [PacketBuffer]s (no copy in Kotlin); GSO runs, GRO splitting, per-datagram ECN and DF probe mode happen there.
 *
 * `receive` blocks a thread of [receiveThreads] ([UdpThreads]) in 100 ms slices, returning it between slices, until a datagram arrives or the socket is closed
 * ([receiveNow] takes datagrams on the caller's thread instead, for the loop while datagrams keep coming; in a [ReceiveGroup]
 * many sockets wait on one thread); peers' addresses
 * come back as the same [InetSocketAddress] instance for the same 20 address bytes (a 64-entry cache), so the core's path lookup
 * compares by reference. [capabilities] follow the kernel: GSO or ECN the kernel refused mid-way (EIO/EINVAL, handled in C
 * without loss) drop out of the reported capabilities on the next refresh (every [REFRESH] sends or a short send). Bound to a
 * wildcard address, the socket reports the address each datagram arrived at ([PacketBatch.localAddress]) and sends a slot from
 * the local address it names (IP_PKTINFO / IPV6_PKTINFO): a reply on a multi-address host, a VIP or behind IPVS-DR leaves from the
 * address the client sent to, not from the one the route picks (RFC 9000 section 9).
 *
 * Bound to a wildcard (0.0.0.0 or `::`) where the dual-stack socket's IPv4 half gets no DF for a lasting reason (RFC 9000 section
 * 14), the socket is two in `ksl` on one port ([KslUdpSocket.SPLIT]: IPV6_V6ONLY on `::` and AF_INET on 0.0.0.0), and both
 * families keep DF; it is still one socket here, so a peer stays on the one of its family and paths, migration and the
 * preferred address work as on the dual-stack socket. Where only one family can have DF ([KslUdpSocket.V4_ONLY],
 * [KslUdpSocket.V6_ONLY]), the other is the family without DF ([noDfFamily]), whose slots are reported ([takeDfRefusals])
 * and lost.
 */
internal class KslDatagramIo private constructor(
    private val socket: KslUdpSocket,
    granted: Int = socket.grantedFlags,
    /** Which refusals of this socket were logged ([refusalToLog]); one for the socket and its [sender]s. */
    private val refusalLog: RefusalLog = RefusalLog(),
) : BlockingReceive(),
    UnreachableReports,
    DirectReceive,
    GroupReceive,
    NonSuspendingSend,
    ZonelessAddresses,
    EmsgsizeReports,
    PacketTooBigSource,
    DfFamilyRestricted {
    override val localAddress: InetSocketAddress = inetOf(socket.localAddress, 0)

    /** IPv6 where the socket is AF_INET for want of DF on the dual-stack socket's IPv4 half ([KslUdpSocket.V4_ONLY]), else null. */
    override val noDfFamily: IpFamily? = noDfFamilyOf(granted)

    override val noDontFragmentFamily: IpFamily? get() = noDfFamily

    /** Destinations a send skipped for want of DF ([trySend]), taken by the endpoint loop after each batch. */
    private val dfRefused = ArrayList<InetSocketAddress>(2)

    override fun takeDfRefusals(): List<InetSocketAddress> {
        if (dfRefused.isEmpty()) return emptyList()
        val out = dfRefused.toList()
        dfRefused.clear()
        return out
    }

    private val caps = MutableStateFlow(capsOf())
    override val capabilities: StateFlow<IoCapabilities> get() = caps

    private fun capsOf(): IoCapabilities {
        val f = socket.grantedFlags
        val gso = socket.gsoMaxSegments
        return IoCapabilities(
            ecnSend = f and KslUdpSocket.ECN != 0,
            ecnReceive = f and KslUdpSocket.ECN != 0,
            gsoMaxSegments =
                if (gso >
                    1
                ) {
                    gso
                } else {
                    1
                },
            gro = f and KslUdpSocket.GRO != 0,
            df = f and KslUdpSocket.DF != 0,
            batch = socket.batch,
        )
    }

    private fun refreshCaps() {
        val c = capsOf()
        val old = caps.value
        if (c.ecnSend != old.ecnSend ||
            c.gsoMaxSegments != old.gsoMaxSegments ||
            c.gro != old.gro
        ) {
            caps.value = c
        }
    }

    /** The arrays one [PacketBatch] hands to C, built once per batch (and per start slot) and reused. */
    private class Slots(
        val batch: PacketBatch,
        val from: Int,
    ) {
        val n = batch.capacity - from
        val bufs: Array<PacketBuffer> = Array(n) { batch.buffer(from + it) }
        val lens = IntArray(n)
        val addrs = ByteArray(n * KslUdpSocket.ADDR_LEN)
        val ecn = ByteArray(n)

        /** Our address per slot (KSL_UDP_PKTINFO): the destination a datagram arrived at, the source one leaves from. */
        val locals = ByteArray(n * KslUdpSocket.ADDR_LEN)
    }

    /** The socket reports each datagram's destination and sends from a named source: a wildcard bind (RFC 9000 section 9). */
    private val pktinfo = socket.grantedFlags and KslUdpSocket.PKTINFO != 0

    private var rx: Slots? = null
    private var tx: Slots? = null

    private fun rxSlots(b: PacketBatch): Slots {
        val s = rx
        if (s != null && s.batch === b &&
            s.from == b.count
        ) {
            return s
        }
        return Slots(b, b.count).also { rx = it }
    }

    private fun txSlots(b: PacketBatch): Slots {
        val s = tx
        if (s != null && s.batch === b &&
            s.from == 0
        ) {
            return s
        }
        return Slots(b, 0).also { tx = it }
    }

    // peers seen on receive (and the destinations of Packet Too Big messages, taken between two receives): 64 entries of 20 bytes,
    // round-robin replacement; the same bytes answer the same instance. The receiver's only: no lock guards it
    private val peerKeys = ByteArray(PEERS * KslUdpSocket.ADDR_LEN)
    private val peers = arrayOfNulls<InetSocketAddress>(PEERS)
    private var peerNext = 0

    private fun peerOf(
        addrs: ByteArray,
        off: Int,
    ): InetSocketAddress {
        for (k in 0 until PEERS) {
            val p = peers[k] ?: break
            if (same(peerKeys, k * KslUdpSocket.ADDR_LEN, addrs, off)) return p
        }
        val slot = peerNext
        peerNext = (peerNext + 1) % PEERS
        addrs.copyInto(peerKeys, slot * KslUdpSocket.ADDR_LEN, off, off + KslUdpSocket.ADDR_LEN)
        return inetOf(addrs, off).also { peers[slot] = it }
    }

    // destinations on send: the last 4 instances by identity
    private val destKeys = arrayOfNulls<InetSocketAddress>(4)
    private val destBytes = ByteArray(4 * KslUdpSocket.ADDR_LEN)
    private var destNext = 0

    private fun encodeInto(
        a: InetSocketAddress,
        out: ByteArray,
        off: Int,
    ) {
        for (k in 0 until 4) {
            if (destKeys[k] ===
                a
            ) {
                destBytes.copyInto(out, off, k * KslUdpSocket.ADDR_LEN, (k + 1) * KslUdpSocket.ADDR_LEN)
                return
            }
        }
        val ip = a.ipBytesNoDns() ?: throw IllegalArgumentException("not an IP address: ${a.hostname}") // connect resolved the name once
        val enc = KslUdpSocket.encodeAddress(ip, a.port)
        val slot = destNext
        destNext = (destNext + 1) % 4
        enc.copyInto(destBytes, slot * KslUdpSocket.ADDR_LEN)
        destKeys[slot] = a
        enc.copyInto(out, off)
    }

    // our addresses the datagrams arrived at (receive side only): a few per host, 8 entries; the same bytes answer the same instance
    private val localKeys = ByteArray(LOCALS * KslUdpSocket.ADDR_LEN)
    private val localsSeen = arrayOfNulls<InetSocketAddress>(LOCALS)
    private var localNext = 0

    private fun localOf(
        a: ByteArray,
        off: Int,
    ): InetSocketAddress? {
        if (a[off].toInt() == 0) return null // unknown
        for (k in 0 until LOCALS) {
            val p = localsSeen[k] ?: break
            if (same(localKeys, k * KslUdpSocket.ADDR_LEN, a, off)) return p
        }
        val slot = localNext
        localNext = (localNext + 1) % LOCALS
        a.copyInto(localKeys, slot * KslUdpSocket.ADDR_LEN, off, off + KslUdpSocket.ADDR_LEN)
        return inetOf(a, off).also { localsSeen[slot] = it }
    }

    // sources on send (send side only; the receiver's cache above is another thread's): the last 4 instances by identity, as destKeys
    private val srcKeys = arrayOfNulls<InetSocketAddress>(4)
    private val srcBytes = ByteArray(4 * KslUdpSocket.ADDR_LEN)
    private var srcNext = 0

    /** [a] as a source entry at [off]; family 0 for null or a host name. */
    private fun encodeLocalInto(
        a: InetSocketAddress?,
        out: ByteArray,
        off: Int,
    ) {
        if (a != null) {
            for (k in 0 until 4) {
                if (srcKeys[k] === a) {
                    srcBytes.copyInto(out, off, k * KslUdpSocket.ADDR_LEN, (k + 1) * KslUdpSocket.ADDR_LEN)
                    return
                }
            }
            val ip = a.ipBytesNoDns()
            if (ip != null) {
                val enc = KslUdpSocket.encodeAddress(ip, a.port)
                val slot = srcNext
                srcNext = (srcNext + 1) % 4
                enc.copyInto(srcBytes, slot * KslUdpSocket.ADDR_LEN)
                srcKeys[slot] = a
                enc.copyInto(out, off)
                return
            }
        }
        out.fill(0, off, off + KslUdpSocket.ADDR_LEN)
    }

    /** Set by [interruptReceive]: the receive in flight returns 0 after its current wait slice. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private val interrupted = kotlin.concurrent.atomics.AtomicInt(0)

    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    override suspend fun receive(into: PacketBatch): Int {
        if (into.count >= into.capacity) return 0
        interrupted.store(0) // left by a receive that returned with datagrams before it looked
        val s = rxSlots(into)
        val n =
            receiveInSlices(
                receiveThreads,
                { socket.isClosed },
                stop = { interrupted.exchange(0) != 0 },
            ) { defunctAware { socket.receive(s.bufs, s.lens, s.addrs, s.ecn, s.n, 100, if (pktinfo) s.locals else null) } }
        return handOut(into, s, n)
    }

    /** What the kernel queued, on the calling thread, never waiting ([receiveNow] with no wait). */
    override fun receiveQueued(into: PacketBatch): Int = receiveNow(into, 0)

    override val receiveEnded: Boolean get() = socket.isClosed

    /** `ksl`'s wait for many sockets ([KslUdpWaiter]): one thread for the group instead of [receive]'s for this socket. */
    override fun openGroupWait(): GroupWait? = KslUdpWaiter.openOrNull()?.let(::KslGroupWait)

    private class KslGroupWait(
        private val waiter: KslUdpWaiter,
    ) : GroupWait {
        private val kernel = ArrayList<KslUdpSocket>()

        override fun await(
            sockets: List<GroupReceive>,
            n: Int,
            ready: ByteArray,
        ) {
            kernel.clear()
            for (i in 0 until n) kernel += (sockets[i] as KslDatagramIo).socket
            waiter.wait(kernel, n, ready, -1)
        }

        override fun wake() = waiter.wake()

        override fun close() = waiter.close()
    }

    /**
     * The receive in flight returns 0 once its current native wait (a slice of at most 100 ms) ends without a datagram; one
     * that brings datagrams returns them at once, as always. `ksl` has no wake-up for a blocked receive short of a shutdown.
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    override fun interruptReceive() {
        interrupted.store(1)
    }

    /** On the calling thread: the loop's direct path (runtime.BatchReceiver), so no hand-off to [receiveThreads] and back. */
    override fun receiveNow(
        into: PacketBatch,
        waitMs: Int,
    ): Int {
        if (into.count >= into.capacity) return 0
        val s = rxSlots(into)
        return handOut(
            into,
            s,
            defunctAware { socket.receive(s.bufs, s.lens, s.addrs, s.ecn, s.n, waitMs, if (pktinfo) s.locals else null) },
        )
    }

    private fun handOut(
        into: PacketBatch,
        s: Slots,
        n: Int,
    ): Int {
        val from = s.from
        for (i in 0 until n) {
            into.setLength(from + i, s.lens[i])
            into.setAddress(from + i, peerOf(s.addrs, i * KslUdpSocket.ADDR_LEN))
            if (pktinfo) into.setLocalAddress(from + i, localOf(s.locals, i * KslUdpSocket.ADDR_LEN))
            into.setEcn(from + i, ecnOf(s.ecn[i].toInt()))
        }
        return n
    }

    override suspend fun send(batch: PacketBatch): Int = trySend(batch)

    private val ptbQuote = ByteArray(KslUdpSocket.PTB_QUOTE)
    private val ptbMeta = IntArray(2)
    private val ptbDst = ByteArray(KslUdpSocket.ADDR_LEN)

    /**
     * Hands [sink] the ICMP Packet Too Big messages the socket queued since the last call, at most [PTB_PER_DRAIN] (Linux and Android
     * with DF; none elsewhere): the quoted start of our datagram (valid for [sink]'s call only), its length, the datagram's
     * destination and the MTU the message reports. Spoofable hints the core validates (RFC 8899 section 4.6). The loop's thread only.
     */
    override fun drainPacketTooBig(sink: (quote: ByteArray, len: Int, dst: InetSocketAddress, mtu: Int) -> Unit) {
        for (k in 0 until PTB_PER_DRAIN) {
            if (!socket.takePacketTooBig(ptbQuote, ptbMeta, ptbDst)) return
            sink(ptbQuote, ptbMeta[0], peerOf(ptbDst, 0), ptbMeta[1])
        }
    }

    private val unreachDst = ByteArray(KslUdpSocket.ADDR_LEN)
    private val unreachQuote = ByteArray(KslUdpSocket.PTB_QUOTE)
    private val unreachInfo = IntArray(2)

    /** Tests: the reports in place of the socket's (only Linux and Android queue any). */
    internal var unreachableForTest: ((dst: ByteArray, quote: ByteArray, info: IntArray) -> Boolean)? = null

    override fun takeUnreachable(): Unreachable? {
        if (!(unreachableForTest ?: socket::takeUnreachable)(unreachDst, unreachQuote, unreachInfo)) return null
        // never through peerOf: its cache is the receiver's, and a report may be taken while another thread receives
        val to = inetOf(unreachDst, 0)
        return Unreachable(to, unreachInfo[1] == KslUdpSocket.UNREACH_PORT, unreachQuote.copyOf(unreachInfo[0]))
    }

    private val emsgLast = IntArray(1)
    private var emsgSeen = 0L

    /** [noteRefused] saw refusals since the last [takeEmsgsize]: an EMSGSIZE is one of them, so without any there is none to ask for. */
    private var emsgMayHaveMoved = false

    /**
     * The length of the latest datagram the kernel refused as too large (EMSGSIZE) since the previous call, or 0 (every accelerated
     * socket). The loop asks after each connection's send, so the refusal belongs to that connection; a CONNECT-UDP tunnel asks
     * after each payload ([EmsgsizeReports]). The sender's thread only.
     */
    override fun takeEmsgsize(): Int {
        if (!emsgMayHaveMoved) return 0
        emsgMayHaveMoved = false
        val n = socket.emsgsize(emsgLast)
        if (n == emsgSeen) return 0
        emsgSeen = n
        return emsgLast[0]
    }

    private val refusedErrno = IntArray(1)
    private var refusedSeen = 0L
    private var refused = 0

    /**
     * After a send that answered for [sent] slots of [batch] (0: it threw): notes how many of them the system refused. The slots
     * lost for want of DF are among the socket's refusals too and are reported on their own ([takeDfRefusals]).
     */
    private fun noteRefused(
        batch: PacketBatch,
        sent: Int,
    ) {
        val n = socket.refused(refusedErrno)
        var d = (n - refusedSeen).toInt()
        refused = 0
        if (d <= 0) return
        refusedSeen = n
        emsgMayHaveMoved = true
        val noDf = noDfFamily
        if (noDf != null) for (i in 0 until sent) if (batch.address(i)?.let(::ipFamilyOf) == noDf) d--
        if (sent > 0) refused = d.coerceIn(0, sent)
    }

    override fun takeRefused(): Int = refused.also { refused = 0 }

    override fun refusalToLog(): Int {
        val errno = refusedErrno[0]
        return if (errno != 0 && refusalLog.first(errno)) errno else 0
    }

    private var sends = 0

    override fun trySend(batch: PacketBatch): Int {
        val n = batch.count
        if (n == 0) return 0
        val s = txSlots(batch)
        var anyLocal = false
        val noDf = noDfFamily
        for (i in 0 until n) {
            s.lens[i] = batch.length(i)
            val to = batch.address(i) ?: throw IllegalArgumentException("slot $i has no address")
            // no DF towards that family (an AF_INET socket: IPv6): reported, and lost in C (a family the socket cannot reach is a
            // lost slot there), the rest of the batch goes on
            if (noDf != null && ipFamilyOf(to) == noDf) dfRefused += to
            encodeInto(to, s.addrs, i * KslUdpSocket.ADDR_LEN)
            s.ecn[i] =
                batch.ecn(i).ordinalCode().toByte()
            if (pktinfo) {
                val l = batch.localAddress(i)
                if (l != null) anyLocal = true
                encodeLocalInto(l, s.locals, i * KslUdpSocket.ADDR_LEN)
            }
        }
        // no source named (a client, a batch of the socket's own choice): the plain send, no array crosses to C
        var sent = 0
        try {
            sent = defunctAware { socket.send(s.bufs, s.lens, s.addrs, s.ecn, n, if (anyLocal) s.locals else null) }
        } finally {
            noteRefused(batch, sent)
        }
        if (++sends and (REFRESH - 1) == 0 || sent < n) refreshCaps()
        return sent
    }

    /**
     * Runs a socket call; a failure whose errno means the socket is gone (iOS takes the sockets of a suspended app, an interface
     * went down) becomes [SocketDefunctException], so the loop reports a lost path instead of failing the endpoint or retrying
     * a dead socket. Other failures pass unchanged.
     */
    private inline fun <R> defunctAware(call: () -> R): R =
        try {
            call()
        } catch (e: Exception) {
            val errno = KslUdpSocket.errnoOf(e)
            if (errno != null && !socket.isClosed &&
                isDefunctErrno(errno)
            ) {
                throw SocketDefunctException("socket defunct: ${e.message}", errno, e)
            }
            throw e
        }

    /** Marks are per datagram: the core stops marking the failed path itself, so one peer that bleaches ECN does not turn it off for every connection on this socket. */
    override fun disableEcnMarking() {}

    override val linkLocalDropped: Long get() = socket.linkLocalDropped

    override fun close() {
        socket.linkLocalDropped // read once more: the endpoint's stats outlive the socket
        socket.close()
    }

    /**
     * A send-only view of this socket for another thread ([KslUdpSocket.sender]): the same port and capabilities, its own send
     * scratch and caches. Its `receive` fails; this socket's receiver alone reads. Closing it leaves this socket open.
     */
    internal fun sender(): KslDatagramIo = KslDatagramIo(socket.sender(), refusalLog = refusalLog)

    internal fun statsForTest(): KslUdpSocket.Stats = socket.stats

    /** The kernel descriptor (tests: socket options, fault injection). */
    internal val fdForTest: Int get() = socket.fd

    /** True when the kernel granted SO_REUSEPORT with flow hashing (Linux, Android; never Apple or Windows): several loops may share the port. */
    internal val reusePortGranted: Boolean get() = socket.grantedFlags and KslUdpSocket.REUSEPORT != 0

    companion object {
        private const val PEERS = 64
        private const val LOCALS = 8
        private const val REFRESH = 256

        /**
         * The family without DF of a socket granted [flags]: IPv6 on an AF_INET socket opened for want of DF
         * ([KslUdpSocket.V4_ONLY]), IPv4 on an IPv6-only one ([KslUdpSocket.V6_ONLY]); none on a split socket.
         */
        internal fun noDfFamilyOf(flags: Int): IpFamily? =
            when {
                flags and KslUdpSocket.V4_ONLY != 0 -> IpFamily.V6
                flags and KslUdpSocket.V6_ONLY != 0 -> IpFamily.V4
                else -> null
            }

        /**
         * Tests: [socket] read as if granted [granted]: [KslUdpSocket.V4_ONLY] on a real AF_INET socket, which is what the DF
         * fallback opens, since no host here refuses DF on a dual-stack socket's IPv4 half (the C tests reach that through seams).
         */
        internal fun wrapForTest(
            socket: KslUdpSocket,
            granted: Int,
        ): KslDatagramIo = KslDatagramIo(socket, granted)

        /** Packet Too Big messages taken per [drainPacketTooBig]: the ring in ksl holds 16. */
        internal const val PTB_PER_DRAIN = 16

        /**
         * Opens the accelerated socket on [local]; null where `ksl_udp` cannot open its socket or the address cannot be
         * resolved. A single socket (no [reusePort]) the kernel refuses (a sandbox, limits), or a process whose
         * loopback probe failed ([KslUdpSocket.unsupportedReason]), also answers null: the caller takes the portable
         * socket, said once per process to [logger] at [LogLevel.Warn], unless only the port was refused, for one in use say
         * (at [LogLevel.Debug] then); [refused] gets that refusal: a refused bind is a
         * `kotlinx.io.IOException`, another failure of `ksl` a `KslException`, a process whose loopback probe failed or a
         * socket the system gave no DF an [Unavailable] that is [Unavailable.permanent] (neither changes for the process;
         * [Unavailable.noDf] tells the second). With [reusePort] (`loops` above 1, which has no portable socket to
         * take) nothing is logged: a refused bind is thrown, [refused] gets every other reason and the caller names it in its
         * own failure. [portableNext]: whether the caller takes the portable socket next, as the
         * warning says; false for a Kotlin/Native server, which has none. [configure] sees the bound socket's descriptor
         * before any datagram (Android binds it to a network); if it throws, the socket is closed. [wildcardIpv4Only]: 0.0.0.0
         * is every IPv4 address and no IPv6 one ([KslUdpSocket.INET]), as [QuicEndpointConfig.wildcardIpv4Only] says; a
         * `libksl` that does not know it (an older one, `kuicksilver.native.path`) gives no socket.
         */
        fun open(
            local: InetSocketAddress,
            reusePort: Boolean = false,
            logger: KuicksilverLogger = KuicksilverLogger.Default,
            refused: (Throwable) -> Unit = {},
            portableNext: Boolean = true,
            wildcardIpv4Only: Boolean = false,
            configure: (fd: Int) -> Unit = {},
        ): KslDatagramIo? {
            val unsupported = unsupportedReason()
            if (unsupported != null) {
                // the loopback probe failed (a sandbox refusing every bind): the portable socket, said once like a refused bind
                if (!reusePort) {
                    warnFallback(logger) {
                        if (portableNext) {
                            "accelerated UDP socket unavailable ($unsupported); using the portable socket"
                        } else {
                            "accelerated UDP socket unavailable ($unsupported); no QUIC server without it"
                        }
                    }
                }
                refused(Unavailable("the accelerated UDP socket is unavailable in this process ($unsupported)", permanent = true))
                return null
            }
            // the address itself fails, as it would for the portable socket: an address error, not a refusal of ksl. Ktor's
            // resolveAddress() answers null on the JVM but throws on Kotlin/Native: a PosixException built from errno after
            // getaddrinfo failed, whose errno is stale (getaddrinfo reports through its return code; the iOS simulator said
            // ENOTCONN), kept only as the cause
            val ip =
                try {
                    addressResolver(local)
                } catch (e: Exception) {
                    refused(kotlinx.io.IOException("the bind address $local could not be resolved to an IP address", e))
                    return null
                } ?: run {
                    refused(kotlinx.io.IOException("the bind address $local could not be resolved to an IP address"))
                    return null
                }
            val inet = wildcardIpv4Only && isIpv4Wildcard(ip)
            val flags =
                KslUdpSocket.ECN or KslUdpSocket.GSO or KslUdpSocket.GRO or KslUdpSocket.DF or KslUdpSocket.PKTINFO or
                    (if (reusePort) KslUdpSocket.REUSEPORT else 0) or (if (datagramIoSplitForTest) KslUdpSocket.SPLIT else 0) or
                    (if (inet) KslUdpSocket.INET else 0)
            val addr = KslUdpSocket.encodeAddress(ip, local.port)
            val socket =
                socketOpener(addr, flags) { e ->
                    if (reusePort) throw e // loops > 1 must see why the shared port failed
                    refused(e)
                    if (local.port != 0 && opensOnAnotherPort(ip, flags)) {
                        // the port is taken or not allowed, as it is for the portable socket: the caller's bind fails with it, or
                        // it takes another port (a server's TCP + UDP pair)
                        logger.emit(LogLevel.Debug) { "UDP port ${local.port} on $local is not available (${e.message})" }
                        return@socketOpener
                    }
                    warnFallback(logger) {
                        if (portableNext) {
                            "accelerated UDP socket refused on $local (${e.message}); using the portable socket"
                        } else {
                            "accelerated UDP socket refused on $local (${e.message}); no QUIC server without it"
                        }
                    }
                } ?: return null
            // no DF, no QUIC (RFC 9000 section 14): a socket the system gave no DF is not used; the portable socket decides
            if (socket.grantedFlags and KslUdpSocket.DF == 0) {
                socket.close()
                if (!reusePort) {
                    warnFallback(logger) {
                        if (portableNext) {
                            "accelerated UDP socket on $local got no Don't Fragment; trying the portable socket"
                        } else {
                            "accelerated UDP socket on $local got no Don't Fragment; no QUIC server without it"
                        }
                    }
                }
                refused(Unavailable("the system granted the accelerated UDP socket no Don't Fragment", permanent = true, noDf = true))
                return null
            }
            if (inet && socket.grantedFlags and KslUdpSocket.INET == 0) {
                socket.close()
                if (!reusePort) {
                    warnFallback(logger) {
                        "accelerated UDP socket on $local not used: this libksl cannot open 0.0.0.0 for IPv4 alone" +
                            if (portableNext) "; trying the portable socket" else ""
                    }
                }
                refused(Unavailable("the loaded libksl cannot open 0.0.0.0 for IPv4 alone", permanent = true))
                return null
            }
            // DF in DO mode on a half (KslUdpSocket.DF_DO: probe mode refused, or Apple's DF bit) is DF too; a forged ICMP message
            // can then make the system refuse sends, which the EMSGSIZE count reports and the endpoint loop turns into a failed path
            try {
                configure(socket.fd)
                if (socket.fd2 >= 0) configure(socket.fd2) // a split socket's AF_INET descriptor (Android binds both to its network)
            } catch (e: Throwable) {
                socket.close()
                throw e
            }
            // a split socket (KSL_UDP_SPLIT) says so ([SplitSocketLog]), with the numeric text of its address as ksl reports it
            if (socket.grantedFlags and KslUdpSocket.SPLIT != 0) {
                val a = socket.localAddress
                SplitSocketLog.emit(
                    logger,
                    if (a[0].toInt() ==
                        4
                    ) {
                        ipv4Text(a, 3)
                    } else {
                        ipv6Text(a, 3)
                    },
                    ((a[1].toInt() and 0xff) shl 8) or (a[2].toInt() and 0xff),
                )
            }
            return KslDatagramIo(socket)
        }

        /**
         * Whether the accelerated socket opens on [ip] with a port of the system's choice: the refusal of a fixed port was then
         * about that port. The system's error is no common number for it (`EADDRINUSE`, WSA codes, `EACCES` below 1024).
         */
        private fun opensOnAnotherPort(
            ip: ByteArray,
            flags: Int,
        ): Boolean = socketOpener(KslUdpSocket.encodeAddress(ip, 0), flags) {}?.also { it.close() } != null

        /** Whether [ip] is 0.0.0.0. */
        internal fun isIpv4Wildcard(ip: ByteArray): Boolean = ip.size == 4 && ip.all { it == 0.toByte() }

        /**
         * Why [open] answered null without a failure of its own: [permanent] when it stays so for the process (the loopback
         * probe failed, the system grants the socket no DF), so a socket the caller cannot use instead is lastingly without DF.
         */
        internal class Unavailable(
            message: String,
            val permanent: Boolean,
            /** The socket opened but the system granted it no Don't Fragment (a seccomp filter): no QUIC on it. */
            val noDf: Boolean = false,
        ) : Exception(message)

        @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
        private val fallbackWarned = kotlin.concurrent.atomics.AtomicBoolean(false)

        /** The fallback to the portable socket, said once per process at [LogLevel.Warn]. */
        @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
        private inline fun warnFallback(
            logger: KuicksilverLogger,
            line: () -> String,
        ) {
            if (fallbackWarned.compareAndSet(false, true)) logger.emit(LogLevel.Warn, message = line)
        }

        /** Lets a test see the once-per-process warning again. */
        @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
        internal fun resetFallbackWarningForTest() {
            fallbackWarned.store(false)
        }

        /** Why the accelerated socket cannot work in this process ([KslUdpSocket.unsupportedReason]); a test replaces it. */
        internal var unsupportedReason: () -> String? = { KslUdpSocket.unsupportedReason }

        /**
         * The bind address's IP bytes, null when it does not resolve (the JVM); on Kotlin/Native a name that does not resolve
         * throws instead ([open] takes either as the address error). [addressLookup] by default; its own hook, so a bind test
         * can make the bind address unresolvable without touching the connect targets of other endpoints in the process.
         */
        @kotlin.concurrent.Volatile
        internal var addressResolver: (InetSocketAddress) -> ByteArray? = { addressLookup(it) }

        /** Opens the `ksl` socket or answers null with the reason; a test replaces it to inject a refusal. */
        internal var socketOpener: (
            ByteArray,
            Int,
            (Throwable) -> Unit,
        ) -> KslUdpSocket? = { a, f, failed -> KslUdpSocket.openOrNull(a, f, failed) }

        /**
         * Runs blocking [slice]s (each waits at most ~100 ms and answers 0 when nothing arrived) on [blocking] until one returns
         * a count, or answers 0 once [stop] says so between slices. Each slice is its own dispatch, for a caller on [blocking] too,
         * so an idle socket hands its thread back between slices instead of pinning one of the shared threads
         * ([UdpThreads.shared]) for its lifetime (past 64 such sockets new receivers never ran).
         */
        internal suspend fun receiveInSlices(
            blocking: kotlinx.coroutines.CoroutineDispatcher,
            closed: () -> Boolean,
            stop: () -> Boolean = { false },
            slice: () -> Int,
        ): Int {
            while (true) {
                if (closed()) throw IllegalStateException("datagram io closed")
                if (stop()) return 0
                val r = withContext(blocking) { slice() }
                if (r != 0) return r
                // a caller on [blocking] itself: withContext to the same dispatcher runs on without giving the thread back
                yield()
            }
        }

        private fun same(
            a: ByteArray,
            ao: Int,
            b: ByteArray,
            bo: Int,
        ): Boolean {
            for (i in 0 until KslUdpSocket.ADDR_LEN) {
                if (a[ao + i] !=
                    b[bo + i]
                ) {
                    return false
                }
            }
            return true
        }

        private fun ecnOf(code: Int): Ecn =
            when (code and 3) {
                1 -> Ecn.Ect1
                2 -> Ecn.Ect0
                3 -> Ecn.Ce
                else -> Ecn.NotEct
            }

        private fun Ecn.ordinalCode(): Int =
            when (this) {
                Ecn.NotEct -> 0
                Ecn.Ect1 -> 1
                Ecn.Ect0 -> 2
                Ecn.Ce -> 3
            }

        /** The ktor address of an encoded one: numeric host text and the port. */
        internal fun inetOf(
            a: ByteArray,
            off: Int,
        ): InetSocketAddress {
            val port = ((a[off + 1].toInt() and 0xff) shl 8) or (a[off + 2].toInt() and 0xff)
            return InetSocketAddress(if (a[off].toInt() == 4) ipv4Text(a, off + 3) else ipv6Text(a, off + 3), port)
        }

        private fun ipv4Text(
            a: ByteArray,
            off: Int,
        ): String =
            "${a[off].toInt() and 0xff}.${a[off + 1].toInt() and 0xff}.${a[off + 2].toInt() and 0xff}.${a[off + 3].toInt() and 0xff}"

        /** RFC 5952 text ([ipText]): lower-case hex groups, the longest run of two or more zero groups collapsed to `::`. */
        internal fun ipv6Text(
            a: ByteArray,
            off: Int,
        ): String = ipText(a, off, 16)
    }
}
