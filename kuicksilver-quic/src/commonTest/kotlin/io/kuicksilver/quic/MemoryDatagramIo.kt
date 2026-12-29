// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.toByteArray
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.yield
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.concurrent.atomics.update

/**
 * An in-memory UDP "network" (all platforms, no sockets): datagrams are routed to the [MemoryDatagramIo] bound to their
 * destination address, or dropped.
 *
 * Safe for several threads at once: endpoints with several loops (`loops = 2`, dispatched groups, supplied dispatchers)
 * open, close and send on their own threads while the test thread cuts addresses and reads the counters. The socket table
 * and the cut set are copied on write, the tables' snapshots made shareable before they are published
 * (io.kuicksilver.native.SharedMap; a set needs no such step), the counters are atomic (MemoryNetworkConcurrencyTest).
 */
@OptIn(ExperimentalKuicksilverApi::class, ExperimentalAtomicApi::class)
internal class MemoryNetwork {
    private val sockets = io.kuicksilver.native.SharedMap<InetSocketAddress, MemoryDatagramIo>()
    private val cut = AtomicReference<Set<InetSocketAddress>>(emptySet())
    private val droppedCount = AtomicLong(0)

    /** Datagrams whose destination had no socket (or was cut). */
    val dropped: Long get() = droppedCount.load()

    /** Largest datagram the network carries; bigger ones vanish (DF, no ICMP). */
    @kotlin.concurrent.Volatile
    var mtu: Int = 65_535

    /** A datagram for which this answers true is lost (set by the test thread, read by the loops). */
    @kotlin.concurrent.Volatile
    var lose: ((from: InetSocketAddress, to: InetSocketAddress, bytes: ByteArray) -> Boolean)? = null

    /** Set: it loses, doubles, delays and reorders the datagrams, by its seed (a [io.kuicksilver.testkit.virtualTest]'s, on its thread). */
    @kotlin.concurrent.Volatile
    var path: io.kuicksilver.testkit.SeededPath? = null

    /** Binds a socket at [local]; a [deaf] one never delivers what it receives (a dead path). */
    fun open(
        local: InetSocketAddress,
        deaf: Boolean = false,
        df: Boolean = false,
    ): MemoryDatagramIo {
        val io = MemoryDatagramIo(this, local, deaf, df)
        sockets.update { it + (local to io) }
        return io
    }

    /** From now on nothing reaches [addr] and nothing it sends arrives (the address went dark). */
    fun cut(addr: InetSocketAddress) {
        cut.update { it + addr }
    }

    fun uncut(addr: InetSocketAddress) {
        cut.update { it - addr }
    }

    /**
     * One address's way in once [hold] was called for it: a FIFO that keeps what comes while held and, once released, hands
     * everything on in the order it came, so no later datagram overtakes a kept one (the loops send while the test thread
     * releases). One drainer at a time ([draining]); a sender that finds it taken leaves its datagram to that drainer, which
     * looks again after it lets go.
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private class Hold {
        val queue = Channel<Pair<InetSocketAddress, ByteArray>>(Channel.UNLIMITED)

        /** Released: what comes is handed on at once, behind what is still queued. */
        @kotlin.concurrent.Volatile
        var open = false

        /** Datagrams kept since the hold began (none lost). */
        val kept = MutableStateFlow(0)
        val draining =
            kotlin.concurrent.atomics
                .AtomicInt(0)
    }

    // copied on write: the loops read it while the test thread changes it; an address stays once held, so its order stays
    private val holds = io.kuicksilver.native.SharedMap<InetSocketAddress, Hold>()

    /**
     * Runs in [release] once the hold of its address is lifted and before what it kept is handed on: a send of a loop that
     * comes then goes behind them. Before, the hold was lifted first: in sendDatagramUnderRejectSuspendsUntilSpace (CI run
     * 46945160767) a test thread descheduled there until a PTO fired let the client's probe, and all the packets the
     * server's answers to it clocked out, overtake the kept packets; the server then took those as duplicates below its
     * floor (RFC 9000 section 12.3) or could not decode their truncated packet numbers (section 17.1), and their DATAGRAMs
     * were lost for good (RFC 9221 section 5.2).
     */
    @kotlin.concurrent.Volatile
    internal var releaseHookForTest: ((InetSocketAddress) -> Unit)? = null

    /** From now on datagrams to [addr] wait (none lost) until [release]: a stalled return path that orders a test's steps. */
    fun hold(addr: InetSocketAddress) {
        var fresh = false
        holds.update { m ->
            fresh = addr !in m
            if (fresh) m + (addr to Hold()) else m
        }
        if (!fresh) {
            val h = holds.load().getValue(addr)
            h.kept.value = 0
            h.open = false // what is still queued from before stays behind the new hold, in order
        }
    }

    /** Returns once the hold of [addr] keeps [n] datagrams: what was sent to it while it was held. */
    suspend fun awaitHeld(
        addr: InetSocketAddress,
        n: Int,
    ) {
        checkNotNull(holds.load()[addr]?.takeIf { !it.open }) { "$addr is not held" }.kept.first { it >= n }
    }

    /**
     * Hands on what [hold] kept for [addr], in order, and lets later datagrams through again, never ahead of a kept one;
     * returns how many it kept. A sender already draining that address may deliver them instead, so the kept datagrams
     * can still be on their way to the inbox when this returns.
     */
    fun release(addr: InetSocketAddress): Int {
        val h = holds.load()[addr]?.takeIf { !it.open } ?: return 0
        h.open = true
        val n = h.kept.value
        releaseHookForTest?.invoke(addr)
        drain(addr, h)
        return n
    }

    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private fun drain(
        to: InetSocketAddress,
        h: Hold,
    ) {
        while (h.open) {
            if (!h.draining.compareAndSet(0, 1)) return // the drainer looks again after it lets go
            try {
                while (h.open) {
                    val (from, bytes) = h.queue.tryReceive().getOrNull() ?: break
                    receive(from, to, bytes)
                }
            } finally {
                h.draining.store(0)
            }
            @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
            if (h.queue.isEmpty) return // a sender that came after this looks for itself
        }
    }

    internal fun deliver(
        from: InetSocketAddress,
        to: InetSocketAddress,
        bytes: ByteArray,
    ) {
        val dark = cut.load()
        if (from in dark || to in dark || bytes.size > mtu || lose?.invoke(from, to, bytes) == true) {
            droppedCount.incrementAndFetch()
            return
        }
        path?.let { return it.convey(to) { arrive(from, to, bytes) } }
        arrive(from, to, bytes)
    }

    private fun arrive(
        from: InetSocketAddress,
        to: InetSocketAddress,
        bytes: ByteArray,
    ) {
        val h = holds.load()[to]
        if (h == null) {
            receive(from, to, bytes)
            return
        }
        if (!h.open) h.kept.update { n -> n + 1 }
        h.queue.trySend(from to bytes) // unlimited: never refused
        drain(to, h) // held: nothing goes; released: in order, behind what was kept
    }

    private fun receive(
        from: InetSocketAddress,
        to: InetSocketAddress,
        bytes: ByteArray,
    ) {
        val target = sockets.load()[to]
        if (target == null || target.closed || target.deaf) {
            droppedCount.incrementAndFetch()
            return
        }
        if (target.inbox.trySend(bytes to from).isSuccess) {
            target.receivedCount.incrementAndFetch()
        } else {
            droppedCount.incrementAndFetch() // a full receive buffer
        }
    }

    internal fun unbind(io: MemoryDatagramIo) {
        sockets.update { if (it[io.localAddress] === io) it - io.localAddress else it }
    }
}

/** One socket of a [MemoryNetwork]. */
@OptIn(ExperimentalKuicksilverApi::class, ExperimentalAtomicApi::class)
internal class MemoryDatagramIo internal constructor(
    private val net: MemoryNetwork,
    override val localAddress: InetSocketAddress,
    internal val deaf: Boolean,
    df: Boolean = false,
) : DatagramIo,
    QueuedReceive,
    DfFamilyRestricted {
    /**
     * Fault injection: the next send skips its first slot for want of DF (reported by [takeDfRefusals]) and then throws.
     * Taken by exactly one send, also when several threads send at once.
     */
    var refuseThenThrow: Boolean
        get() = refuseNext.load() != 0
        set(value) = refuseNext.store(if (value) 1 else 0)
    private val refuseNext = AtomicInt(0)
    private val dfRefused = AtomicReference(emptyList<InetSocketAddress>())
    override val noDfFamily: IpFamily? get() = null

    override fun takeDfRefusals(): List<InetSocketAddress> = dfRefused.exchange(emptyList())

    /** Like a socket's receive buffer: 256 unread datagrams, then drops (as the public MemoryNetwork). */
    internal val inbox = Channel<Pair<ByteArray, InetSocketAddress>>(256)
    override val capabilities: StateFlow<IoCapabilities> =
        MutableStateFlow(
            if (df) {
                IoCapabilities(
                    ecnSend = false,
                    ecnReceive = false,
                    gsoMaxSegments = 1,
                    gro = false,
                    df = true,
                    batch = 1,
                )
            } else {
                IoCapabilities.Portable
            },
        )

    private val sentCount = AtomicLong(0)
    internal val receivedCount = AtomicLong(0)

    /** Datagrams sent and delivered through this socket (test counters; any thread). */
    val sent: Long get() = sentCount.load()
    val received: Long get() = receivedCount.load()

    @kotlin.concurrent.Volatile
    var closed: Boolean = false
        private set

    @kotlin.concurrent.Volatile
    private var failure: SocketDefunctException? = null

    /** Fault injection: from now on receive and send throw [e], as a socket iOS reclaimed in the background (a waiting receive wakes with it). */
    fun failWith(e: SocketDefunctException) {
        failure = e
        inbox.close(e)
    }

    /** One-shot signals: an interrupt ([interruptReceive]), a change of [stalled]. */
    private val interrupts = Channel<Unit>(Channel.CONFLATED)
    private val stallChanged = Channel<Unit>(Channel.CONFLATED)

    /**
     * While set, a receive takes nothing from the queue (a receive whose thread has not handed its datagrams back yet: a frozen
     * process just woken, a stopped debugger): datagrams wait in the queue, which only [receiveQueued] empties. A receive in
     * flight returns 0 when interrupted.
     */
    @kotlin.concurrent.Volatile
    var stalled: Boolean = false
        set(value) {
            field = value
            stallChanged.trySend(Unit)
        }

    /** While set, an interrupted receive returns only once this completes (a blocking receive that ends with its wait slice). */
    @kotlin.concurrent.Volatile
    var interruptGate: CompletableDeferred<Unit>? = null

    /** More datagrams [receiveQueued] finds once the queue is empty, from ([from], bytes); null ends them (a flood without end). */
    @kotlin.concurrent.Volatile
    var queuedSource: (() -> Pair<InetSocketAddress, ByteArray>?)? = null

    /** Calls of [interruptReceive] and datagrams [receiveQueued] took (test counters). */
    private val interruptsCount = AtomicLong(0)
    private val queuedCount = AtomicLong(0)
    val interruptsSeen: Long get() = interruptsCount.load()
    val queuedTaken: Long get() = queuedCount.load()

    private fun put(
        into: PacketBatch,
        bytes: ByteArray,
        from: InetSocketAddress,
    ): Int {
        val i = into.count
        into.buffer(i).copyFrom(bytes, 0, 0, bytes.size)
        into.setLength(i, bytes.size)
        into.setAddress(i, from)
        return 1
    }

    override suspend fun receive(into: PacketBatch): Int {
        failure?.let { throw it }
        if (into.count >= into.capacity) return 0
        interrupts.tryReceive() // left by a receive that returned before it saw it
        while (true) {
            if (!stalled) {
                // like a socket: a non-empty buffer answers at once, after a yield (taken before the datagram, so a cancelled receiver loses nothing)
                @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
                if (!inbox.isEmpty) yield()
                inbox.tryReceive().getOrNull()?.let { (bytes, from) -> return put(into, bytes, from) }
            }
            val got: Pair<ByteArray, InetSocketAddress>? =
                select {
                    if (!stalled) inbox.onReceive { it }
                    interrupts.onReceive { INTERRUPTED }
                    stallChanged.onReceive { null }
                }
            if (got === INTERRUPTED) {
                interruptGate?.await()
                return 0
            }
            if (got != null) return put(into, got.first, got.second)
        }
    }

    override fun receiveQueued(into: PacketBatch): Int {
        if (failure != null || closed) return 0
        var n = 0
        while (into.count < into.capacity) {
            val (bytes, from) =
                inbox.tryReceive().getOrNull()?.let { it.first to it.second }
                    ?: queuedSource?.invoke()?.let { it.second to it.first }
                    ?: break
            put(into, bytes, from)
            n++
        }
        queuedCount.addAndFetch(n.toLong())
        return n
    }

    override fun interruptReceive() {
        interruptsCount.incrementAndFetch()
        interrupts.trySend(Unit)
    }

    /** Runs before each suspending send: a test stalls the loop's flush in it, as a socket without room would. */
    @kotlin.concurrent.Volatile
    var beforeSend: (suspend () -> Unit)? = null

    override suspend fun send(batch: PacketBatch): Int {
        beforeSend?.invoke()
        return trySend(batch)
    }

    /**
     * Fault injection on sends only (receive goes on): the next [sendFailuresLeft] sends throw it, then it clears. The
     * failure and its count are one atomic state, so concurrent senders throw it exactly that many times; setting it takes
     * the [sendFailuresLeft] of that moment.
     */
    var sendFailure: Throwable?
        get() = sendFailureState.load()?.error
        set(value) = sendFailureState.store(value?.let { SendFailure(it, failuresToSet.load()) })

    /** How many sends the next [sendFailure] fails (all, by default); set it before the failure. */
    var sendFailuresLeft: Int
        get() = sendFailureState.load()?.left ?: failuresToSet.load()
        set(value) = failuresToSet.store(value)

    private class SendFailure(
        val error: Throwable,
        val left: Int,
    )

    private val sendFailureState = AtomicReference<SendFailure?>(null)
    private val failuresToSet = AtomicInt(Int.MAX_VALUE)

    override fun trySend(batch: PacketBatch): Int {
        failure?.let { throw it }
        if (batch.count > 0 && refuseNext.compareAndSet(1, 0)) {
            batch.address(0)?.let { a -> dfRefused.update { it + a } }
            throw kotlinx.io.IOException("test: the send failed after a skipped slot")
        }
        while (true) {
            val f = sendFailureState.load() ?: break
            if (sendFailureState.compareAndSet(f, if (f.left <= 1) null else SendFailure(f.error, f.left - 1))) throw f.error
        }
        for (i in 0 until batch.count) {
            net.deliver(localAddress, batch.address(i) ?: continue, batch.buffer(i).toByteArray(batch.length(i)))
            sentCount.incrementAndFetch()
        }
        return batch.count
    }

    override fun close() {
        if (!closed) {
            closed = true
            inbox.close()
            net.unbind(this)
        }
    }

    companion object {
        private val INTERRUPTED = ByteArray(0) to InetSocketAddress("0.0.0.0", 0)

        /** Two sockets on a fresh network, 10.0.0.1:1111 and 10.0.0.2:2222. */
        fun pair(): Pair<MemoryDatagramIo, MemoryDatagramIo> {
            val net = MemoryNetwork()
            return net.open(InetSocketAddress("10.0.0.1", 1111)) to
                net.open(InetSocketAddress("10.0.0.2", 2222))
        }
    }
}
