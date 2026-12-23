// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import io.kuicksilver.quic.BlockingReceive
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.DirectReceive
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.QueuedReceive
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.UdpThreads
import kotlinx.coroutines.yield
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds

/**
 * Takes a loop's next batch from one socket. The blocking receive waits on a thread of the socket's own ([UdpThreads]) and hands the batch back
 * to the loop's dispatcher: two thread hand-offs, and the parking and waking of the threads involved, per batch. When the
 * sender's datagrams arrive spread out (paced, or one `sendmsg` each) a batch holds a few datagrams, and those hand-offs
 * cost more CPU than the QUIC work: 18 s of CPU per GB for the JVM client receiving from quinn's interop server, half of
 * it system time, 0.6 million voluntary context switches per GiB (docs/benchmarks.md).
 *
 * So while datagrams keep coming, a socket with [DirectReceive] is read on the loop's own thread: what is queued already, or
 * what arrives within [maxWait] and before the loop's next timer. Only a longer gap goes back to the blocking receive, which
 * also releases the dispatcher's thread while the socket is idle. The wait is in whole milliseconds and floored: a timer
 * due within 1 ms makes it 0, so the receiver falls back to the blocking receive and its hand-offs; a paced sender whose
 * pacing or ACK timers fall that close gets less of the gain. [maxWait] is zero where a short poll timeout is not precise
 * (Windows: whole timer ticks of 15.6 ms), so only what is already queued is taken there, and on a dispatcher the caller
 * supplied (`QuicEndpointConfig.dispatcher`): other work shares its thread (a second endpoint, whose datagram this one would
 * be waiting for, or a UI), and a wait there would hold that work up for every quiet gap.
 *
 * The loop's own wake-ups (a stream's reader for new data, the timer coroutine; [LoopDispatcher.Batched]) run as often as
 * with the blocking receive, which suspended after at most [YIELD_DATAGRAMS] datagrams: the receiver yields once it took
 * that many directly, once [YIELD_INTERVAL] passed since its last yield, and when a timer is due. Not after every batch: a
 * paced sender's batches hold a few datagrams, and a reader would be handed back to its own thread for each (the JVM
 * client from quinn's server took a third more CPU per GB when readers counted as queued work). Not less often either: an
 * application read that extends the stream's flow-control credit only every 2 ms stalls a fast sender (a first version
 * made kuicksilver -> kuicksilver 2.6 times slower).
 *
 * Any other task queued on the loop's own dispatcher ([queued]: an application's write or command hopping onto the loop with
 * `withContext`, another receiver's batch) runs before the next batch, and the receiver starts no socket wait while one is
 * queued: with the socket empty it yields to it first, then waits. A writer that waited for the receiver's next 16
 * datagrams or 1 ms held a single connection over loopback to about 30 MiB/s with the sender idle (docs/benchmarks.md, "One
 * connection over loopback"). A task queued while a wait is already under way still runs after it: when a datagram
 * arrives, at most [maxWait] later. Two receivers of one loop (the endpoint's socket and a migration path's or a preferred
 * address's) count as such work for each other, so while both flow they alternate batch by batch.
 *
 * Before a connection's idle timer closes it, the loop asks each receiver for a drain ([requestDrain]; RFC 9000 section 10.1:
 * the timer restarts "when a packet from its peer is received and processed successfully", and a process frozen past the
 * deadline wakes with the peer's datagrams still queued). A receive in flight is interrupted ([QueuedReceive.interruptReceive])
 * and hands back what it has; the next receives take what the socket holds without waiting ([QueuedReceive.receiveQueued]),
 * at most [DRAIN_BUDGET] datagrams, until it runs dry. The loop processes each such batch like any other, and the drain counts
 * as done ([drainServed]) when the receiver comes back after the last one: only then is everything it took processed.
 */
internal class BatchReceiver(
    private val io: DatagramIo,
    private val now: LoopClock,
    internal val maxWait: Duration = PLATFORM_WAIT,
    /** The loop's own dispatcher, whose count of queued tasks tells whether work waits behind the receiver; null: not known. */
    private val queued: LoopDispatcher? = null,
) {
    /** The loop's clock: an interface, so reading it does not box the [TimeMark] as a `() -> TimeMark` would, once per batch. */
    fun interface LoopClock {
        fun now(): TimeMark
    }

    /** The time left until the loop's next timer, unboxed like [LoopClock]. */
    fun interface TimerHorizon {
        fun untilTimer(): Duration
    }

    init {
        (io as? BlockingReceive)?.receiveOnOwnThread()
    }

    private val direct = io as? DirectReceive

    /** The socket's side of a drain before an idle close; null for a socket that has none (a caller's own [DatagramIo]). */
    private val queuedIo = io as? QueuedReceive

    /** The receiver is suspended in the socket's own receive (the loop's thread knows; the receive may run on another). */
    private var inReceive = false

    /** Drain rounds the loop asked for and the last one done ([requestDrain]); loop dispatcher only. */
    internal var drainRequested = 0L
        private set
    internal var drainServed = 0L
        private set

    /** The round being drained (0: none), the datagrams taken for it, and a round done once its last batch was processed. */
    private var serving = 0L
    private var servingTaken = 0
    private var servedPending = 0L

    /** Runs once a drain round is done (the loop wakes its timer coroutine). */
    internal var onDrained: (() -> Unit)? = null

    /** True when this receiver can drain its socket before an idle close. */
    internal val drains: Boolean get() = queuedIo != null

    /**
     * Asks for drain round [round] (rounds only grow): a receive in flight returns soon, and the receives that follow take what
     * the socket holds without waiting until it runs dry or [DRAIN_BUDGET] datagrams were taken. Loop dispatcher only.
     */
    internal fun requestDrain(round: Long) {
        val q = queuedIo ?: return
        if (round <= drainRequested) return
        drainRequested = round
        if (inReceive) q.interruptReceive()
    }

    /** A round whose last batch the loop has processed by now (this is the receiver's next call) is done. */
    private fun commitDrain() {
        val done = servedPending
        if (done == 0L) return
        servedPending = 0L
        drainServed = done
        onDrained?.invoke()
    }

    /** A receiver that joins the loop now owes nothing for the rounds before [round]. */
    internal fun startAtDrainRound(round: Long) {
        drainRequested = round
        drainServed = round
    }

    private fun drainDue(): Boolean = queuedIo != null && drainRequested > drainServed && servedPending == 0L

    /** One batch of a drain round: what the socket holds now, never waiting. */
    private fun drainStep(into: PacketBatch): Int {
        if (serving == 0L) {
            serving = drainRequested
            servingTaken = 0
        }
        val free = into.capacity - into.count
        val n = queuedIo!!.receiveQueued(into)
        servingTaken += n
        // fewer than the free slots is taken for "the socket ran dry". Both exceptions only end a round early with datagrams
        // still to come, which the receives after the round take as usual: the accelerated socket hands out the segments of a
        // GRO datagram across calls (a call that fills every slot may leave some in its scratch, and one that does not fill
        // them took them all), and ktor-network's receiver hands its channel one datagram at a time, so the channel can be
        // empty while the kernel still holds more (not reached at all: the limits in EndpointLoop.idle.kt)
        if (n < free || servingTaken >= DRAIN_BUDGET) {
            servedPending = serving // the socket ran dry, or the budget is spent: done once this batch is processed
            serving = 0L
        }
        return n
    }

    /** The last receive brought datagrams: the next ones are likely close behind. */
    private var flowing = false

    /** Datagrams taken directly since the receiver last let the loop's queued work run, and when that was. */
    private var sinceYield = 0
    private var lastYield = TimeMark(0)

    /** [LoopDispatcher.dispatched] up to the receiver's last yield: the tasks queued until then have run. */
    private var accounted = 0L

    /** A task was queued on the loop's dispatcher since the receiver last let queued work run. */
    private fun workQueued(): Boolean = queued != null && queued.dispatched() > accounted

    /** Batches taken on the loop's thread (tests, diagnostics). */
    var directBatches = 0L
        private set

    /**
     * Receives into [into] like [DatagramIo.receive]; [untilTimer] answers the time left until the loop's next timer.
     * [directTried]: [receiveDirect] just tried the loop's thread and got nothing, so the blocking receive follows at once.
     */
    suspend fun receive(
        into: PacketBatch,
        untilTimer: TimerHorizon,
        directTried: Boolean = false,
    ): Int {
        commitDrain()
        if (drainDue()) return drainStep(into)
        if (direct != null && flowing && !directTried) {
            if (yieldDue(untilTimer)) yieldToQueued()
            var n = takeDirect(direct, into, untilTimer)
            if (n == WORK_FIRST) {
                // the socket is empty and work is queued: that work first, then the wait on this thread, not the blocking
                // receive's two hand-offs
                yieldToQueued()
                n = takeDirect(direct, into, untilTimer)
            }
            if (n > 0) return n
        }
        inReceive = true
        val n =
            try {
                io.receive(into) // suspends: the loop's queued work runs meanwhile; a drain request interrupts it
            } finally {
                inReceive = false
            }
        yielded()
        // [accounted] stays: a receive may return without suspending (a loop's inbox on a shared socket whose signal was already
        // set), and then nothing queued ran. When it did suspend, the next round yields once more for nothing
        flowing = n > 0
        return n
    }

    /**
     * The part of [receive] that does not suspend, so the loop calls it without a coroutine frame per batch: while datagrams
     * flow and no yield is due, the next batch on the loop's thread. [NOT_TRIED] when [receive] has to run instead (it yields
     * first, or waits on the blocking receive), [NOTHING] when the loop's thread got nothing (then `receive(directTried = true)`).
     */
    fun receiveDirect(
        into: PacketBatch,
        untilTimer: TimerHorizon,
    ): Int {
        commitDrain()
        if (drainDue()) return drainStep(into)
        if (direct == null || !flowing || yieldDue(untilTimer)) return NOT_TRIED
        val n = takeDirect(direct, into, untilTimer)
        // WORK_FIRST: receive yields to that work, then waits
        return when {
            n > 0 -> n
            n == WORK_FIRST -> NOT_TRIED
            else -> NOTHING
        }
    }

    private fun yieldDue(untilTimer: TimerHorizon): Boolean =
        workQueued() || sinceYield >= YIELD_DATAGRAMS || now.now() - lastYield >= YIELD_INTERVAL ||
            untilTimer.untilTimer() <= Duration.ZERO

    /**
     * Lets the work queued on the loop run. The yield queues the receiver itself behind it (one more dispatch, its own): what
     * was queued before has run when it returns, what is queued after it is still waiting.
     */
    suspend fun yieldToQueued() {
        val before = queued?.dispatched() ?: 0L
        yield()
        yielded()
        accounted = before + 1
    }

    /**
     * What is queued, or what arrives within [maxWait] and before the next timer; 0 when nothing came, [WORK_FIRST] when the
     * socket held nothing and the wait was not started because work is queued on the loop.
     */
    private fun takeDirect(
        direct: DirectReceive,
        into: PacketBatch,
        untilTimer: TimerHorizon,
    ): Int {
        var n = direct.receiveNow(into, 0)
        if (n == 0 && workQueued()) return WORK_FIRST
        if (n == 0) {
            val timer = untilTimer.untilTimer()
            val wait = (if (timer < maxWait) timer else maxWait).inWholeMilliseconds // not minOf: it boxes both Durations
            if (wait > 0) n = direct.receiveNow(into, wait.toInt())
        }
        if (n > 0) {
            sinceYield += n
            directBatches++
        }
        return n
    }

    private fun yielded() {
        sinceYield = 0
        lastYield = now.now()
    }

    companion object {
        /** [receiveDirect]: not tried, call [receive]. */
        const val NOT_TRIED = -1

        /** [receiveDirect]: tried, nothing came; call [receive] with `directTried = true`. */
        const val NOTHING = -2

        /** [takeDirect]: the socket was empty and work is queued: the receiver yields to it before it waits. */
        private const val WORK_FIRST = -3

        /** Long enough for the gaps between a paced sender's bursts (under 0.2 ms from quinn at 0.9 Gbit/s), short for a command. */
        val DEFAULT_WAIT: Duration = 1.milliseconds

        /** [DEFAULT_WAIT] where the platform's poll timeout is precise to the millisecond, else zero (Windows). */
        val PLATFORM_WAIT: Duration get() = if (millisecondPollWaits) DEFAULT_WAIT else Duration.ZERO

        /** Datagrams one drain before an idle close takes from a socket at most, so a flood cannot hold the close forever. */
        const val DRAIN_BUDGET: Int = 64

        /** The blocking receive's batch (the loop's 16 slots): queued work ran at least this often. */
        const val YIELD_DATAGRAMS = 16

        /** Queued work waits no longer than this for a flow of a few datagrams per batch. */
        val YIELD_INTERVAL: Duration = 1.milliseconds
    }
}
