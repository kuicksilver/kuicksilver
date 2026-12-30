// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.quic.runtime

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.LeakRegistry
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.core.blockedReportOwed
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds

/**
 * One stream of the core as two ktor-io channels. The input pulls from the core only when the application
 * awaits content, so flow-control credit returns at the application's pace; the output hands bytes to the core on every
 * flush and suspends while the core's send buffer is full. No pump coroutines: every core access hops onto the loop.
 */
// ByteReadChannel/ByteWriteChannel implementations need ktor's opt-in (readBuffer/writeBuffer)
@OptIn(ExperimentalKuicksilverApi::class, io.ktor.utils.io.InternalAPI::class)
internal class StreamRuntime(
    internal val conn: ConnectionRuntime,
    internal val loop: EndpointLoop,
    override val id: Long,
    recv: Boolean,
    send: Boolean,
    initialPriority: StreamPriority = StreamPriority.Default,
    /**
     * The core's [io.kuicksilver.quic.stream.StreamManager.zeroRttResets] when this wrapper was made for a stream we
     * opened; -1 for a peer's stream, which no rejected 0-RTT drops.
     */
    private val epoch: Int = -1,
) : QuicStream {
    /** Follows the core's mark for this stream ([noteEarly]); never taken back. */
    @Volatile
    override var receivedEarly: Boolean = false
        private set

    /**
     * Takes the core's mark over (loop). The core sets it with each frame, so it is asked for with every event and before any
     * byte is taken out of the core ([StreamInput.awaitContent]): the bytes may be read before the event is.
     */
    fun noteEarly() {
        if (!receivedEarly && conn.core.streamReceivedEarly(id)) receivedEarly = true
    }

    private val inChannel: StreamInput? = if (recv) StreamInput(this) else null

    /** The peer sends on this stream (it has an input). */
    internal val receives: Boolean get() = inChannel != null
    private val outChannel: StreamOutput? = if (send) StreamOutput(this) else null
    override val input: ByteReadChannel get() = inChannel ?: throw IllegalStateException("stream $id is send-only")
    override val output: ByteWriteChannel get() = outChannel ?: throw IllegalStateException("stream $id is receive-only")
    internal val readable = Channel<Unit>(Channel.CONFLATED)

    /**
     * The final size of our sending half, -1 while unknown (loop). This and the fields below are what the observers follow
     * ([sentFinalSize], [receivedFinalSize], [receivedOffset], [sendReleased]); the Deferreds and flows that publish them
     * are made only when someone reads one ([watch]): a stream nobody observes (an idle HTTP/3 connection's control and
     * QPACK streams, a plain request) allocates none of them, and no exception for the half it lacks.
     */
    @Volatile
    private var sentFinalKnown = -1L

    /** The final size of the peer's sending half, -1 while unknown (loop). */
    @Volatile
    private var receivedFinalKnown = -1L

    /** Why a final size still unknown never will be (loop). */
    @Volatile
    private var finalsLost: Throwable? = null

    /** The highest offset of the peer's half received so far (loop). */
    @Volatile
    private var receivedHigh = 0L

    /** The bytes of our send buffer released so far, as far as the loop followed them. */
    @Volatile
    private var sendReleasedTotal = 0L

    /** The Deferreds and flows handed to observers, made once by the first reader. */
    private class Watch(
        val sentFinal: kotlinx.coroutines.CompletableDeferred<Long>,
        val receivedFinal: kotlinx.coroutines.CompletableDeferred<Long>,
        val receivedOffset: kotlinx.coroutines.flow.MutableStateFlow<Long>,
        val sendReleased: kotlinx.coroutines.flow.MutableStateFlow<Long>,
    )

    @OptIn(ExperimentalAtomicApi::class)
    private val watchRef = kotlin.concurrent.atomics.AtomicReference<Watch?>(null)

    /**
     * The observers' objects, made on the first call. The loop writes a field before it reads [watchRef], a reader publishes
     * [watchRef] before it reads the fields ([sync]): with sequentially consistent volatile accesses one of the two sees the
     * other. The maker also syncs once more on the loop ([confirmOnLoop]), which needs no more than happens-before.
     */
    @OptIn(ExperimentalAtomicApi::class)
    private fun watch(): Watch {
        watchRef.load()?.let { return it }
        val made =
            Watch(
                kotlinx.coroutines.CompletableDeferred<Long>().also {
                    if (outChannel == null) it.completeExceptionally(IllegalStateException("stream $id is receive-only"))
                },
                kotlinx.coroutines.CompletableDeferred<Long>().also {
                    if (inChannel == null) it.completeExceptionally(IllegalStateException("stream $id is send-only"))
                },
                kotlinx.coroutines.flow.MutableStateFlow(0L),
                kotlinx.coroutines.flow.MutableStateFlow(0L),
            )
        if (!watchRef.compareAndSet(null, made)) return watchRef.load()!!.also(::sync)
        sync(made)
        confirmOnLoop { sync(made) }
        return made
    }

    /**
     * Runs [check] on the loop after a reader published an object the loop completes (a [Watch], a waiter) and read the
     * loop's state itself. That read relies on volatile accesses being sequentially consistent: the JVM guarantees it (JLS
     * 17.4.4, a total synchronization order), Kotlin/Native compiles them as sequentially consistent atomics without
     * documenting more than happens-before. This needs only happens-before: a write the loop made before [check] runs,
     * [check] sees in program order; a write after it follows the publication through the dispatch, so the loop sees the
     * published object and completes it itself. Once the loop's scope ended (or ends before the check ran), the check runs
     * when its job completes: the loop no longer writes then, and the cancellation that ended the job came after its last
     * write. The handler sits on this short-lived job, never on the scope's.
     */
    private fun confirmOnLoop(check: () -> Unit) {
        loop.scope.launch { check() }.invokeOnCompletion { if (it != null) check() }
    }

    /** Brings [w] up to the fields; any thread, any number of times: Deferreds complete once, flows only grow. */
    private fun sync(w: Watch) {
        // the loss first: the loop writes it after any size it fixed before, so a loss seen here brings those sizes with it
        // and the first outcome stands even without sequentially consistent accesses
        val lost = finalsLost
        val sent = sentFinalKnown
        val received = receivedFinalKnown
        settle(w.sentFinal, sent, lost)
        settle(w.receivedFinal, received, lost)
        grow(w.receivedOffset, receivedHigh)
        grow(w.sendReleased, sendReleasedTotal)
    }

    /** Completes [d], which the application sees, once its outcome is known; its handlers' failures stay here ([ConnectionRuntime.settling]). */
    private fun settle(
        d: kotlinx.coroutines.CompletableDeferred<Long>,
        size: Long,
        lost: Throwable?,
    ) {
        when {
            size >= 0 -> conn.settling { d.complete(size) }
            lost != null -> conn.settling { d.completeExceptionally(lost) }
        }
    }

    private fun grow(
        flow: kotlinx.coroutines.flow.MutableStateFlow<Long>,
        to: Long,
    ) {
        while (true) {
            val v = flow.value
            if (to <= v || flow.compareAndSet(v, to)) return
        }
    }

    @OptIn(ExperimentalAtomicApi::class)
    private fun synced() {
        watchRef.load()?.let(::sync)
    }

    override val receivedOffset: kotlinx.coroutines.flow.StateFlow<Long> get() = watch().receivedOffset

    /** On the loop: the core received up to [offset] on this stream; the flow only grows. */
    internal fun noteReceived(offset: Long) {
        if (offset <= receivedHigh) return
        receivedHigh = offset
        synced()
    }

    /** [sendReleased] was read: the loop keeps the flow up to date. */
    @Volatile
    internal var watchingSend = false
        private set

    /** Bytes the core took for this stream's sending half (written on the loop, by [StreamOutput]; read anywhere). */
    @Volatile
    internal var sentToCore = 0L

    /** [io.kuicksilver.quic.sentToConnection] of this stream. */
    internal val sentToConnection: Long get() = sentToCore

    override val sendReleased: kotlinx.coroutines.flow.StateFlow<Long>
        get() {
            if (outChannel != null && !watchingSend) {
                watchingSend = true
                loop.scope.launch {
                    if (!current) return@launch
                    conn.core.watchStreamSend(id)
                    noteSendReleased(conn.core.streamSendReleased(id))
                }
            }
            return watch().sendReleased
        }

    /** On the loop: the core released up to [total] bytes of this stream's send buffer; the flow only grows. */
    internal fun noteSendReleased(total: Long) {
        if (total <= sendReleasedTotal) return
        sendReleasedTotal = total
        synced()
    }

    override val sentFinalSize: kotlinx.coroutines.Deferred<Long> get() = watch().sentFinal
    override val receivedFinalSize: kotlinx.coroutines.Deferred<Long> get() = watch().receivedFinal

    /** On the loop: the core fixed the final size of one half ([io.kuicksilver.quic.ConnectionEvent.StreamFinalSize]). */
    internal fun finalSize(
        sending: Boolean,
        size: Long,
    ) {
        // the first outcome stands, as a Deferred's would: a half that lacks it, already known or already lost keeps it
        if (finalsLost == null && (if (sending) outChannel else inChannel) != null) {
            if (sending && sentFinalKnown < 0) sentFinalKnown = size
            if (!sending && receivedFinalKnown < 0) receivedFinalKnown = size
        }
        if (!sending) noteReceived(size)
        synced()
    }

    /** The final sizes will never be known: the connection ended, or a rejected 0-RTT dropped the stream. */
    private fun finalSizesLost(cause: Throwable) {
        if (finalsLost == null) finalsLost = cause
        synced()
    }

    /**
     * Wakes this stream's writer ([StreamOutput]) when it may go on: StreamWritable (room in the buffer, or credit for the
     * stream or the connection: the core wakes exactly the writers it refused for that), the output's close (a stop, a
     * reset, the connection's end) and the stream's retirement. Not on the connection's broadcast tick after every flush:
     * hundreds of writers waiting for credit the peer does not give would all wake at every packet.
     */
    internal val ticker = Channel<Unit>(Channel.CONFLATED)

    // the loop applies the value the property holds when its turn comes, not the one this setter wrote: setters on several
    // threads may have their hand-overs run in another order than their writes, and the last one to run must leave the
    // scheduler on the property's final value
    @Volatile
    override var priority: StreamPriority = initialPriority
        set(v) {
            field = v
            loop.scope.launch { if (live()) conn.core.setPriority(id, priority) }
        }

    /** See [io.kuicksilver.quic.setSchedulingGroup]. */
    internal fun setSchedulingGroup(group: Long) {
        loop.scope.launch { if (live()) conn.core.setStreamGroup(id, group) }
    }

    /** See [io.kuicksilver.quic.markTunnel]. */
    internal fun markTunnel() {
        loop.scope.launch { if (live()) conn.core.markTunnel(id) }
    }

    /** See [io.kuicksilver.quic.releaseStreamCredit]; the MAX_STREAMS it may free goes out with this flush. */
    internal fun releaseCredit() {
        loop.scope.launch {
            if (!live()) return@launch
            conn.core.releasePeerStreamCredit(id)
            loop.flush(conn.core)
        }
    }

    internal fun signalReadable() {
        readable.trySend(Unit)
    }

    /** The peer's FIN and every byte before it arrived ([io.kuicksilver.quic.receivedAll]). Set on the loop, read anywhere. */
    @Volatile
    internal var receivedAll: Boolean = false
        private set

    /** Bytes [input] took from the core so far (a test hook). */
    internal val inputTakenForTest: Long get() = inChannel?.takenForTest ?: 0

    /** How far beyond the reader's position [input] may take bytes from the core ([io.kuicksilver.quic.readAhead]). */
    internal var readAhead: Long
        get() = inChannel?.readAhead ?: Long.MAX_VALUE
        set(v) {
            inChannel?.readAhead = v
        }

    /** The core's [io.kuicksilver.quic.stream.StreamManager.sendCredit] for this stream, read on the loop; 0 once it is gone. */
    internal suspend fun sendCredit(): Long =
        kotlinx.coroutines.withContext(loop.dispatcher) {
            if (live()) conn.core.streamSendCredit(id) else 0L
        }

    /** The core's [io.kuicksilver.quic.stream.StreamManager.sendMovedAt] for this stream, read on the loop; 0 once it is gone. */
    internal suspend fun sendMovedAt(): TimeMark =
        kotlinx.coroutines.withContext(loop.dispatcher) {
            if (live()) conn.core.streamSendMovedAt(id) else TimeMark(0)
        }

    /**
     * On the loop: hands [frame] to the core whole, or not at all (false): the stream is not one of [on]'s that still takes
     * writes, a write to it is under way (its bytes would end up inside another's), or the credit does not cover it.
     */
    internal fun writeWhole(
        on: ConnectionRuntime,
        frame: ByteArray,
    ): Boolean {
        val out = outChannel ?: return false
        if (conn !== on || !live() || out.isClosedForWrite || out.midWrite) return false
        if (conn.core.streamWriteRoom(id, register = false) < frame.size) return false
        sentToCore += conn.core.streams.write(id, frame, 0, frame.size, fin = false)
        return true
    }

    /** Moves on at every StreamWritable of this stream and at its end, for [awaitSendCredit]. */
    private val creditTicks = kotlinx.coroutines.flow.MutableStateFlow(0L)

    /** Room may have come for this stream's writes (StreamWritable), or the stream's output ended (on any thread). */
    internal fun creditTick() {
        creditTicks.update { it + 1 }
    }

    /**
     * Waits until a write to this stream would take at least one byte ([sendCredit] above 0), and returns that room; 0 once
     * the stream takes no writes any more (reset, stopped, gone, or its connection ended), so the caller's write fails with
     * the reason. The core counts the waiter as a refused writer: it reports the stream blocked and wakes it with
     * StreamWritable when credit or buffer room comes. The last waiter cancelled before room came gives the writer up: unless
     * the stream's output still holds bytes, the stream no longer counts as blocked (no STREAM_DATA_BLOCKED or DATA_BLOCKED is
     * repeated for it). The core knows one refused writer per stream, so an earlier one leaves it to the others
     * ([creditWaiters]).
     */
    internal suspend fun awaitSendCredit(): Long {
        var waiting = false // counted in [creditWaiters]; set on the loop
        try {
            while (true) {
                val seen = creditTicks.value
                val room =
                    kotlinx.coroutines.withContext(loop.dispatcher) {
                        val r =
                            if (live() && outChannel?.isClosedForWrite != true) {
                                conn.core.streamWriteRoom(id, register = true)
                            } else {
                                -1L
                            }
                        if (waiting != (r == 0L)) {
                            waiting = !waiting
                            creditWaiters += if (waiting) 1 else -1
                        }
                        if (r == 0L && conn.core.blockedReportOwed) loop.flush(conn.core) // the report, on a quiet connection too
                        r
                    }
                if (room != 0L) return maxOf(room, 0L)
                creditTicks.first { it != seen }
            }
        } finally {
            if (waiting) {
                kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable + loop.dispatcher) {
                    if (--creditWaiters == 0 && live() && outChannel?.holdsUnsent != true) conn.core.streamWriterGone(id)
                }
            }
        }
    }

    /** Calls of [awaitSendCredit] the core refused that have not ended yet. Loop dispatcher only. */
    private var creditWaiters = 0
    internal val creditWaitersForTest: Int get() = creditWaiters

    /** On the loop: notes whether the core holds the whole stream now; once true it stays true. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    internal fun updateReceivedAll() {
        if (!receivedAll && current && conn.core.streamReceivedAll(id)) {
            receivedAll = true
            receivedAllWaiter.load()?.complete(Unit)
        }
    }

    /** Made only by a caller that waits ([awaitReceivedAll]), once for all its waiters: nothing otherwise. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private val receivedAllWaiter =
        kotlin.concurrent.atomics.AtomicReference<kotlinx.coroutines.CompletableDeferred<Unit>?>(null)

    /** Suspends until [receivedAll] is true; never returns for a stream that never gets there (cancel the wait). */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    internal suspend fun awaitReceivedAll() {
        // one deferred for every waiter: two that race publish the first one made, so the loop's completion reaches both
        val made = kotlinx.coroutines.CompletableDeferred<Unit>()
        val first = receivedAllWaiter.compareAndSet(null, made)
        val waiter = if (first) made else receivedAllWaiter.load()!!
        // the loop sets the flag before it reads the waiter, and this reads the flag after the waiter was published: one of
        // the two sees the other ([confirmOnLoop])
        if (receivedAll) return
        if (first) confirmOnLoop { if (receivedAll) made.complete(Unit) }
        waiter.await()
    }

    /** Completes when both halves are done (our data acknowledged or reset, the peer's consumed) or the connection ended. */
    internal val done = kotlinx.coroutines.CompletableDeferred<Unit>()

    init {
        // the leak sentinel's record of this stream (off in production: one read): it ends when the stream is done
        val leak = LeakRegistry.open("quic.stream")
        if (leak != 0L) done.invokeOnCompletion { LeakRegistry.close(leak) }
    }

    internal fun finished() {
        retired()
        done.complete(Unit)
    }

    /**
     * The core retired the stream; its StreamFinished (and [done]) may still wait for our reset's acknowledgment. The
     * wrapper leaves the connection's map here, so no STOP_SENDING reaches it any more.
     */
    internal fun retired() {
        noteSendReleased(sentToCore) // retired: nothing of it is buffered any more
        creditTick()
        readable.trySend(Unit)
        ticker.close()
        settleStop(ENDED) // both halves are done: no STOP_SENDING stops this stream any more
    }

    /**
     * Where a peer-initiated stream is on its way to the application: [QUEUED] in the accept queue, [RESET_UNREAD] queued with a
     * RESET_STREAM the runtime has not consumed for it, [HANDED_OUT] returned by acceptStream (and every stream we opened).
     * The core counts a peer stream closed for MAX_STREAMS only once its reset was consumed; consuming it for a stream still in
     * the queue let a peer open streams without bound by resetting them (0.2.1 review). The loop thread moves QUEUED to
     * RESET_UNREAD, acceptStream moves either to HANDED_OUT and consumes a pending reset itself: exactly one of them consumes it.
     */
    @OptIn(ExperimentalAtomicApi::class)
    internal val handOut = AtomicInt(HANDED_OUT)

    /** On the loop: a reset arrived for a stream still waiting for acceptStream; true when its consumption is now left to [handOut]'s taker. */
    @OptIn(ExperimentalAtomicApi::class)
    internal fun deferReset(): Boolean = handOut.compareAndSet(QUEUED, RESET_UNREAD)

    /** The peer's reset; after RESET_STREAM_AT ([afterData]) the bytes the input still holds are read first. */
    internal fun peerReset(
        code: Long,
        afterData: Boolean = false,
    ) {
        val e = QuicException.StreamError.Reset(id, code, Initiator.Peer)
        if (afterData) inChannel?.closeAfterBuffered(e) else inChannel?.closeWith(e)
        if (inChannel != null) settleReceiveAbort(e)
    }

    /**
     * Why the peer's half was aborted, set once on the loop: its RESET_STREAM (or RESET_STREAM_AT), or the rejected 0-RTT
     * that dropped the stream; null while neither happened. Never a FIN, and not the connection's end, which its observers
     * watch on their own.
     */
    @Volatile
    private var receiveAbortCause: Throwable? = null

    /** Made only by a reader of [receiveAborted], once for all of them. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private val receiveAbortWaiter = kotlin.concurrent.atomics.AtomicReference<kotlinx.coroutines.CompletableDeferred<Throwable>?>(null)

    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private fun settleReceiveAbort(e: Throwable) {
        if (receiveAbortCause != null) return
        receiveAbortCause = e
        receiveAbortWaiter.load()?.let { w -> conn.settling { w.complete(e) } }
    }

    /**
     * Completes with the cause once the peer aborted its half of this stream (`io.kuicksilver.quic.receiveAborted`): a
     * RESET_STREAM or RESET_STREAM_AT, or a rejected 0-RTT that dropped the stream. A FIN never completes it, so a waiter
     * tells an aborted stream from a finished one exactly. The loop sets the cause before it reads the waiter, this reads
     * the cause after the waiter was published: one of the two sees the other ([confirmOnLoop]).
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    internal val receiveAborted: kotlinx.coroutines.Deferred<Throwable>
        get() {
            receiveAbortWaiter.load()?.let { return it }
            val made = kotlinx.coroutines.CompletableDeferred<Throwable>()
            if (!receiveAbortWaiter.compareAndSet(null, made)) return receiveAbortWaiter.load()!!
            receiveAbortCause?.let { conn.settling { made.complete(it) } }
            confirmOnLoop { receiveAbortCause?.let { conn.settling { made.complete(it) } } }
            return made
        }

    internal fun peerStopped(code: Long) {
        // before anybody learns of the stop, as in [end]: a watcher of [awaitSendStopped] may end the stream at once
        outChannel?.fail(QuicException.StreamError.Stopped(id, code, Initiator.Peer))
        settleStop(code)
        outChannel?.wake()
    }

    /**
     * How the peer's STOP_SENDING for this stream stands, set once on the loop: its code (a Long), or why none can come any
     * more ([ENDED]: both halves are done; the connection's [QuicException.ConnectionLost]; the
     * [QuicException.StreamError.EarlyDataRejected] of a stream a rejected 0-RTT dropped); null while neither.
     */
    @Volatile
    private var stopState: Any? = null

    /** Made only by a caller of [awaitSendStopped], once for all of them: a stream nobody watches allocates nothing. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private val stopWaiter = kotlin.concurrent.atomics.AtomicReference<kotlinx.coroutines.CompletableDeferred<Unit>?>(null)

    /** On the loop: the first of the peer's STOP_SENDING and the end of the stream decides [awaitSendStopped]. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private fun settleStop(state: Any) {
        if (stopState != null) return
        stopState = state
        stopWaiter.load()?.complete(Unit)
    }

    /**
     * Suspends until the peer's STOP_SENDING for this stream arrives and returns its code (`io.kuicksilver.quic.awaitSendStopped`),
     * or null once both halves are done without one; throws when the connection ended or a rejected 0-RTT dropped the stream
     * (RFC 9001 section 4.6.2 resets "application state bound to" those streams): a watcher never outlives its stream.
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    internal suspend fun awaitSendStopped(): Long? {
        // one deferred for every waiter; the loop sets the state before it reads the waiter, and this reads the state after
        // the waiter was published: one of the two sees the other ([confirmOnLoop])
        val made = kotlinx.coroutines.CompletableDeferred<Unit>()
        val first = stopWaiter.compareAndSet(null, made)
        val waiter = if (first) made else stopWaiter.load()!!
        if (stopState == null) {
            if (first) confirmOnLoop { if (stopState != null) made.complete(Unit) }
            waiter.await()
        }
        return when (val s = stopState) {
            is Long -> s
            is Throwable -> throw s
            else -> null
        }
    }

    /** The server rejected 0-RTT and the core dropped this stream (RFC 9001 section 4.6.2): the wrapper failed for good. */
    @Volatile
    internal var dropped = false
        private set

    /**
     * On the loop: whether this wrapper still names the core's stream [id]. A rejected 0-RTT drops every stream we opened
     * and restarts their IDs inside the core; the runtime learns it only when it drains the event, a suspension later (a
     * flush waiting in a socket send in between). Until then a stream opened meanwhile may own [id] already, so every core
     * access of this wrapper asks this first, never the event.
     */
    internal val current: Boolean get() = !dropped && (epoch < 0 || epoch == conn.core.streams.zeroRttResets)

    /** On the loop: [current]; a wrapper that is not fails now with EarlyDataRejected and leaves the connection, and false. */
    internal fun live(): Boolean {
        if (current) return true
        if (!dropped) conn.dropRejected(this)
        return false
    }

    /** The core dropped this stream at a rejected 0-RTT: nothing here touches the core again, its ID may name a new stream. */
    internal fun earlyDataRejected() {
        dropped = true
        val e = QuicException.StreamError.EarlyDataRejected(id)
        // both causes before anybody learns of the end, as in [end]
        inChannel?.fail(e)
        outChannel?.fail(e)
        if (inChannel != null) settleReceiveAbort(e)
        inChannel?.wake()
        outChannel?.wake()
        finalSizesLost(e) // after the output's end, as in [connectionLost]
        settleStop(e)
        finished()
    }

    internal fun connectionLost(reason: QuicException.ConnectionLost) {
        // both causes before anybody learns of the end, as in [end]
        inChannel?.lose(reason) // what the peer sent before is still read
        outChannel?.fail(reason)
        inChannel?.wake()
        outChannel?.wake()
        finalSizesLost(reason) // after the output's end, as a final size: an observer it wakes finds the output's cause
        settleStop(reason)
        noteSendReleased(sentToCore) // the buffer went with the connection
        creditTick()
        done.complete(Unit)
    }

    /**
     * Ends a half of this stream, or both, for the application: its [input] or its [output] fails with the cause given, and
     * the core gets [frames]. The hand-over is queued on the loop before the channels show the end, so whatever a reader
     * or a writer does because of it (HTTP/3 abandons a response whose write failed, with a code of its own) comes after
     * it. The core takes the first end of a half and drops a later one (RFC 9000 section 3.1: a reset stream is in "Reset
     * Sent" and leaves it only for "Reset Recvd"), so the peer gets the code the half was ended with. The loop ends the
     * channels too, ahead of the core: a write that meets the reset there fails with its code. Any thread; returns at
     * once.
     */
    internal inline fun abort(
        input: Throwable? = null,
        output: Throwable? = null,
        crossinline frames: (ConnectionCore) -> Unit,
    ) {
        loop.scope.launch {
            if (!live()) return@launch
            end(input, output)
            frames(conn.core)
            loop.flush(conn.core)
        }
        end(input, output)
    }

    /**
     * Both causes first, then the wake-ups: whoever wakes on one half may end the whole stream with a code of its own, right
     * inside the wake-up, and finds the other half already ended with this call's.
     */
    internal fun end(
        input: Throwable?,
        output: Throwable?,
    ) {
        if (input != null) inChannel?.fail(input)
        if (output != null) outChannel?.fail(output)
        if (input != null) inChannel?.wake()
        if (output != null) outChannel?.wake()
    }

    /** What our STOP_SENDING with [code] fails the input with; null: this stream has none. */
    private fun stopped(code: Long): Throwable? = inChannel?.let { QuicException.StreamError.Stopped(id, code, Initiator.Local) }

    /** What our RESET_STREAM with [code] fails the output with; null: this stream has none. */
    private fun wasReset(code: Long): Throwable? = outChannel?.let { QuicException.StreamError.Reset(id, code, Initiator.Local) }

    override fun reset(code: Long): Unit = abort(output = wasReset(code)) { it.resetStream(id, code) }

    override fun resetAt(
        code: Long,
        reliableSize: Long,
    ): Unit = abort(output = wasReset(code)) { it.resetStreamAt(id, code, reliableSize) }

    override fun stopSending(code: Long): Unit = abort(input = stopped(code)) { it.stopSending(id, code) }

    /**
     * [stopSending] and [reset] with [code] as one step: both channels end as they do there, and the loop hands the
     * STOP_SENDING and the RESET_STREAM to the core in one turn with one flush after them, so a single packet carries
     * both (each of the two calls is a turn of its own with its own flush, which sends its frame alone).
     */
    internal fun stopSendingAndReset(code: Long): Unit =
        abort(stopped(code), wasReset(code)) {
            it.stopSending(id, code)
            it.resetStream(id, code)
        }

    /**
     * [stopSendingAndReset], unless our half went out whole, its FIN included ("Data Sent", RFC 9000 section 3.1): then
     * nothing is sent and nothing ends, and the core goes on to deliver what is not acknowledged yet. Decided in the loop's
     * turn that hands the frames over, by the core's own state: until that turn the channels stay as they are, and a FIN
     * that leaves before it counts.
     */
    internal fun abandonUnlessSent(code: Long) {
        loop.scope.launch {
            if (!live() || conn.core.streamSentAll(id)) return@launch
            end(stopped(code), wasReset(code))
            conn.core.stopSending(id, code)
            conn.core.resetStream(id, code)
            loop.flush(conn.core)
        }
    }

    /**
     * [stopSendingAndReset], unless our half was handed over whole, its FIN included: then both halves go on to their ends,
     * what is still to leave of ours and what the peer still owes of its own. What has not come to its end in time
     * ([awaitEnds]) is stopped, or reset, with [code]. Decided in one turn of the loop, as [abandonUnlessSent] is, so both
     * frames leave in one packet where both go. The job ends with that decision, or with the connection.
     */
    internal fun stopSendingAndDrain(
        code: Long,
        stall: Duration,
    ): Job =
        loop.scope.launch {
            if (!live()) return@launch
            if (conn.core.streamFinHandedOver(id) && awaitEnds(stall)) return@launch
            val sent = conn.core.streamSentAll(id)
            val received = conn.core.streamReceivedAll(id)
            end(if (received) null else stopped(code), if (sent) null else wasReset(code))
            if (!received) conn.core.stopSending(id, code)
            if (!sent) conn.core.resetStream(id, code)
            loop.flush(conn.core)
        }

    /**
     * On the loop: true once all of our half left and all of the peer's came, or the stream is gone. False when that takes too
     * long: nothing of our half has moved for [stall] ([sendMovedAt]), or, once the peer has acknowledged all of it and only its
     * own end is awaited, for [ConnectionRuntime.peerEndWait]; at least `DRAIN_STALL_PTOS` probe timeouts either way.
     */
    private suspend fun awaitEnds(stall: Duration): Boolean {
        val from = loop.now()
        while (live() && !(conn.core.streamSentAll(id) && conn.core.streamReceivedAll(id))) {
            val moved = conn.core.streamSendMovedAt(id)
            val still = loop.now() - (if (moved > from) moved else from)
            val end = conn.stallBound(minOf(stall, conn.peerEndWait))
            val left = (if (conn.core.streamSendAcknowledged(id)) end else conn.stallBound(stall)) - still
            if (left <= Duration.ZERO) return false
            // woken by the stream's end, so an exchange that ended keeps nothing here for the rest of the bound; the core has
            // forgotten the stream then, and tells no more what came of it. Nothing wakes this at the last acknowledgement: it
            // looks again before the shorter bound from there can have passed
            if (withTimeoutOrNull(minOf(left, end).coerceAtLeast(1.milliseconds)) { done.await() } != null) return true
        }
        return true
    }

    /** The bound on a write's wait for the peer ([io.kuicksilver.quic.boundSendStall]): how long, and the code of the reset after it. */
    internal class SendStall(
        val timeout: Duration,
        val code: Long,
    )

    /** See [io.kuicksilver.quic.boundSendStall]; null for no bound. */
    @Volatile
    internal var sendStall: SendStall? = null

    /**
     * On the loop: our half has not moved for [stall], the bound that ran. Both directions end with its code, as in
     * [stopSendingAndReset], and the output's writes fail with the returned cause: no QuicException, since neither the
     * peer nor the connection ended the stream.
     */
    internal suspend fun sendStalled(stall: SendStall): Throwable {
        end(input = stopped(stall.code), output = IOException("the peer took nothing of stream $id for ${stall.timeout}"))
        if (live()) {
            conn.core.stopSending(id, stall.code)
            conn.core.resetStream(id, stall.code)
            loop.flush(conn.core)
        }
        return outChannel?.closedCause ?: IOException("stream $id is closed")
    }

    /** See [io.kuicksilver.quic.runtime.finWritten]. */
    internal val finWritten: Boolean get() = outChannel?.finWritten == true

    internal companion object {
        const val HANDED_OUT = 0
        const val QUEUED = 1
        const val RESET_UNREAD = 2

        /** [stopState] of a stream whose halves are both done without a STOP_SENDING. */
        private val ENDED = Any()
    }
}

/**
 * Abandons both directions of [this] stream with application error [code]: [QuicStream.stopSending] and
 * [QuicStream.reset], handed to the transport together so that one packet carries the STOP_SENDING and the RESET_STREAM
 * (two calls send two packets, and a peer acts on the first before it has the second). HTTP/3 cancels a request this
 * way (RFC 9114 section 4.1.1). A half that is already over sends nothing, as with the two calls; on a stream of another
 * implementation it is the two calls. Returns at once.
 */
@io.kuicksilver.annotations.InternalKuicksilverApi
public fun QuicStream.stopSendingAndReset(code: Long) {
    if (this is StreamRuntime) {
        stopSendingAndReset(code)
    } else {
        stopSending(code)
        reset(code)
    }
}

/**
 * [stopSendingAndReset] for an exchange whose receiving half came whole: nothing is sent when our half went out whole too,
 * its FIN included, whether or not the peer acknowledged it. A RESET_STREAM then would abandon a complete message, whose
 * tail the peer may not have read yet (RFC 9000 sections 3.1 and 3.2). On a stream of another implementation, which does
 * not tell, it is [stopSendingAndReset]. Returns at once.
 */
@io.kuicksilver.annotations.InternalKuicksilverApi
public fun QuicStream.abandonUnlessSent(code: Long) {
    if (this is StreamRuntime) abandonUnlessSent(code) else stopSendingAndReset(code)
}

/**
 * The orderly end of an exchange whose owner has all it wants of it: when all of our half and its FIN were handed to the
 * stream, nothing is sent for it. Our half still goes out and is sent again as needed, and the peer's goes on to its FIN: a
 * STOP_SENDING may end the very work the peer does with our half. Unlike [abandonUnlessSent] it does not matter whether
 * our FIN has left: what the congestion window or more urgent streams hold back drains. That is bounded: once nothing of
 * our half has moved for [stall], or the peer has acknowledged all of it and not ended its own for a second, or for eight
 * probe timeouts when that is longer (three probes and their answers, RFC 9002 section 6.2.1), a half of the peer's
 * without its FIN is stopped with [code] and one of ours that has not all left is reset with it. When our half was not
 * handed over whole, both go at once, in one packet. The caller keeps reading the peer's half, or it does not come to its
 * FIN. On a stream of another implementation, which does not tell, it is [stopSendingAndReset]. Returns at once, with the
 * job that ends once both halves came to their ends or were given up (null when that is now).
 */
@io.kuicksilver.annotations.InternalKuicksilverApi
public fun QuicStream.stopSendingAndDrain(
    code: Long,
    stall: Duration,
): Job? {
    if (this is StreamRuntime) return stopSendingAndDrain(code, stall)
    stopSendingAndReset(code)
    return null
}

/**
 * [this] stream's output was closed in order, its FIN and all before it handed to the transport: true for good from then on,
 * also when the peer stops the stream or the connection ends later. False on a stream of another implementation.
 */
@io.kuicksilver.annotations.InternalKuicksilverApi
public val QuicStream.finWritten: Boolean
    get() = (this as? StreamRuntime)?.finWritten == true
