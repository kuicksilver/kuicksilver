// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalAtomicApi::class, ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.core.ContentPiece
import io.kuicksilver.http2.core.ContentQueue
import io.kuicksilver.http2.core.H2ConnectionCore
import io.kuicksilver.http2.core.H2ConnectionUnusable
import io.kuicksilver.http2.core.H2Event
import io.kuicksilver.http2.core.H2HeaderListTooLarge
import io.kuicksilver.http2.core.H2StreamLimit
import io.kuicksilver.http2.core.Role
import io.kuicksilver.http2.core.StreamState
import io.kuicksilver.http2.core.deadlineAfter
import io.kuicksilver.http2.message.H2Fields
import io.kuicksilver.http2.message.H2Messages
import io.kuicksilver.http2.message.MalformedMessage
import io.kuicksilver.io.ConnectionEndedException
import io.kuicksilver.native.LeakRegistry
import io.kuicksilver.native.SpinLock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import kotlinx.io.Buffer
import kotlinx.io.readTo
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/** The most a stream's sender takes from its source at a time: one DATA frame of the default size. */
private const val SEND_PIECE = 16_384L

/** One stream as the runtime sees it; its mutable state is guarded by the connection's lock. */
internal class StreamRt(
    val conn: H2Runtime,
    val id: Int,
    /** A response to a HEAD request, which has no content whatever its content-length says (RFC 9110 section 6.4.1). */
    private val headRequest: Boolean,
    /**
     * A client stream opened before the server's preface (its SETTINGS, RFC 9113 section 3.4) arrived, under the initial
     * values of section 6.5.2: SETTINGS_MAX_CONCURRENT_STREAMS was not known yet.
     */
    val beforePeerSettings: Boolean = false,
    /** A CONNECT (classic or Extended, RFC 9113 section 8.5, RFC 8441): a 2xx makes it a tunnel. */
    val connect: Boolean = false,
) {
    /**
     * The CONNECT was answered with a 2xx: the stream is a tunnel (RFC 9113 section 8.5, RFC 9110 section 9.3.6). Its
     * DATA are the tunnel's bytes, not message content (no content-length applies), and no field section follows on it
     * either way: one received is a stream error PROTOCOL_ERROR, and none is sent.
     */
    var tunnel = false

    /** Completed with true at the peer's END_STREAM (after its content), with false when the stream fails first. */
    val remoteEnd = CompletableDeferred<Boolean>()

    /**
     * Content delivered by the core and not yet pulled by [body]: not credited to the peer yet, so never more than the
     * stream's receive window. Dropped when the stream fails before its message is complete ([H2Runtime.fail]).
     */
    val content = ContentQueue()

    /** The peer's END_STREAM arrived and the message passed its checks: [content] holds the rest of it. */
    var remoteEnded = false

    /**
     * The application gave [body] up while the stream goes on ([H2Runtime.cancelRead]): content is checked and counted as
     * it arrives, credited to the peer and dropped.
     */
    var readDropped = false

    /**
     * Content was dropped, or will be, because the stream was released before [body] was read to its end: a read after
     * that fails, whatever [remoteEnded] says (a body with bytes missing never ends in order).
     */
    var cutByRelease = false

    /** Our END_STREAM is queued (or our side ended otherwise: the peer stopped it after a complete response). */
    var localEnded = false

    /**
     * Server: which of the writer's takes ([H2Runtime.pollOutput]) had our END_STREAM, behind all of the response: no reset
     * recalls it any more, only the transport can still fail to take it. 0 before, [Long.MAX_VALUE] while a part of that
     * frame is still to be taken.
     */
    var endTake = 0L

    /** Why the stream failed; the body and the sender throw it. */
    var failure: Throwable? = null

    /**
     * Server: [failure] came after the whole response, or while the writer was at its end and it is not known yet whether the
     * transport takes that ([H2Runtime.failLocked]): it is not told to [failed].
     */
    @Volatile var failedAfterAnswer = false

    /** The RFC 9218 priority our DATA on this stream is sent with ([H2Runtime.setPriority]). */
    @Volatile var urgency = 3

    @Volatile var incremental = false

    /** Server: the raw value of the client's latest PRIORITY_UPDATE not applied yet (RFC 9218 section 7.1), and its number. */
    var priorityUpdate: String? = null
    var priorityUpdateSeq = 0L

    /** Server: the engine's [H2Runtime.schedule] (under the lock). */
    var priorityPolicy: PriorityPolicy? = null

    /** Server: the response chose its own priority (RFC 9218 section 8): the client's updates no longer reschedule it. */
    var priorityChosen = false

    /** The final field section arrived (on a client: the response head; on a server: the request head). */
    var headReceived = false

    var contentLength = -1L
    var received = 0L
    var noContent = false
    var released = false
    var trailers: List<Pair<String, String>>? = null

    /**
     * Completed with [failure] when the stream fails (a server's engine cancels the request's handler on it), but for a
     * server's stream that fails after its whole response ([failedAfterAnswer]).
     */
    val failed = CompletableDeferred<Throwable>()

    /**
     * The completion handlers of [failed] have run, or need not ([failedAfterAnswer]): a server's call is cancelled if it is to
     * be, and [failure] may be told ([H2Runtime.found]).
     */
    @Volatile var failureTold = false

    /** Test hook ([H2ServerStream.failureAwaitedForTest]). */
    @Volatile var failureAwaitedForTest: (() -> Unit)? = null

    /** Server: the request's END_STREAM came with its head ([H2ServerStream.endedWithHead]). */
    @Volatile var endedWithHead = false

    /** Wakes the body's reader. */
    val readable = Channel<Unit>(Channel.CONFLATED)

    /** Wakes the request body's sender: window available, or the stream failed. */
    val writable = Channel<Unit>(Channel.CONFLATED)

    /** The final response (client). */
    val head = CompletableDeferred<H2ResponseHead>()

    /** An interim (1xx) or the final response arrived: an `Expect: 100-continue` body may go (RFC 9110 section 10.1.1). */
    val answered = CompletableDeferred<Unit>()

    /** A 100 (Continue) arrived: the server asked for the content. Set before [answered] and [head] complete. */
    @Volatile var continued = false

    val body = H2BodyChannel(this)

    /** Under the runtime's lock: all of the message's content came and was taken off the stream, its END_STREAM or not. */
    fun contentTaken(): Boolean =
        failure == null && headReceived && content.isEmpty() &&
            (remoteEnded || noContent || (contentLength >= 0 && received >= contentLength))

    fun responseHasNoContent(status: Int): Boolean = headRequest || status == 204 || status == 304
}

/**
 * The coroutine driver of one [H2ConnectionCore] over a byte stream (ADR-0017, ADR-0004): one coroutine reads the
 * transport into the core, one writes what the core polls, one runs its timers and the optional PING interval. Every core
 * call runs under [lock] and never suspends; the core's events are dispatched in order, one dispatcher at a time, outside
 * the lock. The driver's contract with the core holds here: [H2ConnectionCore.consumed] as the application pulls the
 * content, [H2ConnectionCore.release] for every stream, `poll` and `onTimeout` on [clock].
 */
internal class H2Runtime(
    role: Role,
    val settings: Http2Settings,
    private val input: ByteReadChannel,
    private val output: ByteWriteChannel,
    parent: CoroutineScope,
    /** Monotonic nanoseconds. */
    val clock: () -> Long,
    /** PING period, nanoseconds; [Long.MAX_VALUE] for none. A PING unanswered when the next is due ends the connection. */
    private val pingIntervalNanos: Long,
    private val closeTransport: () -> Unit,
    /** Capacity or usability changed: a stream was released, the peer's limits or a GOAWAY arrived, the connection ended. */
    private val onChange: () -> Unit,
    /** A server's new request stream, its request already validated. */
    private val onRequest: ((StreamRt, io.kuicksilver.http2.message.H2Request, List<Pair<String, String>>) -> Unit)? = null,
    /** A server's fields for the responses the runtime makes itself (the 431): the engine's `date`, say. */
    private val ownResponseFields: () -> List<Pair<String, String>> = { emptyList() },
    /**
     * The code of the connection error (RFC 9113 section 5.4.1) a failure of [input] stands for, when the transport reports
     * something the protocol makes one (a TLS 1.2 renegotiation, section 9.2.1: PROTOCOL_ERROR); null: the connection was lost.
     */
    private val connectionErrorOf: (Throwable) -> Http2ErrorCode? = { null },
    /**
     * Ends the transport in order once the protocol is over and everything was written (the last GOAWAY flushed into
     * [output]): the transport's own close (TLS close_notify) goes after those bytes, bounded by its owner. Null:
     * [closeTransport]. A transport that failed or was lost is always closed with [closeTransport].
     */
    private val closeTransportGracefully: (() -> Unit)? = null,
    /** A server that accepts Extended CONNECT (RFC 8441): SETTINGS_ENABLE_CONNECT_PROTOCOL = 1, and `:protocol` is valid. */
    private val enableConnectProtocol: Boolean = false,
    /**
     * A client's ALTSVC frames (RFC 7838 section 4) as the core passed them: the Origin field of one on stream 0, null for
     * one on a stream of ours (the origin of the requests this connection carries), and the `Alt-Svc` field value.
     * Called while events are dispatched: it must not block. A callback that throws is ignored.
     */
    private val onAltSvc: ((origin: String?, value: String) -> Unit)? = null,
    /**
     * Milliseconds, for how long the connection has been quiet or idle ([lastReceived], [idleSince]): a clock that may go on
     * while the device sleeps, as the peer's does. The protocol's own timers run on [clock].
     */
    val idleClock: () -> Long = { clock() / 1_000_000 },
    /** Server: how long a failed stream waits for the transport to take the end of its response ([awaitEndTaken]). */
    val sendBound: Duration = 5.minutes,
) {
    private val client = role == Role.CLIENT

    /** The lock of the short, non-suspending sections around the core: it is also taken from completion handlers. */
    val lock = SpinLock()
    val core = H2ConnectionCore(role, settings, clock(), enableConnectProtocol)
    private val streams = HashMap<Int, StreamRt>()
    private val pending = ArrayDeque<H2Event>()
    private var dispatching = false

    /** The event taken from [pending] whose dispatch runs: what it says of its stream is not recorded yet, perhaps. */
    private var inDispatch: H2Event? = null
    private val kick = Channel<Unit>(Channel.CONFLATED)
    private val timerKick = Channel<Unit>(Channel.CONFLATED)

    /**
     * Counts what the writer handed to the transport, and failed streams: an `endStream` that waits for its frame's
     * predecessor wakes on either (a stream reset meanwhile would leave the writer nothing to write).
     */
    private val written = MutableStateFlow(0L)

    private val job = SupervisorJob(parent.coroutineContext[Job])
    private val scope = CoroutineScope(parent.coroutineContext + job)

    init {
        // the leak sentinel's record of this connection (off in production: one read): it ends with the runtime's coroutines
        val leak = LeakRegistry.open("h2.connection")
        if (leak != 0L) job.invokeOnCompletion { LeakRegistry.close(leak) }
    }

    /** Completed by the peer's first SETTINGS (its preface, RFC 9113 section 3.4); failed when the connection ends first. */
    val prefaceReceived = CompletableDeferred<Unit>()

    /** The peer's preface (its first SETTINGS) arrived. */
    val peerPrefaceReceived: Boolean get() = lock.withLock { core.peerPrefaceReceived }

    /** The connection ended because the peer's preface did not arrive by the deadline of [expectPeerPrefaceWithin]. */
    val peerPrefaceMissed: Boolean get() = lock.withLock { core.peerPrefaceMissed }

    /** Ends the connection with SETTINGS_TIMEOUT unless the peer's preface arrives within [nanos] from now (the core's timer). */
    fun expectPeerPrefaceWithin(nanos: Long) {
        if (nanos == Long.MAX_VALUE) return
        val now = clock()
        withCore { expectPeerPrefaceBy(if (now > Long.MAX_VALUE - nanos) Long.MAX_VALUE else now + nanos) }
    }

    /** Completed when the connection is over, with nothing left to write. */
    val closed = CompletableDeferred<Unit>()

    /**
     * Completed when the protocol ended, possibly with frames still to write ([closed] follows). [closeCause] is set by
     * then, and earlier for a lost transport: at the loss ([lost]), before the GOAWAY sent for it ends the protocol.
     */
    val ended = CompletableDeferred<Unit>()

    /** The connection ended because the peer broke a flood limit (we sent ENHANCE_YOUR_CALM; not for a slow field block). */
    @Volatile var endedByFlood: Boolean = false
        private set

    /**
     * Why the connection ended: set as its end is noted ([takeEventsLocked]), or at once when the transport was lost
     * ([lost]), so whoever finds the connection unusable from then on finds why.
     */
    @Volatile var closeCause: Throwable? = null
        private set

    @Volatile var goAwayReceived: Boolean = false
        private set

    /** The error code of the peer's GOAWAY, once one arrived. */
    @Volatile var goAwayCode: Http2ErrorCode? = null
        private set

    @Volatile private var transportLost: Throwable? = null

    /** Whether [transportLost] is the peer's or the path's doing: false for a loss told in order ([lost], inOrder: the transport is sound). */
    @Volatile private var transportLostByPeer = true

    /** [transportLost] is no loss but an exception of this side's own code ([internalError]). */
    @Volatile private var lostByOwnFault = false

    @Volatile private var shuttingDown = false

    /** Under [lock]: no new reservation ([retire], [retireIfIdle]); streams already reserved may still be opened. */
    private var retired = false
    private val transportClosed = AtomicBoolean(false)

    /** The bounded wait of [closeWithinBound] has started (once per connection). */
    private val closeBoundStarted = AtomicBoolean(false)

    private var awaitingPong = -1L // under lock

    /** Bytes read from the peer and fed to the core (the reader stops when the connection ends). */
    @Volatile var bytesRead: Long = 0
        private set

    /** When bytes last arrived from the peer, on [idleClock]. */
    @Volatile var lastReceived: Long = idleClock()
        private set

    /** PINGs of [checkHealth] waiting for their acknowledgement, by payload (under lock). */
    private val healthPings = HashMap<Long, CompletableDeferred<Unit>>()

    /** Streams reserved by the pool and not released (under lock). */
    private var reserved = 0

    /**
     * Streams that count toward the peer's SETTINGS_MAX_CONCURRENT_STREAMS (under lock): those reserved, and those released
     * whose last frame the writer has not taken yet, which the peer still has open (RFC 9113 section 5.1.2).
     */
    private val slotsTaken: Int get() = reserved + core.releasedOpen

    /** When [slotsTaken] last fell to 0, on [idleClock]. */
    @Volatile var idleSince: Long = idleClock()
        private set

    /**
     * The frame writer, [output]'s only writer: the transport is closed from it, or once it has ended ([closeTransportHard]).
     * Set before the reader starts, whose loss of the input closes the transport.
     */
    @Volatile var writer: Job? = null
        private set

    @OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class) // ATOMIC: a writer cancelled before it ran still closes the transport
    fun start() {
        writer = scope.launch(CoroutineName("kuicksilver-h2-writer"), start = CoroutineStart.ATOMIC) { writeLoop() }
        scope.launch(CoroutineName("kuicksilver-h2-reader")) { readLoop() }
        scope.launch(CoroutineName("kuicksilver-h2-timer")) { timerLoop() }
    }

    // ---- the core under the lock, events after it ----

    private inline fun <T> withCore(block: H2ConnectionCore.() -> T): T {
        var wantsWrite = false
        var dropped = false
        try {
            return lock.withLock {
                try {
                    core.block()
                } finally {
                    // wantsWrite first: finding DATA that waits can give connection window back and wake writers
                    wantsWrite = core.wantsWrite || core.isClosed
                    if (core.queuedDropped != queuedDroppedSeen) {
                        queuedDroppedSeen = core.queuedDropped
                        dropped = true
                    }
                    takeEventsLocked()
                }
            }
        } finally {
            // frames the core dropped from a queue (the peer's reset of a stream whose END_STREAM was still queued, a
            // connection error) are never written: the waits for them look again ([awaitQueuedWritten]); a stream complete
            // both ways is not failed, so nothing else wakes them
            if (dropped) written.update { it + 1 }
            afterCore(wantsWrite)
        }
    }

    /** The core's [H2ConnectionCore.queuedDropped] as [withCore] last saw it. Under [lock]. */
    private var queuedDroppedSeen = 0L

    /**
     * [withCore] for a call the core may refuse because the stream ended under us (IllegalStateException from
     * `sendHeaders`, `sendData`, `endStream`): null then. Only the core's own call is guarded: an exception out of the
     * event dispatch that follows (a callback of the engine) is not a refusal and passes through.
     */
    private inline fun <T : Any> withCoreUnlessRefused(crossinline block: H2ConnectionCore.() -> T): T? =
        withCore {
            try {
                block()
            } catch (_: IllegalStateException) {
                null
            }
        }

    /** Runs right before a body's END_STREAM is queued (tests: the peer's reset arrives in that gap). */
    internal var beforeEndStreamForTest: (() -> Unit)? = null

    /**
     * Runs right after the core's section that queued a body's END_STREAM (on its last DATA frame or an empty one) has
     * released the lock and woken the writer, before the sender returns (tests: the connection ends in that gap).
     */
    internal var afterEndStreamQueuedForTest: (() -> Unit)? = null

    /** Test hook: runs in [writeLoop] before each frame it takes from the core ([H2ClientConnection.writerPassForTest]). */
    @Volatile internal var writerPassForTest: (suspend () -> Unit)? = null

    /** Tests: another thread is dispatching events, so this thread's events wait for it ([releaseDispatchForTest]). */
    internal fun holdDispatchForTest() {
        lock.withLock { dispatching = true }
    }

    /** Tests, with the dispatch held: the other thread took the next event and stands before its dispatch. */
    internal fun takeEventForTest() {
        lock.withLock { inDispatch = pending.removeFirst() }
    }

    internal fun releaseDispatchForTest() {
        lock.withLock { inDispatch }?.let(::dispatch)
        lock.withLock {
            dispatching = false
            inDispatch = null
        }
        afterCore(false)
    }

    /** Tests: feeds peer bytes into the core without dispatching their events (they stay pending). */
    internal fun receiveWithoutDispatchForTest(bytes: ByteArray) {
        lock.withLock {
            core.receive(bytes, 0, bytes.size, clock())
            takeEventsLocked()
        }
    }

    /**
     * Queues the core's events for dispatch (under the lock). A peer's GOAWAY and the connection's end are noted here, not at
     * their dispatch: the core has already closed or refuses streams for them, and whoever finds that out meanwhile must
     * also find why: the GOAWAY's code (HTTP_1_1_REQUIRED, RFC 9113 section 7) and the connection's end ([closeCause],
     * which [guarded] reports). An HTTP_1_1_REQUIRED stays: a later GOAWAY (section 6.8 allows several) does not take it back.
     */
    private fun takeEventsLocked() {
        while (true) {
            val e = core.nextEvent() ?: break
            if (e is H2Event.GoAway) {
                if (goAwayCode != Http2ErrorCode.HTTP_1_1_REQUIRED) goAwayCode = e.code
                goAwayReceived = true
            }
            if (e is H2Event.Closed && closeCause == null) closeCause = closedCause(e)
            if (e is H2Event.SlotFreed && slotsTaken == 0) idleSince = idleClock()
            pending.addLast(e)
        }
    }

    /** Why the connection ended with [e]: the transport's loss when that came first, else the core's end. */
    private fun closedCause(e: H2Event.Closed): Http2Exception.ConnectionClosed =
        transportLost?.let(::lostCause)
            ?: Http2Exception.ConnectionClosed(e.code, e.byPeer, notProcessed = false, "the connection ended (${e.code}): ${e.reason}")

    /** The connection's end when its transport failed with [lost]. */
    private fun lostCause(lost: Throwable): Http2Exception.ConnectionClosed =
        ownFaultCause(lost, notProcessed = false)
            ?: Http2Exception.ConnectionClosed(
                goAwayCode,
                byPeer = transportLostByPeer,
                notProcessed = false,
                "the connection was lost: ${lost.message}",
                lost,
            )

    /** The connection's end when [lost] is an exception of this side's own code ([internalError]); null when it is a loss. */
    private fun ownFaultCause(
        lost: Throwable,
        notProcessed: Boolean,
    ): Http2Exception.ConnectionClosed? {
        if (!lostByOwnFault) return null
        return Http2Exception.ConnectionClosed(
            Http2ErrorCode.INTERNAL_ERROR,
            byPeer = false,
            notProcessed,
            "the connection ended on an internal error of this side: $lost",
            lost,
        )
    }

    /**
     * Wakes the writer when the core has something to write (only then: the writer's own poll would wake it forever) and
     * the timer (a deadline may have moved), then dispatches the events in order, one dispatcher at a time.
     */
    private fun afterCore(wantsWrite: Boolean) {
        if (wantsWrite) kick.trySend(Unit)
        timerKick.trySend(Unit)
        while (true) {
            val e =
                lock.withLock {
                    if (dispatching) return
                    pending.removeFirstOrNull()?.also {
                        dispatching = true
                        inDispatch = it
                    } ?: return
                }
            try {
                dispatch(e)
            } finally {
                lock.withLock {
                    dispatching = false
                    inDispatch = null
                }
            }
        }
    }

    private fun dispatch(e: H2Event) {
        when (e) {
            is H2Event.HeadersReceived -> {
                onHeaders(e)
            }

            is H2Event.Data -> {
                onData(e)
            }

            is H2Event.StreamReset -> {
                onReset(e)
            }

            is H2Event.GoAway -> {
                onGoAway(e)
            }

            is H2Event.SettingsChanged -> {
                prefaceReceived.complete(Unit)
                onChange()
            }

            is H2Event.PriorityUpdate -> {
                val s = lock.withLock { streams[e.streamId] } ?: return
                applyPriorityUpdate(s, e.value)
            }

            is H2Event.WindowAvailable -> {
                lock.withLock { streams[e.streamId] }?.writable?.trySend(Unit)
            }

            is H2Event.SlotFreed -> {
                onChange() // a request waiting for a stream can take it ([tryReserve])
            }

            is H2Event.AltSvc -> {
                runCatching { onAltSvc?.invoke(e.origin, e.value) }
            }

            is H2Event.PingAck -> {
                val health =
                    lock.withLock {
                        if (e.payload == awaitingPong) awaitingPong = -1
                        healthPings.remove(e.payload)
                    }
                health?.complete(Unit)
            }

            is H2Event.Closed -> {
                onClosed(e)
            }
        }
    }

    // ---- events ----

    private fun onHeaders(e: H2Event.HeadersReceived) {
        val s = lock.withLock { streams[e.streamId] }
        if (s == null) {
            // only the section that opened the stream is a request: trailers on a stream the handler already released (its
            // response still being written) are dropped, never processed as a new one (RFC 9113 sections 8.1, 5.1.2)
            if (!client && e.opening) newRequest(e)
            return
        }
        // a failed stream takes nothing more, as for its DATA ([onData]): this section was read before the stream failed and
        // is dispatched after (a malformed message with more frames behind it, a failure on another thread)
        if (lock.withLock { s.failure != null }) return
        if (e.tooLarge) {
            // RFC 9113 section 8.2 and the core's contract: a client fails the request; the stream is no longer wanted
            failAndReset(
                s,
                Http2Exception.FieldSectionTooLarge(
                    "the field section of stream ${e.streamId} is above ${settings.maxHeaderListSize} bytes",
                    sending = false,
                ),
                Http2ErrorCode.CANCEL,
            )
            return
        }
        val first = lock.withLock { !s.headReceived }
        // RFC 9113 section 8.5: after the initial HEADERS of each side only DATA (and stream management frames) go on a
        // connected stream, "and MUST be treated as a stream error (Section 5.4.2) if received"; a CONNECT request has no
        // content (RFC 9110 section 9.3.6), so a server takes no trailers on one either
        if (!first &&
            (s.tunnel || (!client && s.connect))
        ) {
            return malformed(s, "a field section on a CONNECT stream (RFC 9113 section 8.5)")
        }
        if (first) {
            val r =
                try {
                    H2Messages.parseResponse(e.fields, s.connect)
                } catch (m: MalformedMessage) {
                    return malformed(s, m.reason)
                }
            if (r.status in 100..199) {
                if (r.status == 100) s.continued = true
                s.answered.complete(Unit) // 100 Continue, 103 Early Hints...: the core refused 101 and 1xx with END_STREAM
                return
            }
            // RFC 9110 section 9.3.6: a 2xx to CONNECT switches to tunnel mode right after the header section, and "A client
            // MUST ignore any Content-Length or Transfer-Encoding header fields received in a successful response to CONNECT"
            // (parseResponse gave no length for it)
            val tunnel = s.connect && r.status in 200..299
            lock.withLock {
                s.headReceived = true
                s.tunnel = tunnel
                s.contentLength = r.contentLength
                s.noContent = !tunnel && s.responseHasNoContent(r.status)
            }
            // the head first: a body waiting for an answer (`Expect: 100-continue`) that wakes on this one finds the final
            // response there (H2ClientStream.hasResponse) and is not sent, never woken between the two
            s.head.complete(H2ResponseHead(r.status, r.fields, e.neverIndexed.regularOnly(), r.receivedStatus))
            s.answered.complete(Unit)
            if (e.endStream) endOfMessage(s)
        } else {
            // trailers (RFC 9113 section 8.1): the core made sure they carry END_STREAM
            val t =
                try {
                    H2Messages.parseTrailers(e.fields)
                } catch (m: MalformedMessage) {
                    return malformed(s, m.reason)
                }
            endOfMessage(s, t)
        }
    }

    private fun newRequest(e: H2Event.HeadersReceived) {
        val handler = onRequest ?: return
        val s = StreamRt(this, e.streamId, headRequest = false, connect = isConnect(e.fields))
        lock.withLock {
            s.priorityUpdate = e.priorityUpdate
            if (e.priorityUpdate != null) s.priorityUpdateSeq = ++priorityUpdates
            streams[e.streamId] = s
        }
        if (e.tooLarge) {
            // RFC 9113 section 8.2 and the core's contract: a server answers 431. The stream may no longer be sendable by now
            // (the peer's RST_STREAM, a stream or connection error later in the same read): nothing goes then, and a 431 head
            // above the peer's own SETTINGS_MAX_HEADER_LIST_SIZE (section 6.5.2) cannot go either, so the stream is reset;
            // either way the stream is released, and this event never fails the dispatcher (another stream's caller)
            try {
                withCore {
                    try {
                        sendHeaders(s.id, listOf(":status" to "431") + ownResponseFields(), endStream = true)
                    } catch (_: IllegalStateException) {
                        // ended under us: nothing to answer
                    } catch (_: H2HeaderListTooLarge) {
                        reset(s.id, Http2ErrorCode.CANCEL, clock())
                    }
                    release(s.id)
                }
            } finally {
                lock.withLock { streams.remove(s.id) }
            }
            return
        }
        val parsed =
            try {
                H2Messages.parseRequest(e.fields, connectProtocolEnabled = enableConnectProtocol)
            } catch (m: MalformedMessage) {
                malformed(s, m.reason)
                withCore { release(s.id) }
                lock.withLock { streams.remove(s.id) }
                return
            }
        // RFC 9110 section 9.3.6: "A CONNECT request message does not have content"; what the client sends after its head
        // is the tunnel's (RFC 9113 section 8.5), so a content-length it carried is not held against those bytes
        val r = if (parsed.method == "CONNECT") parsed.withoutContentLength() else parsed
        if (e.endStream && r.contentLength > 0) {
            // RFC 9113 section 8.1.1: no DATA can follow, so the content cannot match its content-length; never delivered
            malformed(s, "content-length ${r.contentLength} on a request without content")
            withCore { release(s.id) }
            lock.withLock { streams.remove(s.id) }
            return
        }
        lock.withLock {
            s.headReceived = true
            s.contentLength = r.contentLength
        }
        s.endedWithHead = e.endStream
        handler(s, r, e.neverIndexed.regularOnly())
        if (e.endStream) endOfMessage(s)
    }

    private fun onData(e: H2Event.Data) {
        val s = lock.withLock { streams[e.streamId] }
        if (s == null) {
            // released already: nobody reads it, so it goes back to the window at once
            withCore { consumed(e.streamId, e.data.size.toLong(), clock()) }
            return
        }
        var bad: String? = null
        var dropped = false
        var unread = false
        lock.withLock {
            when {
                s.failure != null -> {
                    dropped = true
                }

                // RFC 9113 section 8.1.1: a response with no content (HEAD, 204, 304) carrying content is malformed, and so is
                // content beyond its content-length
                s.noContent && e.data.isNotEmpty() -> {
                    bad = "content in a response that has none"
                }

                s.contentLength >= 0 && s.received + e.data.size > s.contentLength -> {
                    bad = "more content than content-length ${s.contentLength}"
                }

                else -> {
                    s.received += e.data.size
                    if (s.readDropped) {
                        unread = true
                    } else {
                        s.content.add(e.data)
                    }
                }
            }
        }
        if (dropped) {
            withCore { consumed(s.id, e.data.size.toLong(), clock()) }
            return
        }
        bad?.let {
            withCore { consumed(s.id, e.data.size.toLong(), clock()) }
            return malformed(s, it)
        }
        if (unread) withCore { consumed(s.id, e.data.size.toLong(), clock()) }
        s.readable.trySend(Unit)
        if (e.endStream) endOfMessage(s)
    }

    /**
     * END_STREAM: RFC 9113 section 8.1.1, the content must match a content-length (not for a response without content). A
     * stream that failed first does not end in order: its unread content was dropped with it ([failLocked]). The [trailers]
     * that ended the message are delivered with its end, so a message that is malformed or failed has none.
     */
    private fun endOfMessage(
        s: StreamRt,
        trailers: List<Pair<String, String>>? = null,
    ) {
        val bad =
            lock.withLock {
                if (s.failure != null) return
                if (!s.noContent && s.contentLength >= 0 && s.received != s.contentLength) {
                    "content of ${s.received} bytes, content-length ${s.contentLength}"
                } else {
                    s.trailers = trailers
                    s.remoteEnded = true
                    null
                }
            }
        if (bad != null) return malformed(s, bad)
        s.remoteEnd.complete(true)
        s.readable.trySend(Unit)
        s.writable.trySend(Unit)
    }

    /**
     * RFC 9113 section 8.1.1: a malformed message is a stream error of type PROTOCOL_ERROR. The peer caused it, so it takes
     * from the glitch budget as the core's own stream errors do (section 10.5; MadeYouReset, CVE-2025-8671): a peer that
     * sends malformed requests or responses without end cannot make us reset streams without end.
     */
    private fun malformed(
        s: StreamRt,
        reason: String,
    ) {
        failAndReset(
            s,
            Http2Exception.MalformedMessage("malformed message on stream ${s.id}: $reason"),
            Http2ErrorCode.PROTOCOL_ERROR,
            causedByPeer = true,
        )
    }

    private fun onReset(e: H2Event.StreamReset) {
        val s = lock.withLock { streams[e.streamId] } ?: return
        // RFC 9113 section 8.1: a server may answer before the whole request and then reset with NO_ERROR: the client stops
        // sending and keeps the response
        // (a client's NO_ERROR reset has no such meaning: on a server it fails the stream like any reset)
        if (client && e.byPeer && e.code == Http2ErrorCode.NO_ERROR && lock.withLock { s.remoteEnded }) {
            lock.withLock { s.localEnded = true }
            s.writable.trySend(Unit)
            return
        }
        fail(s, resetCause(e))
    }

    /** Why the stream of [e] ended: the transport's loss, this side's connection error, else the reset itself. */
    private fun resetCause(e: H2Event.StreamReset): Http2Exception {
        val lost = transportLost
        val ended = lock.withLock { core.isClosed }
        return when {
            lost != null -> {
                ownFaultCause(lost, e.notProcessed)
                    ?: Http2Exception.ConnectionClosed(
                        goAwayCode,
                        byPeer = transportLostByPeer,
                        notProcessed = e.notProcessed,
                        "the connection was lost" + (goAwayCode?.let { " after GOAWAY $it" } ?: "") + ": ${lost.message}",
                        lost,
                    )
            }

            !e.byPeer && ended -> {
                val local = localError
                Http2Exception.ConnectionClosed(
                    e.code,
                    byPeer = false,
                    e.notProcessed,
                    "the connection ended with ${e.code}" + (local?.let { ": ${it.second}" } ?: ""),
                    local?.first,
                )
            }

            else -> {
                Http2Exception.StreamReset(
                    e.streamId,
                    e.code,
                    e.byPeer,
                    e.notProcessed,
                    "stream ${e.streamId} reset with ${e.code}" + (if (e.byPeer) " by the peer" else "") +
                        (if (e.notProcessed) " (not processed)" else ""),
                )
            }
        }
    }

    private fun onGoAway(e: H2Event.GoAway) {
        // goAwayReceived and goAwayCode were set as the event was queued ([takeEventsLocked])
        onChange()
    }

    private fun onClosed(e: H2Event.Closed) {
        // set as the event was queued ([takeEventsLocked])
        val cause = closeCause ?: closedCause(e).also { closeCause = it }
        endedByFlood =
            transportLost == null && e.code == Http2ErrorCode.ENHANCE_YOUR_CALM && !e.byPeer && !lock.withLock { core.slowFieldBlock }
        ended.complete(Unit)
        prefaceReceived.completeExceptionally(cause)
        val left = lock.withLock { streams.values.toList() }
        for (s in left) fail(s, cause) // a complete response stays complete (fail keeps it)
        try {
            onChange()
        } finally {
            // also after an engine callback that threw: the transport is never left open
            kick.trySend(Unit) // the writer drains what is left, then closes the transport
            if (client) {
                // a server that stopped reading would hold the writer, and with it the transport and the pool's slot, for
                // good: the drain is bounded as for [lost] in order (a server bounds it by the engine's send-stall deadline)
                closeWithinBound()
            }
        }
    }

    /** Fails [s] with [cause] unless it already failed; a response read to its end stays complete. */
    fun fail(
        s: StreamRt,
        cause: Throwable,
    ): Boolean {
        if (!lock.withLock { failLocked(s, cause) }) return false
        signalFailed(s, cause)
        return true
    }

    /**
     * The part of [fail] under [lock]: records the failure; true when this call set it. [signalFailed] must follow.
     *
     * A server's stream whose whole response the transport has taken, END_STREAM included, fails for its request only, which the
     * client never finished: the client abandons nothing, and the handler may go on (RFC 9113 section 8.1; HTTP/3's rule too).
     * An END_STREAM still queued is dropped by whatever fails the stream (section 5.4.2). While the writer has it and no flush
     * has followed, the flush's outcome decides, whatever failed the stream ([settleTaken]), within [sendBound]; the body fails
     * at once all the same. "Taken" is all this side can tell: HTTP/2 does not say what the client has read. A tunnel's
     * END_STREAM ends one direction, no response.
     */
    private fun failLocked(
        s: StreamRt,
        cause: Throwable,
    ): Boolean {
        if (s.failure != null || (s.remoteEnded && s.localEnded)) return false
        s.failure = cause
        if (s.endTake > 0 && !s.tunnel) {
            val flushed = s.endTake <= flushedTake
            // a released stream has no handler left to tell; a writer that is over settles nothing any more
            val waits = !flushed && !s.released && !writerOver
            s.failedAfterAnswer = flushed || s.released || waits
            if (waits) unsettled += s
        }
        // content of a message that will never be complete is not read (the body fails with the cause): it is not held
        // until the application lets go of the stream. The core gave its window back to the connection when the stream
        // was reset, so the peer may already be filling that window again
        if (!s.remoteEnded) s.content.clear()
        return true
    }

    /** Under [lock]: how often the writer took output from the core, and the last of these takes that a flush has followed. */
    private var takes = 0L
    private var flushedTake = 0L

    /** Under [lock]: the failed streams whose response's end the writer has and has not flushed yet ([failLocked]). */
    private val unsettled = LinkedHashSet<StreamRt>()

    /** The writer's last take had the end of a response: a flush follows its write. Only the writer uses it. */
    private var endInTake = false

    /** The writer's next bytes for the transport; notes the responses that end with them. */
    private fun pollOutput(buf: ByteArray): Int =
        withCore {
            takes++
            val n = poll(buf, 0, clock())
            endInTake = endsHandedOut.isNotEmpty()
            endBegun?.let { this@H2Runtime.streams[it]?.endTake = Long.MAX_VALUE }
            while (true) this@H2Runtime.streams[endsHandedOut.removeFirstOrNull() ?: break]?.endTake = takes
            n
        }

    /**
     * The transport took everything the writer had: the streams that failed meanwhile and had their end in it have a whole
     * response. One whose last frame the writer has taken in part only waits on, for the flush behind the rest of it. The
     * caller counts [written] up after this, for [awaitEndTaken].
     */
    private fun settleTaken() {
        lock.withLock {
            flushedTake = takes
            if (unsettled.isNotEmpty()) unsettled.removeAll { it.endTake <= flushedTake }
        }
    }

    /** The writer is over: what still waited for it never went out whole, and is told to the handlers now. */
    private fun settleCut() {
        val cut = lock.withLock { unsettled.toList().also { unsettled.clear() } }
        for (s in cut) tellCut(s)
    }

    /** [s] failed before its response was whole, which showed only now: its handler is told. */
    private fun tellCut(s: StreamRt) {
        s.failedAfterAnswer = false
        val cause = lock.withLock { s.failure } ?: return
        runCatching { s.failed.complete(cause) } // an engine's handler that throws: the writer, and the other streams, go on
    }

    /**
     * Bounds the wait of [s], which failed while the writer was at the end of its response: a client that takes nothing holds the
     * writer for as long as the connection lives, and the handler is told after [sendBound] all the same.
     */
    private fun awaitEndTaken(s: StreamRt) {
        scope.launch(CoroutineName("kuicksilver-h2-end")) {
            withTimeoutOrNull(sendBound) { written.first { lock.withLock { s !in unsettled } } }
            if (lock.withLock { unsettled.remove(s) }) tellCut(s)
        }
    }

    /**
     * Fails [s] with [cause] ([fail]) and resets it with [code] in the core, in one section under [lock] ([mayReset] is
     * asked there too): true when this call failed it. Whoever the failure wakes (the call, which then ends; the
     * application, which goes on) finds the reset in the core already, so a request whose HEADERS the writer had not
     * taken yet has them dropped from the queue, and nothing of it goes out (RFC 9113 section 5.1: the stream stays idle
     * to the peer, and section 6.4 allows no RST_STREAM there). Failed first and reset after, the writer could take the
     * HEADERS in between and the reset then went out behind them: the request reached the server after the call failed.
     * [causedByPeer] (an error of the peer's) takes from the glitch budget ([H2ConnectionCore.reset]).
     *
     * The wake-up comes after [withCore] has dispatched the events pending on this thread (the StreamReset the core
     * emitted among them, and any engine callback they run, which must not block), so the waiters hear of the failure a
     * little later than when it was recorded; a thread that reads the stream under the lock in the meantime finds it.
     */
    private fun failAndReset(
        s: StreamRt,
        cause: Throwable,
        code: Http2ErrorCode,
        causedByPeer: Boolean = false,
        mayReset: () -> Boolean = { true },
    ): Boolean = failAndReset(s, code, causedByPeer, mayReset) { cause }

    /** The same with a [cause] made in that section, where the core says what of the stream went out. */
    private fun failAndReset(
        s: StreamRt,
        code: Http2ErrorCode,
        causedByPeer: Boolean = false,
        mayReset: () -> Boolean = { true },
        cause: H2ConnectionCore.() -> Throwable,
    ): Boolean {
        var set: Throwable? = null
        try {
            withCore {
                if (!mayReset()) return@withCore
                val failure = cause()
                if (failLocked(s, failure)) {
                    set = failure
                    reset(s.id, code, clock(), causedByPeer)
                }
            }
        } finally {
            // also when the dispatch of the core's events threw (an engine callback): the failure is recorded, so its
            // waiters must hear of it
            set?.let { signalFailed(s, it) }
        }
        return set != null
    }

    /**
     * The part of [fail] after [lock]: wakes whoever waits on [s] with its failure [cause]. The handlers of [StreamRt.failed]
     * run first (a server engine's cancels the call), before any other waiter wakes and before [found] tells the failure. They
     * do not run for a stream that failed after its whole response, and later, if at all, for one whose response the writer is
     * at the end of ([failLocked]).
     */
    private fun signalFailed(
        s: StreamRt,
        cause: Throwable,
    ) {
        try {
            if (!s.failedAfterAnswer) {
                s.failed.complete(cause)
            } else if (lock.withLock { s in unsettled }) {
                awaitEndTaken(s)
            }
        } finally {
            s.failureTold = true
            s.remoteEnd.complete(false)
            s.head.completeExceptionally(cause)
            s.answered.completeExceptionally(cause)
            s.readable.trySend(Unit)
            s.writable.trySend(Unit)
            written.update { it + 1 } // a sender waiting to end its body looks again (and finds the failure), and [found]
        }
    }

    /**
     * What a server's sender or reader of [s] throws for [failure], which it found in the stream: every such throw goes
     * through here. The failure is recorded under [lock] and the engine cancels the call right after it, on the thread that
     * recorded it, so another thread can find the failure while the call still counts as active. It waits here until the
     * engine was told, then ends with its own cancellation when it was cancelled, else with [failure]. The wait ends:
     * [signalFailed] follows every recorded failure on the same thread, without a wait in between. A failure of the caller's
     * own (its content, the send-stall deadline) does not come here, and neither does a client's, which has no such handler.
     */
    suspend fun found(
        s: StreamRt,
        failure: Throwable,
    ): Throwable {
        if (client || lock.withLock { s.failure == null }) return failure
        if (!s.failureTold) {
            written.first {
                val told = s.failureTold
                if (!told) s.failureAwaitedForTest?.invoke()
                told
            }
        }
        currentCoroutineContext().ensureActive()
        return failure
    }

    // ---- loops ----

    private suspend fun readLoop() {
        val buf = ByteArray(READ_BUFFER)
        try {
            while (true) {
                val n = input.readAvailable(buf, 0, buf.size)
                if (n < 0) {
                    // a channel closed with a cause answers -1 too: the cause says it failed, not ended
                    transportFailed(input.closedCause ?: ConnectionEndedException.PeerClosed("the peer closed the connection"))
                    return
                }
                if (n > 0 && !received(buf, n)) return
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: OwnFault) {
            internalError(e.fault)
        } catch (e: Throwable) {
            transportFailed(e)
        }
    }

    /**
     * The first [n] bytes of [buf] go to the core; false when the connection is over. A method of its own: ART 7 can
     * deoptimize the loop of [readLoop] at a call in it whose receivers are of several classes (likely the clocks) and abort
     * in the next GC (docs/spec/art7-deopt-loops.md).
     */
    private fun received(
        buf: ByteArray,
        n: Int,
    ): Boolean {
        bytesRead += n // one reader coroutine writes it
        lastReceived = idleClock()
        ownWork { withCore { receive(buf, 0, n, clock()) } }
        return !lock.withLock { core.isClosed }
    }

    /**
     * What [ownWork] found: [fault] came out of this side's own code (the core, the dispatch of its events with the
     * engine's callbacks in it), not out of the transport.
     */
    private class OwnFault(
        val fault: Throwable,
    ) : RuntimeException(null, fault)

    /**
     * Runs [block], a step of a loop that does not touch the transport. The transport's failures mean the connection was
     * lost ([lost], by the peer or the path); an exception out of this side's own code does not, and is told apart here
     * ([internalError]) so that a fault of the library or the engine is never reported as the network's.
     */
    private inline fun <T> ownWork(block: () -> T): T =
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            throw OwnFault(e)
        }

    /**
     * A loop of this connection failed with [fault], an exception of this side's own code: the connection ends as with
     * [lost] in order (the transport is sound: GOAWAY INTERNAL_ERROR, then its close), every stream fails with a
     * [Http2Exception.ConnectionClosed] that says so (INTERNAL_ERROR, not by the peer, [fault] as its cause), and nothing
     * is thrown: a loop's coroutine has nobody to throw to.
     */
    private fun internalError(fault: Throwable) {
        try {
            lost(fault, inOrder = true, ownFault = true)
        } catch (e: Throwable) {
            // the GOAWAY failed in the core, or its dispatch threw as well (an engine callback): the close is in place all
            // the same ([lost]), and no stream is left waiting for an end whose events may never be dispatched now
            if (e !== fault) fault.addSuppressed(e)
            val cause = closeCause ?: return
            val left = lock.withLock { streams.values.toList() }
            for (s in left) {
                try {
                    fail(s, cause)
                } catch (_: Throwable) {
                    // a completion handler of the engine's: the other streams still fail
                }
            }
            ended.complete(Unit)
            prefaceReceived.completeExceptionally(cause)
        }
    }

    /**
     * The input failed with [cause]: a connection error when [connectionErrorOf] says the transport reported one (GOAWAY with
     * its code on the output, which still works; RFC 9113 section 5.4.1), else the connection was lost.
     */
    private fun transportFailed(cause: Throwable) {
        val code = connectionErrorOf(cause)
        if (code == null) {
            lost(cause)
            return
        }
        // the transport's own reason, not a channel's wrapper of it
        val reason = generateSequence(cause) { it.cause }.mapNotNull { it.message }.lastOrNull() ?: "the transport failed"
        lock.withLock { if (localError == null) localError = cause to reason }
        withCore { goAway(code, reason.encodeToByteArray(), graceful = false, now = clock()) }
        onChange()
    }

    /** The writer ended (drained, failed or cancelled with the transport's loss): nothing queued is written any more. */
    @Volatile private var writerOver = false

    /** Why this side ended the connection with a connection error the transport reported ([transportFailed]), and its reason. */
    @Volatile private var localError: Pair<Throwable, String>? = null

    /**
     * How many times the writer asked the core for output and how many times the timer looked at its deadline, since the
     * connection started: loops that sleep when there is nothing to do go round a few times per frame or deadline, a loop
     * that does not shows here (the tests' liveness check).
     */
    @Volatile internal var writerPasses = 0L
        private set

    @Volatile internal var timerPasses = 0L
        private set

    private suspend fun writeLoop() {
        val buf = ByteArray(WRITE_BUFFER)
        var drained = false
        var emptyPolls = 0
        try {
            while (true) {
                // a hard close cancelled the writer ([closeTransportHard]): writes into an output with room never suspend, so
                // the cancellation is looked at here, not only at the next wait
                currentCoroutineContext().ensureActive()
                writerPassForTest?.invoke()
                writerPasses++ // one writer coroutine writes it
                val n = ownWork { pollOutput(buf) }
                if (n > 0) {
                    emptyPolls = 0
                    output.writeFully(buf, 0, n)
                    if (endInTake) {
                        // a busy connection may not come to the flush below for long, and a client that has the response by
                        // then may leave: what the transport took is known here
                        output.flush()
                        settleTaken()
                    }
                    written.update { it + 1 }
                    continue
                }
                output.flush()
                if (ownWork { lock.withLock { core.isClosed && !core.wantsWrite } }) {
                    drained = true
                    break
                }
                // woken again and again with nothing to write: the core and this loop disagree about what is due. Whatever
                // the reason, the loop then goes round at the timer's granularity, never as fast as a thread can
                if (++emptyPolls > EMPTY_POLLS_BEFORE_PAUSE) delay(LOOP_PAUSE_MILLIS)
                kick.receive()
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: OwnFault) {
            // what the core handed out may be lost with the exception, so nothing more is written: the transport is
            // closed as this loop ends (hard: not drained)
            internalError(e.fault)
        } catch (e: Throwable) {
            lost(e)
        } finally {
            // nothing queued is written from now on: the waits for the writer ([awaitQueuedWritten], a body's END_STREAM
            // behind its last DATA) look again, before the transport's close below, which may take its bound
            writerOver = true
            settleCut()
            written.update { it + 1 }
            // RFC 9113 section 5.4.1 and 6.8: the last GOAWAY is in the output; a transport that is still sound is closed
            // in order behind it (a hard close would drop what the transport has not sent yet)
            closeTransportOnce(graceful = drained && (transportLost == null || lostInOrder))
            closed.complete(Unit)
            job.cancel()
        }
    }

    private suspend fun timerLoop() {
        try {
            runTimers()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            // nothing here touches the transport: the core, or an engine callback in the dispatch of its events
            internalError(e)
        }
    }

    private suspend fun runTimers() {
        var nextPing = deadlineAfter(clock(), pingIntervalNanos)
        while (true) {
            timerPasses++ // one timer coroutine writes it
            val now = clock()
            val t = lock.withLock { if (core.isClosed) null else core.nextTimeout() ?: Long.MAX_VALUE } ?: return
            if (t <= now) {
                // a deadline that is still due after its timeout was handled would be handled again at once, for as long
                // as it stays: whatever the reason, the loop then goes round at its granularity, never as fast as a thread can
                val stillDue =
                    withCore {
                        onTimeout(now)
                        !isClosed && (nextTimeout() ?: Long.MAX_VALUE) <= now
                    }
                if (stillDue) delay(LOOP_PAUSE_MILLIS)
                continue
            }
            if (nextPing <= now) {
                val unanswered = lock.withLock { awaitingPong >= 0 }
                if (unanswered) {
                    // OkHttp's pingInterval: a PING still unanswered when the next one is due ends the connection; the
                    // transport is sound as far as we know, so its GOAWAY goes out first (RFC 9113 section 5.4.1)
                    lost(
                        ConnectionEndedException.PeerUnresponsive("no PING acknowledgement within ${pingIntervalNanos / 1_000_000} ms"),
                        inOrder = true,
                    )
                    return
                }
                withCore { awaitingPong = ping(now) }
                nextPing = deadlineAfter(now, pingIntervalNanos)
                continue
            }
            val deadline = minOf(t, nextPing)
            // rounded up to the next millisecond (deadline > now here; no sum that a far deadline could overflow)
            val waitMs = if (deadline == Long.MAX_VALUE) Long.MAX_VALUE else (deadline - now - 1) / 1_000_000 + 1
            withTimeoutOrNull(waitMs) { timerKick.receive() }
        }
    }

    /**
     * The transport failed or ended under the core ([cause]): every open stream fails, and the transport is closed. [inOrder]:
     * the transport itself is sound (a peer that stopped answering, a fault of this side), so the GOAWAY is written and the
     * transport closed in order behind it, or hard after [IN_ORDER_CLOSE_BOUND] when the writer cannot get it out. Called
     * again, or on a connection that ended already (whose last GOAWAY may still be on its way out), it sends nothing more:
     * in order it leaves the close to the writer within the same bound, otherwise it closes the transport at once. After an
     * earlier [lost] that was not in order the transport is closed already, and either way nothing more happens. The close
     * is in place also when the GOAWAY's dispatch throws (an engine callback).
     */
    fun lost(
        cause: Throwable,
        inOrder: Boolean = false,
        /** [cause] is an exception of this side's own code ([internalError]), not a loss. */
        ownFault: Boolean = false,
    ) {
        val first =
            lock.withLock {
                if (transportLost == null && !core.isClosed) {
                    transportLostByPeer = !inOrder
                    lostByOwnFault = ownFault
                    transportLost = cause
                    // at once, with the loss: whoever finds the connection unusable from now on (a stream opened on a
                    // reservation taken before, a new connection that takes no stream) reports why, before the GOAWAY below
                    // closes the core and its Closed event would set it
                    if (closeCause == null) closeCause = lostCause(cause)
                    true
                } else {
                    false
                }
            }
        // the core reports every stream (those that never went out as not processed) and its end
        if (first && inOrder) lostInOrder = true
        try {
            if (first) withCore { goAway(Http2ErrorCode.INTERNAL_ERROR, ByteArray(0), graceful = false, now = clock()) }
        } finally {
            if (inOrder) closeWithinBound() else closeTransportHard()
        }
    }

    /**
     * The transport closes in order once the writer has drained ([closed]), or hard when it has not within
     * [IN_ORDER_CLOSE_BOUND]; at once also when the runtime's scope is cancelled already (the wait runs atomically). One
     * wait per connection ([closeBoundStarted]): [lost] in order and the end of the connection both ask for it; a later
     * caller relies on the first wait's deadline, so it gets less than the full bound.
     */
    @OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class) // CoroutineStart.ATOMIC: the wait's finally runs even if never started
    private fun closeWithinBound() {
        if (!closeBoundStarted.compareAndSet(false, true)) return
        scope.launch(CoroutineName("kuicksilver-h2-close"), start = CoroutineStart.ATOMIC) {
            var drained = false
            try {
                drained = withTimeoutOrNull(IN_ORDER_CLOSE_BOUND) { closed.await() } != null
            } finally {
                if (!drained) closeTransportHard()
            }
        }
    }

    /**
     * Closes the transport at once, from outside the writer (a loss the reader found, the engine's abort, the in-order bound
     * passed): the writer is cancelled and closes the transport itself as it ends ([writeLoop]'s finally), with nothing
     * written after the close. The transport's close ends [output], and ktor-io's close of a channel without autoFlush (a
     * server engine's `openWriteChannel()`) first moves the channel's write buffer to the socket's writer: unsynchronized
     * against a write running at that moment, the two change one kotlinx-io Buffer at once, a segment can go back to
     * kotlinx-io's pool (the process's, on the JVM and Android) while the write still fills it, and another connection's
     * buffer takes it. A writer that has not ended after [WRITER_STOP_BOUND] (a write that does not return) is cut off:
     * [output] is ended with `cancel(null)`, which touches neither buffer (what the writer had not flushed is dropped, as by
     * any hard close), and the transport is closed; the transport's own close then finds [output] ended and moves nothing.
     */
    @OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class) // CoroutineStart.ATOMIC: the wait's finally runs even if never started
    private fun closeTransportHard() {
        val w = writer
        if (w == null || w.isCompleted) {
            closeTransportOnce(graceful = false)
            return
        }
        w.cancel()
        if (!writerStopBoundStarted.compareAndSet(false, true)) return
        scope.launch(CoroutineName("kuicksilver-h2-writer-stop"), start = CoroutineStart.ATOMIC) {
            try {
                withTimeoutOrNull(WRITER_STOP_BOUND) { w.join() }
            } finally {
                // the writer's own end closed the transport (closeTransportOnce in its finally), or it is still inside a write
                if (!transportClosed.load()) {
                    runCatching { output.cancel(null) }
                    closeTransportOnce(graceful = false)
                }
            }
        }
    }

    /** The bounded wait of [closeTransportHard] has started (once per connection). */
    private val writerStopBoundStarted = AtomicBoolean(false)

    /** [lost] was told the transport is sound: the writer closes it in order. */
    @Volatile private var lostInOrder = false

    private fun closeTransportOnce(graceful: Boolean) {
        if (!transportClosed.compareAndSet(false, true)) return
        val gracefully = closeTransportGracefully
        runCatching { if (graceful && gracefully != null) gracefully() else closeTransport() }
    }

    // ---- the driver's actions ----

    /** Not ending, not told to go away, transport alive: a new stream may be opened. */
    val usable: Boolean get() = lock.withLock { usableLocked() }

    private fun usableLocked(): Boolean =
        !core.isClosed && !goAwayReceived && transportLost == null && !shuttingDown && !retired && core.streamIdsLeft

    /** Takes a stream slot within the peer's SETTINGS_MAX_CONCURRENT_STREAMS; false when full or not [usable]. */
    fun tryReserve(): Boolean =
        lock.withLock {
            // before the peer's preface one stream (the request that opened the connection): its SETTINGS_MAX_CONCURRENT_STREAMS
            // is not known yet, and a burst under the initial "unlimited" (RFC 9113 section 6.5.2) would only be refused
            val limit = if (core.peerPrefaceReceived) core.peerMaxConcurrentStreams else 1L
            if (!usableLocked() || slotsTaken >= limit) {
                false
            } else {
                reserved++
                true
            }
        }

    fun unreserve() {
        val drained =
            lock.withLock {
                reserved--
                if (slotsTaken == 0) idleSince = idleClock()
                reserved == 0 && (retired || !core.streamIdsLeft) && !core.isClosed
            }
        // a connection that is retired, or without identifiers left, has nothing more to do: GOAWAY and close, now that its
        // streams are done (a GOAWAY earlier could reach the server before the last stream's HEADERS)
        if (drained) shutdown()
        onChange()
    }

    /** Streams reserved and not released, and those released that the peer still has open ([slotsTaken]). */
    val reservedStreams: Int get() = lock.withLock { slotsTaken }

    /** Bytes of content the streams hold for their bodies, delivered and not yet pulled (tests: the memory a connection holds). */
    internal val contentHeld: Long
        get() = lock.withLock { streams.values.sumOf { it.content.size } }

    /** How many arrays hold [contentHeld] (tests). */
    internal val contentArrays: Int
        get() = lock.withLock { streams.values.sumOf { it.content.arrayCount } }

    /** The peer's SETTINGS_MAX_CONCURRENT_STREAMS. */
    val peerMaxConcurrentStreams: Long get() = lock.withLock { core.peerMaxConcurrentStreams }

    /** Opens a client stream with [fields] (already valid, RFC 9113 section 8.3.1) on a reservation of [tryReserve]. */
    fun open(
        fields: List<Pair<String, String>>,
        endStream: Boolean,
        headRequest: Boolean,
        urgency: Int = 3,
        incremental: Boolean = false,
        neverIndexed: Set<String> = emptySet(),
    ): StreamRt {
        var s: StreamRt? = null
        val connect = isConnect(fields)
        try {
            withCore {
                val id = openStream(fields, endStream, urgency, incremental, neverIndexed)
                val rt = StreamRt(this@H2Runtime, id, headRequest, beforePeerSettings = !peerPrefaceReceived, connect = connect)
                rt.urgency = urgency
                rt.incremental = incremental
                rt.localEnded = endStream
                this@H2Runtime.streams[id] = rt
                s = rt
            }
            // the last identifier went (section 5.1.1): no new stream here (usable is false), and the connection ends once
            // its streams are done (unreserve)
            if (!lock.withLock { core.streamIdsLeft }) onChange()
        } catch (e: H2StreamLimit) {
            throw Http2Exception.StreamReset(
                0,
                Http2ErrorCode.REFUSED_STREAM,
                byPeer = false,
                notProcessed = true,
                e.message ?: "stream limit",
            )
        } catch (e: H2ConnectionUnusable) {
            throw unusable(e)
        } catch (e: H2HeaderListTooLarge) {
            throw Http2Exception.FieldSectionTooLarge("the request's ${e.message}", sending = true)
        }
        return s!!
    }

    /**
     * Why [open] found the connection unusable. When the connection ended (its transport failed, a connection error), that
     * end, as the streams open at the time get it ([closeCause]): a reservation taken before the transport failed met the
     * GOAWAY this side sends at the loss ([lost]) and reported only "the connection is going away", without the reason (a
     * client's TLS 1.3 handshake completes on its side before the server checks its certificate, and the server's alert,
     * certificate_required, ends the input as the request opens its stream). The stream was never sent either way.
     */
    private fun unusable(e: H2ConnectionUnusable): Http2Exception.ConnectionClosed {
        (closeCause as? Http2Exception.ConnectionClosed)?.let { ended ->
            return Http2Exception.ConnectionClosed(ended.code, ended.byPeer, notProcessed = true, ended.message ?: "", ended.cause)
        }
        return Http2Exception.ConnectionClosed(goAwayCode, byPeer = goAwayReceived, notProcessed = true, e.message ?: "unusable")
    }

    /** Waits until the peer ended its side of [s] in order (true) or the stream failed (false). */
    suspend fun awaitRemoteEnd(s: StreamRt): Boolean = s.remoteEnd.await()

    /**
     * Suspends until nothing of [s] waits in the core's queue: what it queued (its END_STREAM) was handed to the transport
     * by the writer, which writes in order, so a RST_STREAM queued after this returns goes out after it. A reset drops
     * what is still queued (RFC 9113 section 5.4.2: it is the stream's last frame). At once for a stream that is gone, and
     * once the writer is over ([writerOver]: the transport was lost or closed, nothing queued is written any more); the
     * caller bounds the wait (a transport that takes nothing more). The peer's reset of a stream that ended both ways, or
     * a connection error, drops its queue without failing it (it is complete): [withCore] wakes this wait then, as the
     * writer's end does, since no stream failure will.
     */
    suspend fun awaitQueuedWritten(s: StreamRt) {
        while (true) {
            val seen = written.value
            if (writerOver || !lock.withLock { core.hasQueued(s.id) }) return
            written.first { it != seen }
        }
    }

    /** RFC 9110 section 10.1.1: waits until the peer answered (an interim or final response), at most [millis]. */
    suspend fun awaitAnswer(
        s: StreamRt,
        millis: Long,
    ) {
        withTimeoutOrNull(millis) { runCatching { s.answered.await() } }
    }

    /**
     * Sends [source] as the content of [s] and ends it, within the peer's windows; a peer that holds it back (no window, a
     * connection it does not read) for longer than [stallMillis] (null: none) fails the stream with [stallError]
     * ([awaitPeer]); a client's only until the final response head came ([isStallBound]). Returns quietly when the peer
     * stopped the stream after a complete response (RFC 9113 section 8.1).
     */
    suspend fun sendBody(
        s: StreamRt,
        source: ByteReadChannel,
        stallMillis: Long?,
        stallError: () -> Throwable,
        end: Boolean = true,
    ) {
        // the sender's own: segments moved out of the source's buffer, copied once, into their DATA frame
        val piece = Buffer()
        var since = Long.MIN_VALUE // when the wait for the peer began ([awaitPeer]); it goes on until something was taken
        try {
            while (true) {
                if (!fill(source, piece)) {
                    source.closedCause?.let { throw it } // a body that failed is not a body that ended
                    break
                }
                // a source whose end is known with its last bytes (read to its end and closed without a cause, such as a
                // byte array) ends on its last DATA frame; the core sets END_STREAM only on the frame that takes the rest
                val last = end && source.isClosedForRead && source.closedCause == null
                while (!piece.exhausted()) {
                    if (!sendable(s)) return
                    // our side ends in the core's section that queues END_STREAM (it does so only on the frame that takes
                    // the rest): once the writer may send it, the client may close the connection, and a stream ended both
                    // ways is not failed for that (a complete response, RFC 9113 section 8.1)
                    val n = piece.size.toInt()
                    val k =
                        sendStep(s) {
                            sendData(s.id, n, endStream = last) { frame, at, length -> piece.readTo(frame, at, at + length) }
                                .also { if (last && it == n) s.localEnded = true }
                        } ?: continue
                    since = if (k > 0) Long.MIN_VALUE else awaitPeer(s, since, stallMillis, stallError) { s.writable.receive() }
                }
                if (last) {
                    afterEndStreamQueuedForTest?.invoke()
                    return // ended with the last frame, above
                }
            }
            if (!end) return
            while (true) {
                if (!sendable(s)) return
                beforeEndStreamForTest?.invoke()
                // our side ends in the section that queues END_STREAM, as for the last DATA frame above
                val ended = sendStep(s) { endStream(s.id).also { if (it) s.localEnded = true } } ?: continue
                if (ended) {
                    afterEndStreamQueuedForTest?.invoke()
                    return
                }
                // the frame in the way was written or dropped, or the stream ended: [written] counts after each of them
                since =
                    awaitPeer(s, since, stallMillis, stallError) {
                        written.first { lock.withLock { s.failure != null || s.localEnded || !core.hasQueuedData(s.id) } }
                    }
            }
        } catch (e: CancellationException) {
            abandon(s, e)
            throw e
        } catch (e: Throwable) {
            val failure = lock.withLock { s.failure }
            // the stream's end ([sendable] threw it), or a failure of the source's or a deadline that came after one
            if (failure != null && (failure !== e || e is Http2Exception)) throw found(s, failure)
            abandon(s, e)
            throw e
        } finally {
            piece.clear() // what an ended stream took no more: its segments go back to the pool
        }
    }

    /**
     * Moves what [source] has into the empty [piece], up to [SEND_PIECE] bytes, suspending only while nothing is there: one
     * DATA frame of the default size per round, not one per segment of the source's buffer (8 KiB in ktor-io). False only when
     * [source] is closed for read: a channel of the application's may come back from its wait with nothing, which is no end.
     */
    @OptIn(InternalAPI::class)
    private suspend fun fill(
        source: ByteReadChannel,
        piece: Buffer,
    ): Boolean {
        if (source.isClosedForRead) return false
        while (source.readBuffer.exhausted()) {
            source.awaitContent()
            if (source.isClosedForRead) return false
            if (source.readBuffer.exhausted()) yield() // whoever gives the content may need this thread
        }
        do {
            val moved = source.readBuffer.readAtMostTo(piece, SEND_PIECE - piece.size)
        } while (moved > 0 && piece.size < SEND_PIECE)
        return true
    }

    /**
     * Our side of [s] cannot go on: RST_STREAM CANCEL unless the stream already failed or ended. A server whose response is
     * complete does not reset: a reset would drop the response's frames still queued (RFC 9113 section 6.4); once the
     * stream is released, the core asks the client to stop with NO_ERROR after those frames (section 8.1).
     */
    private fun abandon(
        s: StreamRt,
        cause: Throwable,
    ) {
        failAndReset(s, cause, Http2ErrorCode.CANCEL) { client || !s.localEnded }
    }

    private fun sendable(s: StreamRt): Boolean =
        lock.withLock {
            s.failure?.let { throw it }
            !s.localEnded
        }

    /**
     * A core call of [s]'s sender, after a suspension: null when the core refused it because the stream ended under us (a
     * reset or GOAWAY from the peer, the connection). The core can be ahead of the runtime there: its event may still be
     * waiting for another thread's dispatch, so this waits until the runtime knows (the stream failed, or the peer ended
     * our side after a complete response), and the caller's next round reports that, never the core's refusal.
     */
    private suspend fun <T : Any> sendStep(
        s: StreamRt,
        block: H2ConnectionCore.() -> T,
    ): T? {
        val r = withCoreUnlessRefused(block)
        if (r == null) {
            while (lock.withLock { s.failure == null && !s.localEnded }) {
                if (closed.isCompleted) {
                    // the connection is over and nothing failed the stream: it fails now, typed
                    fail(
                        s,
                        closeCause ?: Http2Exception.ConnectionClosed(null, byPeer = false, notProcessed = false, "the connection ended"),
                    )
                    break
                }
                kotlinx.coroutines.selects.select {
                    s.writable.onReceive {}
                    closed.onAwait {}
                }
            }
        }
        return r
    }

    /**
     * A core call for [s] that does not wait for the client (a server's response head and trailers): a refusal because the
     * stream ended under us becomes the stream's failure, or a typed reset when the runtime does not know it yet; the core's
     * IllegalStateException never reaches the application. A section above the client's limit is refused with nothing sent
     * ([Http2Exception.FieldSectionTooLarge]), and the stream stays as it was.
     */
    private suspend inline fun guarded(
        s: StreamRt,
        crossinline block: H2ConnectionCore.() -> Unit,
    ) {
        val done =
            try {
                withCoreUnlessRefused { block() }
            } catch (e: H2HeaderListTooLarge) {
                throw Http2Exception.FieldSectionTooLarge("the response's ${e.message}", sending = true)
            }
        done ?: throw endedUnderUs(s)
    }

    /**
     * Why the core refused a call for [s] ([guarded]). The core can be ahead of the runtime there: the event that says why is
     * still queued, or with the thread that dispatches it, and it is read here instead of waited for. The stream is over all
     * the same, so it fails here, with the cause that dispatch gives it, and the call is cancelled before the application
     * hears of it ([found]).
     */
    private suspend fun endedUnderUs(s: StreamRt): Throwable {
        var reset: H2Event.StreamReset? = null
        var over = false
        val known =
            lock.withLock {
                reset = resetOf(inDispatch, s.id) ?: pending.firstNotNullOfOrNull { resetOf(it, s.id) }
                over = !s.localEnded && (core.isClosed || (core.streams[s.id]?.state ?: StreamState.CLOSED) == StreamState.CLOSED)
                s.failure
            }
        if (known != null) return found(s, known)
        // the event first: a stream reset right before the connection closed did not end with the connection ([resetCause]
        // still tells a lost transport as the connection's end)
        val cause =
            reset?.let(::resetCause) ?: closeCause
                ?: Http2Exception.StreamReset(
                    s.id,
                    Http2ErrorCode.CANCEL,
                    byPeer = true,
                    notProcessed = false,
                    "stream ${s.id} ended under us",
                )
        if (over) fail(s, cause)
        return found(s, lock.withLock { s.failure } ?: cause)
    }

    private fun resetOf(
        e: H2Event?,
        id: Int,
    ): H2Event.StreamReset? = (e as? H2Event.StreamReset)?.takeIf { it.streamId == id }

    /**
     * Runs [wait] (for the peer to let [s] send on) for as long as the peer moves: [stallMillis] without that fail the
     * stream with [stallError]. The bound runs from the start of the wait, and again from every moment the stream's DATA
     * moved or only waited for its turn behind other streams of ours on a connection the peer reads
     * ([H2ConnectionCore.sendMovedAt]; RFC 9218 section 10 orders the streams, so a wait there says nothing of the peer).
     *
     * The caller then looks again at what it can send and, when that is still nothing, passes the time returned as [since],
     * from which the bound runs: the start of the wait once [wait] returned, since a wake-up alone is no progress (a peer
     * that raises its window and takes it back in one SETTINGS frame wakes the writer and gives it nothing), else the
     * moment the stream moved.
     *
     * A stream that is not held to the bound ([isStallBound]) waits without one; one that stops being held to it during the
     * wait is looked at again, as one that moved.
     */
    private suspend fun awaitPeer(
        s: StreamRt,
        since: Long,
        stallMillis: Long?,
        stallError: () -> Throwable,
        wait: suspend () -> Unit,
    ): Long {
        if (stallMillis == null || !lock.withLock { isStallBound(s) }) {
            wait()
            return Long.MIN_VALUE
        }
        val now = clock()
        val from = if (since == Long.MIN_VALUE) now else since
        // set as the wait returns: a window (or a written frame) that came as the bound fires is still looked at, though
        // withTimeoutOrNull drops what the block returned when its timeout lands after it
        var moved = false
        // at least 1 ms: what is already there when the bound has run out is taken, a timeout of 0 would not look
        withTimeoutOrNull((stallMillis - (now - from) / 1_000_000).coerceAtLeast(1)) {
            wait()
            moved = true
            stallWaitedForTest?.invoke()
        }
        if (moved) return from
        val movedAt = lock.withLock { core.sendMovedAt(s.id) }
        if (movedAt > from) return movedAt
        val err = stallError()
        var bound = true
        // asked in the section that fails the stream: a response head that arrives as the bound ends lifts it or comes too late
        failAndReset(s, err, Http2ErrorCode.CANCEL) {
            bound = isStallBound(s)
            bound && (client || !s.localEnded)
        }
        if (!bound) return Long.MIN_VALUE
        throw err
    }

    /**
     * Whether a peer that holds [s]'s DATA back fails it ([awaitPeer]); under [lock]. A request's content is held to the bound
     * until its final response head: from then on the response's reader judges the exchange by the response, with a timeout
     * of its own, and a server that answered early may take the rest of the content whenever it wants (RFC 9113 section 8.1).
     * A tunnel, which has no such response, and a server's response are held to it to their end.
     */
    private fun isStallBound(s: StreamRt): Boolean = !client || s.tunnel || !s.headReceived

    /** Test hook: runs once a wait under the send-stall bound saw progress, still inside the bound. */
    internal var stallWaitedForTest: (suspend () -> Unit)? = null

    /**
     * Up to [max] bytes of the content [s] holds, in order: taken off the stream and credited to the peer (the
     * application is reading them, RFC 9113 section 5.2). What is beyond [max] stays with the stream, not credited: the
     * peer's sending follows the application's reading, not this side's buffering.
     */
    fun pull(
        s: StreamRt,
        max: Long,
    ): List<ContentPiece> {
        val taken = lock.withLock { s.content.take(max) }
        if (taken.isEmpty()) return taken
        withCore { consumed(s.id, taken.sumOf { (it.to - it.from).toLong() }, clock()) }
        return taken
    }

    /**
     * The application gave up the body of [s] before its end. A client no longer wants the response: the stream is reset
     * with CANCEL. A server's handler wants no more of the request and may still answer (RFC 9113 section 8.1: a server can
     * send a complete response before the client sent the entire request): the stream goes on, and what the client sends
     * of it is dropped, its window given back, so a client that finishes its request before it reads the response is not
     * held up. [release] stops a client that still sends then, with NO_ERROR after the response. Content of a message that
     * arrived whole is dropped too, without a reset: nobody will read it.
     */
    fun cancelRead(
        s: StreamRt,
        cause: Throwable,
    ) {
        if (client && !lock.withLock { s.remoteEnded }) return abandon(s, cause)
        withCore {
            s.readDropped = true
            consumed(s.id, s.content.clear(), clock())
        }
    }

    /**
     * The application is done with [s] (its call ended): a stream not finished both ways is reset with CANCEL (RFC 9113
     * section 8.1: the client no longer wants the response), the core releases it and its reservation comes back. True for
     * the first call, false for every later one. It may throw an engine callback's exception (the first that is not a
     * cancellation, the others suppressed under it); the stream and its slot are given back all the same.
     */
    fun release(s: StreamRt): Boolean {
        var settled = false
        val first =
            lock.withLock {
                if (s.released) {
                    false
                } else {
                    s.released = true
                    settled = unsettled.remove(s) // its handler is done: nobody to tell
                    true
                }
            }
        if (!first) return false
        if (settled) written.update { it + 1 } // [awaitEndTaken]
        // the stream and its slot come back even when a step throws (an engine callback's exception passes through
        // withCore): the first call is the only one that releases, so what is not returned here is held for the
        // connection's life. Every step runs; the first exception that is not a CancellationException (else the first) is
        // thrown, all the others suppressed under it in order
        var failures: ArrayList<Throwable>? = null
        failures = step(failures) { abandon(s, CancellationException("the call ended")) }
        failures = step(failures) { withCore { release(s.id) } }
        failures =
            step(failures) {
                lock.withLock {
                    streams.remove(s.id)
                    s.cutByRelease = !s.remoteEnded || !s.content.isEmpty()
                    s.content.clear()
                }
                s.readable.trySend(Unit) // a read still waiting for content that is dropped from now on
            }
        if (client) failures = step(failures) { unreserve() }
        failures?.let { all ->
            val primary = all.firstOrNull { it !is CancellationException } ?: all[0]
            for (e in all) if (e !== primary) primary.addSuppressed(e)
            throw primary
        }
        return true
    }

    /** Runs [action] for [release]: its exception is added to [failures], a list made only then. */
    private inline fun step(
        failures: ArrayList<Throwable>?,
        action: () -> Unit,
    ): ArrayList<Throwable>? {
        try {
            action()
        } catch (e: Throwable) {
            return (failures ?: ArrayList(2)).also { it += e }
        }
        return failures
    }

    /** A server's response head on [s]. */
    suspend fun respond(
        s: StreamRt,
        status: Int,
        fields: List<Pair<String, String>>,
        endStream: Boolean,
        neverIndexed: Set<String> = emptySet(),
    ) {
        val fault =
            when {
                status !in 100..599 || status == 101 -> "status $status"

                // RFC 9110 section 9.3.6: "A server MUST NOT send any Transfer-Encoding or Content-Length header fields in
                // a 2xx (Successful) response to CONNECT"
                s.connect && status in 200..299 && fields.any { it.first == "content-length" } -> "content-length in a 2xx to CONNECT"

                else -> null
            }
        checkOwnSection(s, fault, fields)
        // in the core's section that queues the head: a head with END_STREAM ends our side before the writer may send it
        // (see sendBody)
        guarded(s) {
            sendHeaders(s.id, listOf(":status" to status.toString()) + fields, endStream, neverIndexed)
            if (endStream) s.localEnded = true
            if (s.connect && status in 200..299) s.tunnel = true // RFC 9110 section 9.3.6
        }
    }

    /**
     * A server's ALTSVC frame on [s] (RFC 7838 section 4) for [value]; false when the stream can no longer send (it was
     * reset, the connection ended). IllegalArgumentException for a value that is not visible ASCII or does not fit a frame.
     */
    fun altSvc(
        s: StreamRt,
        value: String,
    ): Boolean = withCoreUnlessRefused { sendAltSvc(s.id, value) } != null

    /** Trailers on [s] (RFC 9113 section 8.1): they end our side. */
    suspend fun respondTrailers(
        s: StreamRt,
        fields: List<Pair<String, String>>,
        neverIndexed: Set<String> = emptySet(),
    ) {
        // RFC 9113 section 8.5: nothing but DATA on a connected stream (the client would treat a HEADERS as a stream error)
        check(!lock.withLock { s.tunnel }) { "no trailers on the tunnel of stream ${s.id} (RFC 9113 section 8.5)" }
        // RFC 9110 section 6.5.1: no field whose definition does not permit trailers (host, content-length)
        checkOwnSection(s, H2Messages.ownTrailerFault(fields), fields)
        guarded(s) {
            sendHeaders(s.id, fields, endStream = true, neverIndexed = neverIndexed)
            s.localEnded = true // in the section that queues END_STREAM (see sendBody)
        }
    }

    /**
     * A server's own field section obeys what it holds the client to (RFC 9113 sections 8.2.1, 8.2.2, 8.3.2): lowercase
     * token names, values without NUL, CR, LF or anything above U+00FF (HPACK carries octets), no connection-specific
     * field, no `te`, and a `:status` of three digits that HTTP/2 allows (never 101, section 8.6). A section that breaks
     * them is never sent: the stream is reset with INTERNAL_ERROR, so it is not left half-open, and the caller gets an
     * IllegalArgumentException. [statusFault] is a fault found before: the status's own, or a trailer field's.
     */
    private fun checkOwnSection(
        s: StreamRt,
        statusFault: String?,
        fields: List<Pair<String, String>>,
    ) {
        val fault =
            statusFault ?: try {
                for ((n, v) in fields) H2Fields.checkRegular(n, v, request = false)
                null
            } catch (m: MalformedMessage) {
                m.reason
            }
        if (fault == null) return
        reset(s, Http2ErrorCode.INTERNAL_ERROR)
        throw IllegalArgumentException("invalid response field section on stream ${s.id}: $fault")
    }

    /** Resets [s] with [code] (tests and the server's handlers). */

    /** PRIORITY_UPDATEs received on this connection (under the lock): their order, for [PriorityPolicy.signal]. */
    private var priorityUpdates = 0L

    /**
     * Server: schedules [s] by the client's RFC 9218 signal: [urgency] and [incremental] from now on, then each
     * PRIORITY_UPDATE (one that came before included) as [policy] parses it, unless the response chose its own priority
     * ([choosePriority]). The scheduling state changes under the connection's lock, so updates, the response's choice and
     * this call apply in one order; [PriorityPolicy.signal] runs outside the lock and carries that order.
     */
    fun schedule(
        s: StreamRt,
        urgency: Int,
        incremental: Boolean,
        policy: PriorityPolicy,
    ) {
        require(urgency in 0..7) { "urgency must be 0..7, was $urgency" }
        var seq = 0L
        val signal =
            withCore {
                s.priorityPolicy = policy
                setStreamPriority(s, urgency, incremental)
                seq = s.priorityUpdateSeq
                s.priorityUpdate?.let { applyLocked(s, it) } ?: -1
            }
        if (signal >= 0) policy.signal(signal shr 1, signal and 1 == 1, seq)
    }

    /** A PRIORITY_UPDATE value for [s] that just arrived: kept until [schedule], else applied (see there). */
    private fun applyPriorityUpdate(
        s: StreamRt,
        value: String,
    ) {
        var seq = 0L
        var policy: PriorityPolicy? = null
        val signal =
            withCore {
                s.priorityUpdate = value
                seq = ++priorityUpdates
                s.priorityUpdateSeq = seq
                policy = s.priorityPolicy
                if (policy == null) -1 else applyLocked(s, value)
            }
        if (signal >= 0) policy?.signal(signal shr 1, signal and 1 == 1, seq)
    }

    /** Under the lock: [value] parsed by the stream's policy; the scheduling follows it unless the response chose its own. */
    private fun H2ConnectionCore.applyLocked(
        s: StreamRt,
        value: String,
    ): Int {
        s.priorityUpdate = null
        val signal = s.priorityPolicy!!.parse(value)
        if (!s.priorityChosen) setStreamPriority(s, signal shr 1, signal and 1 == 1)
        return signal
    }

    /**
     * Server: the response chose its priority (RFC 9218 section 8): [merge] turns the current one into it (urgency * 2 +
     * incremental), and the client's later updates no longer change the scheduling.
     */
    fun choosePriority(
        s: StreamRt,
        merge: (urgency: Int, incremental: Boolean) -> Int,
    ) {
        withCore {
            s.priorityChosen = true
            val p = merge(s.urgency, s.incremental)
            setStreamPriority(s, p shr 1, p and 1 == 1)
        }
    }

    /** Under the lock: the stream's priority and the core's in one step. */
    private fun H2ConnectionCore.setStreamPriority(
        s: StreamRt,
        urgency: Int,
        incremental: Boolean,
    ) {
        s.urgency = urgency
        s.incremental = incremental
        setPriority(s.id, urgency, incremental)
    }

    /** Client: a PRIORITY_UPDATE for [s] (see the core's priorityUpdate); false when it cannot go. */
    fun priorityUpdate(
        s: StreamRt,
        value: String,
        urgency: Int,
    ): Boolean = withCore { priorityUpdate(s.id, value, urgency) }

    /** Sends the DATA of [s] with this RFC 9218 priority from now on (see the core's DataScheduler). */

    /** See [H2ConnectionCore.isTunnel]. */
    fun scheduledAsTunnel(s: StreamRt): Boolean = withCore { isTunnel(s.id) }

    fun setPriority(
        s: StreamRt,
        urgency: Int,
        incremental: Boolean,
    ) {
        require(urgency in 0..7) { "urgency must be 0..7, was $urgency" }
        withCore { setStreamPriority(s, urgency, incremental) }
    }

    fun reset(
        s: StreamRt,
        code: Http2ErrorCode,
    ) {
        // RFC 9113 section 5.4.2: one RST_STREAM per stream, none in answer to the peer's: a stream that failed already (the
        // peer's reset, a stream error of ours, a stalled sender) or ended both ways gets nothing more. Decided with the
        // failure itself, so two resets that race cannot both go out; so is whether the server can have processed the
        // request: not one whose HEADERS the writer had not taken, which the core then drops
        failAndReset(s, code) {
            val unsent = notYetSent(s.id)
            Http2Exception.StreamReset(
                s.id,
                code,
                byPeer = false,
                notProcessed = unsent,
                "reset with $code" + if (unsent) " (never sent)" else "",
            )
        }
    }

    /** GOAWAY (NO_ERROR) without new streams; the transport closes once the streams in flight are done. */
    fun shutdown() {
        shuttingDown = true
        withCore { goAway(Http2ErrorCode.NO_ERROR, ByteArray(0), graceful = !this@H2Runtime.client, now = clock()) }
        onChange()
    }

    /**
     * Takes no new streams; those reserved already may still be opened and finish. [shutdown] once none is left, at once when
     * there is none.
     */
    fun retire() {
        val idle =
            lock.withLock {
                retired = true
                reserved == 0
            }
        if (idle) shutdown() else onChange()
    }

    /**
     * Takes the connection out of use when no stream is reserved or open on it: true, and no [tryReserve] succeeds any more;
     * the caller ends it with [shutdown]. False when a stream came first, or the connection takes none anyway. One decision
     * under the lock, so a request either has its stream or finds the connection gone.
     */
    fun retireIfIdle(): Boolean =
        lock.withLock {
            if (!usableLocked() || slotsTaken != 0) return@withLock false
            retired = true
            true
        }

    /** GOAWAY with [code] at once (not graceful); an error code also ends the connection once it is written. */
    fun goAwayNow(code: Http2ErrorCode) {
        withCore { goAway(code, ByteArray(0), graceful = false, now = clock()) }
        onChange()
    }

    /** The health check in flight, shared by every caller that asks meanwhile (under lock). */
    private var healthCheck: CompletableDeferred<Boolean?>? = null

    /**
     * Sends a PING and waits for its acknowledgement at most [timeoutMillis]; false when none came (or the connection
     * ended). One check at a time per connection: callers that ask while one is in flight share its answer, so a burst of
     * requests sends one PING, not one each (the core keeps 16 outstanding PINGs and forgets the oldest, whose answers
     * would then never be seen; a server may also take a PING burst for a flood). The caller retires a connection that
     * fails it. A check whose caller was cancelled gives its sharers no verdict, and one of them checks again.
     */
    suspend fun checkHealth(timeoutMillis: Long): Boolean {
        while (true) {
            if (closed.isCompleted) return false
            var mine = false
            val shared =
                lock.withLock {
                    healthCheck ?: CompletableDeferred<Boolean?>().also {
                        healthCheck = it
                        mine = true
                    }
                }
            if (mine) return runHealthCheck(shared, timeoutMillis)
            shared.await()?.let { return it } // null: its caller went away without a verdict
        }
    }

    /** Test hook: runs once a health check's PING was answered (or the connection ended), still inside its bound. */
    internal var healthAnsweredForTest: (suspend () -> Unit)? = null

    /** The PING of [checkHealth], by the caller that owns [shared]. */
    private suspend fun runHealthCheck(
        shared: CompletableDeferred<Boolean?>,
        timeoutMillis: Long,
    ): Boolean {
        val acked = CompletableDeferred<Unit>()
        val payload =
            withCore {
                val p = ping(clock())
                healthPings[p] = acked
                p
            }
        val ok =
            try {
                withTimeoutOrNull(timeoutMillis) {
                    kotlinx.coroutines.selects
                        .select {
                            acked.onAwait { true }
                            closed.onAwait { false }
                        }.also { healthAnsweredForTest?.invoke() }
                } ?: acked.isCompleted // an acknowledgement read as the bound fired (the timeout landed after it) is an answer
            } catch (e: CancellationException) {
                // the caller went away: the others get no verdict (null), not a "dead" that would retire a healthy
                // connection, and one of them checks again
                lock.withLock {
                    healthPings.remove(payload)
                    healthCheck = null
                }
                shared.complete(null)
                throw e
            }
        lock.withLock {
            if (!ok) healthPings.remove(payload)
            healthCheck = null
        }
        shared.complete(ok)
        return ok
    }

    /** Ends the connection now ([cause] for the streams still running), its transport lost: closed hard at once. */
    fun abort(cause: Throwable) = lost(cause)

    private companion object {
        /** How long a connection [lost] in order waits for its writer before the transport is closed hard. */
        val IN_ORDER_CLOSE_BOUND = 2.seconds

        /**
         * How long a hard close waits for the cancelled writer to end before [output] is ended under it without the move
         * ([closeTransportHard]); a cancelled writer ends at its next write or wait, at once.
         */
        val WRITER_STOP_BOUND = 2.seconds

        /** The pause of a loop that found nothing to do where it expected something ([writeLoop], [timerLoop]). */
        const val LOOP_PAUSE_MILLIS = 1L

        /**
         * How many times in a row the writer may be woken to find nothing to write before it pauses between looks. A wake
         * that crossed the writer's own poll is stale once; a few in a row happen under load, this many do not.
         */
        const val EMPTY_POLLS_BEFORE_PAUSE = 64
        const val READ_BUFFER = 16_384
        const val WRITE_BUFFER = 65_536
    }
}

/** Whether a request field section is a CONNECT (classic or Extended): its `:method` pseudo-header field. */
private fun isConnect(fields: List<Pair<String, String>>): Boolean = fields.firstOrNull { it.first == ":method" }?.second == "CONNECT"

/** A response head (RFC 9113 section 8.3.2): the status and the regular fields, validated. */
@io.kuicksilver.annotations.InternalKuicksilverApi
public class H2ResponseHead internal constructor(
    /**
     * The status code, 200..599 (interim responses are not reported here); 500 when the server sent an invalid one, three
     * digits outside 100..599 (RFC 9110 section 15; [receivedStatus]).
     */
    public val status: Int,
    /** The regular fields, lowercase names, in the order received. */
    public val fields: List<Pair<String, String>>,
    /**
     * The regular fields the server sent as literals never indexed (RFC 7541 section 6.2.3), in the order received: an
     * intermediary that forwards one MUST keep that representation (section 7.1.3).
     */
    public val neverIndexed: List<Pair<String, String>> = emptyList(),
    /** The status code as the server sent it: [status], unless it was invalid. */
    public val receivedStatus: Int = status,
)

/** The regular fields of a decoded never-indexed list (pseudo-header fields are not forwarded as such). */
internal fun List<Pair<String, String>>.regularOnly(): List<Pair<String, String>> =
    if (none { it.first.startsWith(':') }) this else filterNot { it.first.startsWith(':') }
