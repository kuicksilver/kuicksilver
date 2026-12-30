// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
    kotlin.concurrent.atomics.ExperimentalAtomicApi::class,
    kotlinx.coroutines.ExperimentalCoroutinesApi::class,
)

package io.kuicksilver.http3.runtime

import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.frame.ControlFrames
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.runtime.H3Session.Companion.DRAIN_GRACE
import io.kuicksilver.http3.runtime.H3Session.Companion.beforeIdleCloseForTest
import io.kuicksilver.http3.runtime.H3Session.Companion.transportCause
import io.kuicksilver.http3.runtime.H3Session.Drainer
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.awaitSendsSettled
import io.kuicksilver.quic.receivedAll
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withContext
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

// How a session ends: GOAWAY, idle close, fail, close and the draining of what is still being written (RFC 9114 section 5.2).

/**
 * Graceful shutdown (RFC 9114 section 5.2). A server sends GOAWAY(2^62-4), waits about two round trips for requests in
 * flight, then GOAWAY with the first id it will not process, and closes with H3_NO_ERROR once its accepted requests
 * are answered. A client sends GOAWAY(0) (no push) and stops issuing requests.
 */
internal suspend fun H3Session.goAway() {
    // one round, the session's own: it goes through both GOAWAYs and arms the idle close whatever becomes of the caller
    // (a stop with a deadline, a shutdown scope that ends), who only waits for it; a round cut after its first GOAWAY
    // left the server taking requests with no final id and no idle close, and a second call did nothing. It ends with
    // the connection (the scope's), which is the one thing that makes the rest of it moot
    val round = withContext(dispatcher) { goAwayRound ?: scope.async { goAwayConfined() }.also { goAwayRound = it } }
    round.join()
    if (!round.isCancelled) round.getCompletionExceptionOrNull()?.let { throw it }
}

/**
 * Runs [block] as a step of the session: in a coroutine of the session's own (`afterEnd`: on its dispatcher, never
 * cancelled, running also once the connection ended) that the caller only waits for. The application's or an engine's
 * coroutine can be cancelled at every suspension, and a step that changes the session's state in several moves must not
 * be cut between two of them: here the caller's cancellation ends its wait at once, and the step goes on to its end.
 * [abandoned] then runs on the dispatcher, before the caller's CancellationException leaves, with the step (which may
 * not have started, be anywhere inside, or be done): it disposes of what the step did and of a result nobody will take.
 * A caller cancelled while the step ran never gets its result, also when the step was over before the wait began.
 */
internal suspend fun <T> H3Session.step(
    abandoned: (suspend (Deferred<T>) -> Unit)? = null,
    block: suspend () -> T,
): T {
    val step = afterEnd.async { block() }
    try {
        stepLaunchedForTest?.invoke(step)
        val result = step.await()
        // a step already over when the caller comes to wait (its thread was slow to get there) hands back its result
        // without looking at the caller's cancellation, unlike a wait that suspended: a caller cancelled while the step
        // ran would get a response writer it never finishes, the response left with neither FIN nor reset and the request
        // in the session's books for good. It is cancelled here, as a return from withContext is, and abandons the step
        currentCoroutineContext().ensureActive()
        return result
    } catch (e: CancellationException) {
        // the caller's own cancellation (a step's failure that happens to be one finds the caller active)
        if (abandoned != null && !currentCoroutineContext().isActive) withContext(NonCancellable + dispatcher) { abandoned(step) }
        throw e
    }
}

private suspend fun H3Session.goAwayConfined() {
    goAwayContextForTest?.invoke(currentCoroutineContext())
    if (goAwayPhase != 0 || closed.isCompleted) return
    if (!isServer) {
        goAwayPhase = 2
        goAwaySentId = 0
        goAwaySeen.complete(Unit)
        if (sendGoAway(0)) finalGoAwayWritten = true
        return
    }
    goAwayPhase = 1
    if (!sendGoAway((1L shl 62) - 4)) return
    delay(maxOf(quic.stats.smoothedRtt * 2, 50.milliseconds))
    val id = if (maxRequestId < 0) 0 else maxRequestId + 4
    goAwayPhase = 2
    goAwaySentId = id
    if (!sendGoAway(id)) return
    finalGoAwayWritten = true
    // a request below the GOAWAY id whose HEADERS never complete must not hold the connection open forever
    scope.launch {
        delay(headerDeadlineAfterGoAway)
        headerDeadlinePassed = true
        for ((st, reader) in pendingHeaders.values.toList()) {
            // one rejected before may have suspended: a head read meanwhile is the application's now, never rejected
            if (pendingHeaders[st.id]?.second === reader) rejectUnfinishedHead(st, reader, Http3ErrorCode.REQUEST_REJECTED)
        }
        // and a stream below the id that has not even sent its first frame type (WebTransport on): it held the idle
        // close as a request that may still come, and is rejected as one, unprocessed
        for ((st, reader) in unstartedBidi.values.toList()) {
            if (st.id < id && unstartedBidi[st.id]?.second === reader) rejectUnfinishedHead(st, reader, Http3ErrorCode.REQUEST_REJECTED)
        }
    }
    scope.launch { closeIfIdle() }
}

/**
 * Server: request stream [st], whose head was not read in time, is cancelled before anything of it reached the
 * application, so it is "rejected": RFC 9114 section 4.1.1, "The server SHOULD abort its response stream with the error
 * code H3_REQUEST_REJECTED" (both directions: "an implementation resets the sending parts of streams and aborts reading
 * on the receiving parts"), [code] for a WebTransport stream. The caller decided on the session's dispatcher, without
 * suspending since, that the head is still unread; [reader], the coroutine reading it, is cancelled and the stream leaves
 * [H3Session.pendingHeaders] before anything here suspends, so a head that completes while the stream is aborted can never
 * reach the application ("Servers MUST NOT use the H3_REQUEST_REJECTED error code for requests that were partially or
 * fully processed"). The connection lives on: a slow head is no protocol error, and the client may retry the request.
 */
internal suspend fun H3Session.rejectUnfinishedHead(
    st: QuicStream,
    reader: Job,
    code: Long,
) {
    pendingHeaders.remove(st.id)
    reader.cancel()
    abort(st, code)
}

/**
 * GOAWAY([id]) on our control stream; false when the connection closed meanwhile, which ends the graceful shutdown
 * (a client idle after our first GOAWAY closes at once, RFC 9114 section 5.2).
 */
internal suspend fun H3Session.sendGoAway(id: Long): Boolean =
    try {
        sendControl(FrameType.GOAWAY, ControlFrames.goAwayPayload(id))
        true
    } catch (e: CancellationException) {
        throw e
    } catch (e: Throwable) {
        // the connection ended under the write (an idle client closes as soon as GOAWAY arrives): the transport's loss can
        // reach this write before the session's own close has run, so it counts as closed too
        if (closed.isCompleted || transportCause(e) is QuicException.ConnectionLost) false else throw e
    }

/**
 * After the final GOAWAY with nothing in flight and every response acknowledged, and every response sent in full
 * decodable by the client (the QPACK inserts it refers to acknowledged, for at most `headerDeadlineAfterGoAway`; RFC 9114
 * section 5.2, RFC 9204 section 2.1.2): the client
 * closes the connection once it read its responses (quic-go's server waits for exactly that); one that does not is
 * closed after `goAwayCloseFallback`, so a slow reader of an acknowledged response still has that long.
 */
internal suspend fun H3Session.closeIfIdle() {
    if (!idleAfterGoAway() || closed.isCompleted) return
    delay(maxOf(quic.stats.smoothedRtt * 4, goAwayCloseFallback))
    if (idleAfterGoAway()) close(Http3ErrorCode.NO_ERROR, "")
}

/**
 * Server: nothing the final GOAWAY covers is in flight any more: no request, no response still on its way, and no
 * stream below the GOAWAY id whose first frame type is still to come ([H3Session.unstartedBidi]: it may yet be a
 * request the client counts as covered, RFC 9114 section 5.2). Session dispatcher only.
 */
internal fun H3Session.idleAfterGoAway(): Boolean =
    activeRequests == 0 && settling == 0 && goAwaySentId?.let { id -> unstartedBidi.keys.none { it < id } } != false

/**
 * Client: a GOAWAY was received and no exchange is left, so this connection carries nothing more (no new request may
 * use it): close it with H3_NO_ERROR (RFC 9114 section 5.2), which is what lets the server finish its graceful stop
 * without guessing whether our responses were read. A server may have answered before it had the whole request (section
 * 4.1), and after the CONNECTION_CLOSE nothing lost is sent again: the close waits until the server has acknowledged
 * all that was sent, as long as it acknowledges stream data every [IDLE_CLOSE_SETTLE] (or eight probe timeouts, when longer),
 * and [CLOSE_DRAIN_LIMIT] at most.
 */
internal fun H3Session.closeIfIdleAfterGoAway() {
    if (isServer || goAwayReceived.value == null || openExchanges > 0 || closed.isCompleted || idleClosing) return
    idleClosing = true // one wait, however many GOAWAYs the server sends
    scope.launch {
        beforeIdleCloseForTest?.invoke(this@closeIfIdleAfterGoAway)
        quic.awaitSendsSettled(IDLE_CLOSE_SETTLE, CLOSE_DRAIN_LIMIT)
        close(Http3ErrorCode.NO_ERROR, "")
    }
}

/** The longest [closeIfIdleAfterGoAway] waits for a server that acknowledges nothing. */
internal val IDLE_CLOSE_SETTLE = 1.seconds

/**
 * The longest a close of this side's own accord waits for what it sent, however steadily the server takes it. What can wait
 * is the send buffer's 4 MiB at most, 14 KB/s over this time; a server slower than that holds the connection no longer.
 */
@io.kuicksilver.annotations.InternalKuicksilverApi
public val CLOSE_DRAIN_LIMIT: kotlin.time.Duration = 5.minutes

/** Connection error (RFC 9114 section 8): close with [code], fail everything waiting. */
internal suspend fun H3Session.fail(
    code: Long,
    reason: String,
) {
    if (!settle(closed, Http3Exception.Protocol(code, Initiator.Local, null, "${Http3ErrorCode.name(code)}: $reason"))) return
    requests.close(closed.getCompleted())
    closeTransport(code, reason.take(200), beforeFailTransportCloseForTest)
}

/**
 * The transport's close that follows a completed `closed`. Not cancellable: the session counts as closed from that
 * completion on, so no later [fail] or [close] would send the CONNECTION_CLOSE a cancelled caller left unsent (RFC 9114
 * section 8: a connection error is told to the peer), and the peer would learn of the end from its idle timeout.
 */
private suspend fun H3Session.closeTransport(
    code: Long,
    reason: String,
    before: (suspend () -> Unit)?,
) {
    withContext(NonCancellable) {
        try {
            before?.invoke()
            quic.close(code, reason)
        } catch (_: Throwable) {
        }
    }
}

internal suspend fun H3Session.close(
    code: Long,
    reason: String,
) {
    if (settle(
            closed,
            Http3Exception.Protocol(code, Initiator.Local, null, "closed locally with ${Http3ErrorCode.name(code)}"),
        )
    ) {
        requests.close(closed.getCompleted())
    }
    closeTransport(code, reason, beforeCloseTransportCloseForTest)
}

/**
 * [job] reads a peer's stream (a message body, a unidirectional stream): when the connection is lost it goes on until
 * its input ends, which it does once it has read what the peer sent before the loss (`QuicStream.input`), so a
 * response whose last bytes came with the peer's CONNECTION_CLOSE is still read whole. [stream] is the stream of the
 * message it reads: one that came whole is never cut ([onTransportClosed]). [endsWithItsInput]: the reader takes what
 * another [drains] reader hands on and gives it to the runtime itself, never to the application (the capsule readers of
 * a WebTransport session); it ends when that reader does, so it is never cut either. Any thread (a capsule reader starts
 * on the application's).
 *
 * A reader leaves the list when it ends, and its stream with it: the list kept ended readers until 64 piled up, so an idle
 * connection held its last requests' streams, their buffers and the cause an input kept (a STOP_SENDING H3_NO_ERROR
 * after a complete response, with its stack trace), for its life.
 */
internal fun H3Session.drains(
    job: Job,
    stream: QuicStream? = null,
    endsWithItsInput: Boolean = false,
): Job {
    val drainer = Drainer(job, stream, endsWithItsInput)
    while (true) {
        val now = drainers.load()
        if (drainers.compareAndSet(now, now + drainer)) break
    }
    // at once for a job that already ended
    job.invokeOnCompletion { undrain(drainer) }
    return job
}

/** [drainer]'s reader ended: it leaves [H3Session.drainers], if [onTransportClosed] has not taken the list already. */
private fun H3Session.undrain(drainer: Drainer) {
    while (true) {
        val now = drainers.load()
        val at = now.indexOfFirst { it === drainer }
        if (at < 0) return
        if (drainers.compareAndSet(now, without(now, at))) return
    }
}

/**
 * [list] without its element at [at], exactly sized as `list + drainer` is: an idle connection's list takes the same room
 * whether a reader was added or removed last (a filtered copy grows from ten slots).
 */
private fun without(
    list: List<Drainer>,
    at: Int,
): List<Drainer> {
    if (list.size == 1) return emptyList()
    val kept = ArrayList<Drainer>(list.size - 1)
    for (i in 0 until list.size) if (i != at) kept.add(list[i])
    return kept
}

/**
 * The connection is gone: every coroutine of the session ends, but the [drains] readers only once their inputs ended.
 * Cancelling them at once lost what the peer sent last, Firefox's WT_CLOSE_SESSION right before its close. A reader of
 * a stream that came whole (its FIN and every byte before it, RFC 9000 section 3.2 "Data Recvd") goes on until it has
 * handed all of it over: that is the peer's complete message (it ends with its stream, RFC 9114 section 4.1), and
 * the close does not take back what had arrived. Reading it needs nothing more from the network, and the reader does
 * not wait for the application either ([awaitRoom]): it moves the rest into the body and ends, so the session ends
 * whether or not the application reads, and the bytes live only as long as the application keeps the body. A reader
 * that only passes on what another reader hands it, to the runtime itself ([H3Session.Drainer.endsWithItsInput]), goes
 * on until that input ends: nothing it waits for is the application's or the network's, and a deadline would only
 * measure how late this host ran it (a WebTransport session then reported a lost connection in place of the
 * WT_CLOSE_SESSION it held unread). Every other reader gets at most [DRAIN_GRACE] (one the application does not keep
 * up with is cut there, never holding the session for a message that cannot complete).
 */
internal fun H3Session.onTransportClosed(e: QuicException.ConnectionLost) {
    if (settle(closed, Http3Exception.fromQuic(e))) requests.close(closed.getCompleted())
    // a server request whose handler never answered (it failed before respond, or its engine cancelled it) has nothing
    // left that would end it: it ends once the session's coroutines are gone, its readers included. Its handler may
    // still run (it runs in the application's or the engine's scope, not the session's): it can no longer answer, and
    // done() leaves the request's body and trailers alone, so what of the body had arrived stays readable
    if (isServer) job.invokeOnCompletion { afterEnd.launch { endServerRequestsLeft() } }
    // a client tunnel's datagram channel goes when its receive side ends, in a coroutine of the session's scope that the
    // connection's end may cancel before it ran: every channel still registered then closes once the session's coroutines
    // are gone, so a reader of its datagrams sees the end instead of waiting on a channel nothing would close
    job.invokeOnCompletion { afterEnd.launch { datagrams.unregisterAll() } }
    val draining = drainers.exchange(emptyList()).filter { it.job.isActive }
    if (draining.isEmpty()) {
        job.cancel()
        return
    }
    val readers = draining.map { it.job }.toSet()
    for (c in job.children.toList()) if (c !in readers) c.cancel()
    // read once the transport reported the end, which it does after it settled which streams came whole
    val partial = draining.filter { !it.endsWithItsInput && it.stream?.receivedAll != true }.map { it.job }
    scope.launch {
        if (partial.isNotEmpty()) {
            launch(start = CoroutineStart.UNDISPATCHED) {
                drainTimer(DRAIN_GRACE)
                for (r in partial) r.cancel()
            }
        }
        for (r in readers) r.join()
        job.cancel()
    }
}

/**
 * Launches a reader of a peer's stream that may finish it when the connection is lost, like a [drains] one, from any
 * thread. It runs outside `scope`: a launch into the scope once the connection ended never runs, and a response whose
 * headers were read after the session processed the peer's CONNECTION_CLOSE lost its body that way (seen on slow
 * Windows and macOS runners). Once the session's coroutines are gone it gets at most [DRAIN_GRACE] more, then it is
 * cut, unless [stream], the stream it reads, came whole: then it goes on until it has handed all of it over (without
 * waiting for the application, [awaitRoom]), however late it runs (a reader the scheduler paused past the grace cut a whole response with H3_NO_ERROR, seen on a loaded
 * Android 7 emulator).
 */
internal fun H3Session.launchDrainer(
    stream: QuicStream? = null,
    block: suspend CoroutineScope.() -> Unit,
): Job =
    afterEnd.launch {
        val reader =
            launch {
                beforeDrainerForTest?.invoke()
                block()
            }
        select {
            reader.onJoin {}
            job.onJoin {}
        }
        if (reader.isCompleted) return@launch
        val drainer = coroutineContext.job
        if (stream?.receivedAll != true) {
            // cut: this coroutine ends cancelled, the reader with it
            launch(start = CoroutineStart.UNDISPATCHED) {
                drainTimer(DRAIN_GRACE)
                drainer.cancel()
            }
        }
        reader.join()
        drainer.children.forEach { it.cancel() }
    }

/**
 * Runs [cleanup] when [job] ends cancelled, with the connection's reason once it is gone. Unlike a catch or finally in
 * the job's body this also runs for a job cancelled before it started: a launch into the scope of a connection that
 * already ended runs none of its body, and a channel only it would have closed left its reader or writer waiting
 * forever (a response body whose pump was launched just after the connection closed). [cleanup] runs on whatever
 * thread cancels the job: it may only close channels, complete deferreds and cancel an engine's handler.
 */
internal fun H3Session.onCancelled(
    job: Job,
    cleanup: (Throwable) -> Unit,
) {
    job.invokeOnCompletion { e -> if (e != null) cleanup(if (closed.isCompleted) closed.getCompleted() else e) }
}

/**
 * The connection is gone and so are the session's coroutines: every server request still registered ends. Its handler
 * may still be running (see [onTransportClosed]); it only loses the ability to answer. Session dispatcher only.
 */
internal fun H3Session.endServerRequestsLeft() {
    for (r in activeServerRequests.values.toList()) r.connectionEnded()
}
