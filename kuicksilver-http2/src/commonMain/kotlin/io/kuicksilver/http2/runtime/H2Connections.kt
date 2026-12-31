// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.core.Role
import io.kuicksilver.http2.message.H2Messages
import kotlinx.coroutines.CoroutineScope
import kotlin.time.Duration
import kotlin.time.TimeSource

/** Monotonic nanoseconds since the first call. */
internal fun monotonicNanos(): () -> Long {
    val start = TimeSource.Monotonic.markNow()
    return { start.elapsedNow().inWholeNanoseconds }
}

private fun Duration.nanosOrMax(): Long = if (isInfinite()) Long.MAX_VALUE else inWholeNanoseconds.coerceAtLeast(1)

/**
 * The client side of one HTTP/2 connection over a byte stream the engine set up (TCP and TLS with ALPN `h2`; RFC 9113
 * section 3.2). For the engines only; its contract may change in any release.
 */
@InternalKuicksilverApi
public class H2ClientConnection private constructor(
    internal val rt: H2Runtime,
) {
    /** The peer's SETTINGS_MAX_CONCURRENT_STREAMS (unlimited until it says otherwise). */
    public val peerMaxConcurrentStreams: Long get() = rt.peerMaxConcurrentStreams

    /**
     * Streams reserved ([tryReserve]) and not released yet, and those released whose last frame is still to be written: the
     * server has them open until then (RFC 9113 section 5.1.2).
     */
    public val reservedStreams: Int get() = rt.reservedStreams

    /** Not ending, no GOAWAY received, transport alive: a new stream may be opened. */
    public val isUsable: Boolean get() = rt.usable

    /** Ended: nothing more is sent or received. */
    public val isClosed: Boolean get() = rt.closed.isCompleted

    /** Test hook: runs in the connection's writer before each frame it takes from the queue (a slow transport, held). */
    public var writerPassForTest: (suspend () -> Unit)?
        get() = rt.writerPassForTest
        set(value) {
            rt.writerPassForTest = value
        }

    /**
     * Test hook: the wait for the server's preface (`prefaceTimeout` of [start]) ends now, as its deadline does; nothing
     * once the preface arrived. A test orders the miss after an event (the request seen by the server) instead of timing it.
     */
    public fun endPrefaceWaitForTest(): Unit = rt.expectPeerPrefaceWithin(0)

    /** The error code of the server's GOAWAY, once one arrived (HTTP_1_1_REQUIRED asks for HTTP/1.1, RFC 9113 section 7). */
    public val goAwayCode: Http2ErrorCode? get() = rt.goAwayCode

    /** Why the connection ended, when it did. */
    public val closeCause: Throwable? get() = rt.closeCause

    /**
     * The connection ended because the server's preface (its SETTINGS, RFC 9113 section 3.4) did not arrive within the
     * `prefaceTimeout` of [start]: the streams opened meanwhile failed with SETTINGS_TIMEOUT.
     */
    public val serverPrefaceMissed: Boolean get() = rt.peerPrefaceMissed

    /** When the last of [reservedStreams] was done, on the `idleClock` of [start] (milliseconds). */
    public val idleSinceMillis: Long get() = rt.idleSince

    /** The `idleClock` of [start], in milliseconds. */
    public fun nowMillis(): Long = rt.idleClock()

    /** Suspends until the connection ended and its transport was closed. */
    public suspend fun awaitClosed() {
        rt.closed.await()
    }

    /** Milliseconds since anything arrived from the server, on the `idleClock` of [start]. */
    public val receivedIdleMillis: Long get() = rt.idleClock() - rt.lastReceived

    /**
     * Sends a PING and waits at most [timeoutMillis] for its acknowledgement (a connection health check); false when none
     * came or the connection ended.
     */
    public suspend fun checkHealth(timeoutMillis: Long): Boolean = rt.checkHealth(timeoutMillis)

    /** The server's preface (its SETTINGS, RFC 9113 section 3.4) arrived; until then [tryReserve] grants one stream. */
    public val serverSettingsReceived: Boolean get() = rt.peerPrefaceReceived

    /**
     * The server's SETTINGS enabled Extended CONNECT (SETTINGS_ENABLE_CONNECT_PROTOCOL = 1, RFC 8441 section 3): [open] may
     * carry a `protocol`. False until those SETTINGS arrived ([awaitServerSettings]); a server never takes it back (that
     * ends the connection with PROTOCOL_ERROR).
     */
    public val serverAllowsExtendedConnect: Boolean get() = rt.lock.withLock { rt.core.peerEnableConnectProtocol }

    /**
     * Suspends until the server's preface (its SETTINGS, RFC 9113 section 3.4) arrived, so what they allow is known
     * ([serverAllowsExtendedConnect]); throws when the connection ended first. The caller bounds the wait.
     */
    public suspend fun awaitServerSettings() {
        rt.prefaceReceived.await()
    }

    /**
     * Takes a stream slot within the peer's limit; false when the connection is full or not usable. Before the server's
     * SETTINGS arrive ([serverSettingsReceived]) it grants one slot only: the server's SETTINGS_MAX_CONCURRENT_STREAMS is not
     * known yet, and streams beyond it would be refused (RFC 9113 section 5.1.2: with REFUSED_STREAM or PROTOCOL_ERROR).
     * The `onChange` callback given to `start` tells when the SETTINGS arrive.
     */
    public fun tryReserve(): Boolean = rt.tryReserve()

    /** Gives back a slot of [tryReserve] that was not used for a stream. */
    public fun unreserve(): Unit = rt.unreserve()

    /**
     * Opens a request stream on a slot of [tryReserve]: the control data (RFC 9113 section 8.3.1) and the regular
     * [fields] (lowercase, no connection-specific fields), checked as the server would check them
     * (IllegalArgumentException otherwise). [endStream]: there is no content. [protocol]: the `:protocol` of an Extended
     * CONNECT (RFC 8441 section 4; `method` CONNECT), allowed once the server's SETTINGS enabled it
     * ([serverAllowsExtendedConnect]); a 2xx answer then makes the stream a tunnel (RFC 9113 section 8.5: DATA only, no
     * content-length holds them, a HEADERS frame on it is a stream error). A HEAD request's response has no content (RFC
     * 9110 section 9.3.2). Throws [Http2Exception] with `notProcessed` when this connection can take no new
     * stream; the slot is used up either way, and comes back with [H2ClientStream.release] or here on a failure.
     * [urgency] and [incremental] are the request's RFC 9218 priority: they schedule its own DATA (section 9), and the
     * urgency gives the weight of the RFC 7540 signal its HEADERS carry until the server's SETTINGS say it ignores those
     * (section 2.1.1). The `priority` field among [fields] is the end-to-end signal and stays the caller's. Fields named in
     * [neverIndexed] are sent as literals never indexed (RFC 7541 section 6.2.3).
     */
    public fun open(
        method: String,
        scheme: String,
        authority: String,
        path: String,
        fields: List<Pair<String, String>>,
        endStream: Boolean,
        protocol: String? = null,
        urgency: Int = 3,
        incremental: Boolean = false,
        neverIndexed: Set<String> = emptySet(),
    ): H2ClientStream {
        val all = H2Messages.buildRequest(method, scheme, authority, path, fields, protocol)
        try {
            H2Messages.requireValidRequest(all, connectProtocolEnabled = rt.lock.withLock { rt.core.peerEnableConnectProtocol })
            return H2ClientStream(rt, rt.open(all, endStream, headRequest = method == "HEAD", urgency, incremental, neverIndexed))
        } catch (e: Throwable) {
            rt.unreserve()
            throw e
        }
    }

    /** Sends GOAWAY (NO_ERROR) and takes no new streams; the connection closes once its streams are done. */
    public fun shutdown(): Unit = rt.shutdown()

    /**
     * Takes no new streams from now on: those reserved already may still be opened and finish, then the connection ends as
     * with [shutdown] (at once when there are none).
     */
    public fun retire(): Unit = rt.retire()

    /**
     * Takes the connection out of use when no stream is reserved or open on it: true, and [tryReserve] fails from now on; the
     * caller ends it with [shutdown]. False when a request has a stream on it, or it takes none anyway.
     */
    public fun retireIfIdle(): Boolean = rt.retireIfIdle()

    /**
     * Closes the connection now, for a transport that is lost (failed, or gone under it): running streams fail with
     * [cause], and the transport is closed hard, nothing more is written. A sound transport ends with [abortInOrder].
     */
    public fun abort(cause: Throwable): Unit = rt.abort(cause)

    /**
     * Ends the connection over a sound transport: a fault of this side, or a peer that stopped answering (a health PING
     * without its acknowledgement). Running streams fail with [cause], GOAWAY (INTERNAL_ERROR, RFC 9113 sections 5.4.1 and
     * 6.8) is written and the transport closed in order behind it (TLS close_notify, then the FIN); hard when the writer
     * cannot get it out within the runtime's bound (2 s). Does not suspend. A second call, or one on a connection that
     * ended or was lost already, sends nothing more: the close already under way (in order, bounded the same) stands.
     */
    public fun abortInOrder(cause: Throwable): Unit = rt.lost(cause, inOrder = true)

    public companion object {
        /**
         * Starts the connection on [input] and [output] (the client preface and SETTINGS go out at once) and returns at once,
         * without waiting for the server's preface: RFC 9113 section 3.4, "To avoid unnecessary latency, clients are
         * permitted to send additional frames to the server immediately after sending the client connection preface,
         * without waiting to receive the server connection preface". Until the server's SETTINGS arrive, its settings have
         * their initial values (section 6.5.2: a 65 535-byte window, 16 384-byte frames), except that [tryReserve] grants one
         * stream only until then: the server's SETTINGS_MAX_CONCURRENT_STREAMS is not known yet (its initial value,
         * unlimited, would let a burst of requests go out that a smaller limit then refuses, section 5.1.2). When the server's preface has not arrived within [prefaceTimeout],
         * the connection ends with SETTINGS_TIMEOUT (section 6.5.3: our SETTINGS cannot be acknowledged before it) and its
         * streams fail with it ([serverPrefaceMissed]); [Duration.INFINITE] for no bound. [scope] owns the connection's
         * coroutines; [closeTransport] closes the socket under the channels; [onChange] hears that capacity or usability
         * changed (from any thread, without suspending). [pingInterval]: a PING that often, and the connection ends when
         * one is still unanswered at the next; [Duration.INFINITE] for none. [clock] gives monotonic nanoseconds, for the
         * protocol's timers. [idleClock] gives milliseconds for [idleSinceMillis] and [receivedIdleMillis]: a clock that goes on
         * while the device sleeps, as the server's does; null: [clock].
         * [connectionErrorOf] maps a failure of [input] to the code of a connection error (RFC 9113 section 5.4.1) when the
         * transport reports something the protocol makes one, a TLS 1.2 renegotiation (section 9.2.1: PROTOCOL_ERROR): GOAWAY
         * with that code goes out on [output] and the streams fail with it; null (the default) takes the failure for a lost
         * connection. [closeTransportGracefully] ends the transport in order once the protocol is over and the last frames,
         * a GOAWAY among them, are in [output] (with TLS: those bytes, then close_notify; RFC 9113 sections 5.4.1, 6.8),
         * bounded by the caller; null uses [closeTransport], which also closes a failed or lost transport at once.
         * [onAltSvc] hears the server's valid ALTSVC frames (RFC 7838 section 4): the Origin field of one on stream 0 (whether
         * that origin is authoritative for this connection is the caller's to check: section 4 says an association with one
         * that is not "MUST be ignored"), null for one on a request stream, and the `Alt-Svc` field value; it must not block.
         */
        public suspend fun start(
            input: ByteReadChannel,
            output: ByteWriteChannel,
            settings: Http2Settings,
            scope: CoroutineScope,
            pingInterval: Duration,
            closeTransport: () -> Unit,
            onChange: () -> Unit = {},
            clock: () -> Long = monotonicNanos(),
            connectionErrorOf: (Throwable) -> Http2ErrorCode? = { null },
            closeTransportGracefully: (() -> Unit)? = null,
            prefaceTimeout: Duration = Duration.INFINITE,
            onAltSvc: ((origin: String?, value: String) -> Unit)? = null,
            idleClock: (() -> Long)? = null,
        ): H2ClientConnection {
            val rt =
                H2Runtime(
                    Role.CLIENT,
                    settings,
                    input,
                    output,
                    scope,
                    clock,
                    pingInterval.nanosOrMax(),
                    closeTransport,
                    onChange,
                    connectionErrorOf = connectionErrorOf,
                    closeTransportGracefully = closeTransportGracefully,
                    onAltSvc = onAltSvc,
                    idleClock = idleClock ?: { clock() / 1_000_000 },
                )
            rt.expectPeerPrefaceWithin(prefaceTimeout.nanosOrMax())
            rt.start()
            return H2ClientConnection(rt)
        }
    }
}

/** One request stream of an [H2ClientConnection]. */
@InternalKuicksilverApi
public class H2ClientStream internal constructor(
    private val rt: H2Runtime,
    private val s: StreamRt,
) {
    /** The stream identifier. */
    public val id: Int get() = s.id

    /**
     * Opened before the server's preface arrived (RFC 9113 section 3.4), when its SETTINGS_MAX_CONCURRENT_STREAMS was not
     * known yet: a REFUSED_STREAM on it may only mean that the limit, once known, was below the streams opened meanwhile.
     */
    public val openedBeforeServerSettings: Boolean get() = s.beforePeerSettings

    /** The final response head; interim (1xx) responses are skipped. Throws [Http2Exception] when the stream fails first. */
    public suspend fun response(): H2ResponseHead = s.head.await()

    /** The response content; reading it credits the peer (flow control follows the application's reading). */
    public val body: ByteReadChannel get() = s.body

    /**
     * Why the stream failed (a reset, the connection, a deadline of its sender), once it did; null before. Set before anything
     * waiting on the stream wakes (its [body]'s reader, [sendBody]): a writer whose wait something else ended can tell the
     * stream failed under it.
     */
    public val failure: Throwable? get() = rt.lock.withLock { s.failure }

    /** The trailer fields, once the body was read to its end; null when there were none. */
    public val trailers: List<Pair<String, String>>? get() = rt.lock.withLock { s.trailers }

    /** Waits at most [millis] for the server to answer anything (100 Continue, another interim or the final response). */
    public suspend fun awaitAnswer(millis: Long): Unit = rt.awaitAnswer(s, millis)

    /** Whether the final response head arrived. */
    public val hasResponse: Boolean get() = s.head.isCompleted

    /**
     * Whether the server sent 100 (Continue): it wants the content (RFC 9110 section 10.1.1), also when its final response
     * head is here by now ([hasResponse], which is never true before this is for a 100 that came first).
     */
    public val hasContinue: Boolean get() = s.continued

    /**
     * Tests: runs [handler] synchronously at the moment the stream is answered (interim or final response) or fails, so a
     * test observes what a waiter woken by the answer sees at that instant, not after its own dispatch.
     */
    internal fun onAnsweredForTest(handler: (Throwable?) -> Unit) {
        s.answered.invokeOnCompletion(handler)
    }

    /** Tests: runs [handler] synchronously at the moment the stream fails, as [onAnsweredForTest] does for its answer. */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class) // getCompleted: read in its own completion
    internal fun onFailedForTest(handler: (Throwable) -> Unit) {
        s.failed.invokeOnCompletion { if (it == null) handler(s.failed.getCompleted()) }
    }

    /** Tests: the core's state of this stream, read under the runtime's lock; null once the core forgot it. */
    internal val coreStateForTest: io.kuicksilver.http2.core.StreamState?
        get() = rt.lock.withLock { rt.core.streams[s.id]?.state }

    /**
     * Sends [source] as the request content and ends the stream ([end], the default; false leaves it open for more),
     * within the server's flow-control windows; a server that holds it back (no window, a connection it does not read) for
     * longer than [stallMillis] (null: none) fails the stream with [stallError]'s exception. The time its DATA waits for its
     * turn behind other requests' on a connection that moves does not count. Once the final response head arrived nothing is
     * bounded here (the reader of the response bounds that), except for a tunnel (RFC 8441), which stays bounded to its
     * end. Returns quietly when the server stopped the request after a complete response (RFC 9113 section 8.1).
     */
    public suspend fun sendBody(
        source: ByteReadChannel,
        end: Boolean = true,
        stallMillis: Long?,
        stallError: () -> Throwable,
    ): Unit = rt.sendBody(s, source, stallMillis, stallError, end)

    /**
     * When the request's content last moved, on the connection's clock ([millisSince]): DATA of it was written, or waited
     * only for its turn behind other requests' while the server read the connection. It also covers what [sendBody] left
     * queued when it returned. [Long.MIN_VALUE] while nothing moved.
     */
    public val sendMovedAt: Long get() = rt.lock.withLock { rt.core.sendMovedAt(s.id) }

    /** Milliseconds from [at], a [sendMovedAt], to now. */
    public fun millisSince(at: Long): Long = (rt.clock() - at) / 1_000_000

    /**
     * The exchange is over but for the server's END_STREAM: the request is queued to its own, and the reader has all of the
     * response's content (it read as much as the content-length says, or there is none). False once the stream failed.
     */
    public val onlyServerEndLeft: Boolean
        get() = s.body.isRead && rt.lock.withLock { s.localEnded && !s.remoteEnded && s.failure == null }

    /** Everything this stream queued was handed to the transport. */
    public val allWritten: Boolean get() = rt.lock.withLock { !rt.core.hasQueued(s.id) }

    /**
     * Suspends until the server ended its side of the stream in order (its END_STREAM, after the content it sent was
     * delivered to [body]): true then; false when the stream failed instead (a reset, the connection). The caller bounds
     * the wait.
     */
    public suspend fun awaitServerEnd(): Boolean = rt.awaitRemoteEnd(s)

    /**
     * Suspends until what this stream queued (its END_STREAM, once [sendBody] ended it) was handed to the transport: a
     * reset of the stream after this goes out after it instead of dropping it. The caller bounds the wait.
     */
    public suspend fun awaitQueuedWritten(): Unit = rt.awaitQueuedWritten(s)

    /**
     * Sends this request's new priority as the server can use it (RFC 9218 section 2.1.1): a PRIORITY_UPDATE with the
     * Priority Field Value [value] (section 7.1) unless the server's SETTINGS left SETTINGS_NO_RFC7540_PRIORITIES at 0, and
     * an RFC 7540 PRIORITY frame with the weight of [urgency] unless they said 1. True when a signal went; false when the
     * response can no longer change (the stream received everything or ended) or the connection is ending.
     */
    public fun priorityUpdate(
        value: String,
        urgency: Int,
    ): Boolean = rt.priorityUpdate(s, value, urgency)

    /** Schedules the request's own DATA with this RFC 9218 priority from now on (section 9); see [H2ClientConnection.open]. */
    public fun setPriority(
        urgency: Int,
        incremental: Boolean,
    ): Unit = rt.setPriority(s, urgency, incremental)

    /**
     * Resets the stream with CANCEL (the application gave up on it). A request whose HEADERS had not left yet is dropped
     * instead, and the stream's failure is then [Http2Exception.notProcessed].
     */
    public fun cancel() {
        rt.reset(s, Http2ErrorCode.CANCEL)
    }

    /**
     * The call is over: a stream not finished both ways is reset with CANCEL, the connection forgets it and its slot comes
     * back. Every opened stream must be released once. It may throw an engine callback's exception (the first that is not a
     * cancellation, the others suppressed under it); the stream and its slot are given back all the same.
     */
    public fun release() {
        rt.release(s)
    }
}
