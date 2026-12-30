// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.http3

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http3.runtime.H3Session
import io.kuicksilver.http3.runtime.close
import io.kuicksilver.http3.runtime.connect
import io.kuicksilver.http3.runtime.goAway
import io.kuicksilver.http3.runtime.releaseBody
import io.kuicksilver.http3.runtime.releaseWith
import io.kuicksilver.http3.runtime.request
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.StreamPriority
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.channels.ClosedReceiveChannelException
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.time.Duration

/** Which side of an HTTP/3 connection we are. */
public enum class Http3Role {
    /** Opens request streams and sends requests. */
    Client,

    /** Accepts requests and answers them. */
    Server,
}

/**
 * An HTTP/3 connection over a [QuicConnection] whose ALPN is `h3` (RFC 9114). Create one with [client] or [server]: both
 * open the control and QPACK streams and send SETTINGS at once, without waiting for the peer's (RFC 9114 section 6.2.1).
 * The peer's transport parameters must allow those three unidirectional streams (section 6.2); when they cannot be opened
 * within three seconds the connection closes with H3_GENERAL_PROTOCOL_ERROR.
 */
public class Http3Connection private constructor(
    internal val session: H3Session,
) : AutoCloseable {
    /**
     * The QUIC connection this HTTP/3 connection runs on (paths, statistics, transport close). A stream opened on it
     * directly is outside the HTTP/3 session: it is no exchange, so it neither keeps the connection open once a GOAWAY
     * came (a client with no exchange left closes, RFC 9114 section 5.2) nor counts in the GOAWAY's limit; an Extended
     * CONNECT goes through [connect].
     */
    public val quic: QuicConnection get() = session.quic

    /** Our side: [request] and [connect] are client-only, [acceptRequest] is server-only. */
    public val role: Http3Role get() = session.role

    /** The local settings we advertised and enforce; [peerSettings] holds the other side's. */
    public val settings: Http3Settings get() = session.settings

    /** The peer's SETTINGS once they arrived. */
    public val peerSettings: StateFlow<Http3PeerSettings?> get() = session.peerSettings

    /** The id of the last GOAWAY received (RFC 9114 section 5.2), null before any. */
    public val goAwayReceived: StateFlow<Long?> get() = session.goAwayReceived

    /** Completes when the connection is gone: an [Http3Exception] for HTTP/3 closes, the transport's exception otherwise. */
    public val closed: Deferred<Throwable> get() = session.closed

    /**
     * Client: sends [request] and returns at its final response; interim (1xx) responses go to `onInformational`. Fails
     * with [Http3Exception.RequestNotProcessed] after GOAWAY, with [Http3Exception] stream errors for this request
     * (the connection lives on), and with the connection's error once it is gone. Cancelling the call resets the stream
     * with H3_REQUEST_CANCELLED. A request the peer would have to treat as malformed (RFC 9114 sections 4.2, 4.3.1: see
     * [Http3Request]) throws IllegalArgumentException before a stream is opened; so do its trailers, which also abandon
     * the request (the stream is reset with H3_REQUEST_CANCELLED). A request with a `protocol` (Extended CONNECT) waits
     * for the peer's SETTINGS and throws IllegalArgumentException unless they enable it (RFC 9220 section 3); [connect]
     * is the usual way to make one. Nothing here bounds that wait: a peer that sends no SETTINGS holds it for as long as
     * the connection lives, so bound the call (`withTimeout`). A request with a `protocol` asked of a connection that
     * ended, or that ends before the peer's SETTINGS came, sent nothing: it fails with
     * [Http3Exception.RequestNotProcessed], `neverSent` true, not with the connection's error. A request that fails,
     * also with IllegalStateException on a server's connection, ends its [Http3Request.body] with the exception it
     * throws, so a coroutine writing the body is released, its next write failing with that exception; except one that
     * fails with [Http3Exception.RequestNotProcessed] whose `neverSent` is true: that body was never read and can be
     * sent again.
     *
     * @sample io.kuicksilver.http3.samples.requestOverHttp3
     */
    public suspend fun request(request: Http3Request): Http3Response = requestOn(request, null)

    /**
     * [request], telling [onStream] the request's stream (on the connection's dispatcher) as soon as it is open, while the call
     * still sends the body and waits for the response; once more when the request goes again on a new stream (RFC 8470, a
     * rejected 0-RTT). The stream is the request's: only to be looked at.
     */
    @InternalKuicksilverApi
    public suspend fun request(
        request: Http3Request,
        onStream: (QuicStream) -> Unit,
    ): Http3Response = requestOn(request, onStream)

    private suspend fun requestOn(
        request: Http3Request,
        onStream: ((QuicStream) -> Unit)?,
    ): Http3Response {
        if (role != Http3Role.Client) {
            val e = IllegalStateException("request() is client-only")
            session.releaseBody(request.body) { it.releaseWith(e) }
            throw e
        }
        return session.request(request, onStream = onStream)
    }

    /**
     * Client: Extended CONNECT (RFC 9220) with `:protocol` = [protocol] (`websocket`, ...; a token, RFC 8441 section 4).
     * Waits for the peer's SETTINGS and needs `SETTINGS_ENABLE_CONNECT_PROTOCOL` ([Http3Exception.Settings] otherwise); on a
     * connection that ended, or that ends before the SETTINGS came, it sends nothing and fails with
     * [Http3Exception.RequestNotProcessed], `neverSent` true, so it may go on another connection; a
     * non-2xx answer throws [Http3Exception.ConnectRejected], and a 2xx that enables the Capsule Protocol against RFC 9297
     * section 3.2 (with `content-length`, `content-type` or `transfer-encoding`, or a 204, 205 or 206) is malformed: the
     * stream is aborted with H3_MESSAGE_ERROR and [Http3Exception.MessageError] is thrown. The method of [request] is
     * replaced by CONNECT. The wait for the SETTINGS has no bound of its own: a peer that sends none holds the call for as
     * long as the connection lives, so bound it (`withTimeout`); a call cancelled then has sent nothing.
     */
    public suspend fun connect(
        request: Http3Request,
        protocol: String,
    ): Http3Stream {
        check(role == Http3Role.Client) { "connect() is client-only" }
        return session.connect(request, protocol)
    }

    /**
     * [connect], handing the stream to [keep] (on the connection's dispatcher) as soon as it exists: from then on it is the
     * caller's, and a cancellation that lands as this call returns (a deadline of the caller's) does not reset it, so a
     * CONNECT answered as the deadline fires is a stream the caller can still use or end. A caller that is cancelled
     * after [keep] ran ends the stream itself.
     */
    @io.kuicksilver.annotations.InternalKuicksilverApi
    public suspend fun connect(
        request: Http3Request,
        protocol: String,
        keep: suspend (Http3Stream) -> Unit,
    ): Http3Stream {
        check(role == Http3Role.Client) { "connect() is client-only" }
        return session.connect(request, protocol, keep = keep)
    }

    /**
     * Server: the next request; malformed requests are answered at the stream level and never returned. A caller cancelled
     * while it waits takes no request with it: the next call returns it. A wrapper that is itself cancelled after this
     * returned (`withTimeout`, `async`, `withContext`) may still drop the request it got, so accept in one long-lived loop
     * rather than polling with a timeout.
     * Each request returned holds one of the client's streams (its `MAX_STREAMS` credit) until the application is done
     * with it; see [Http3ServerRequest] for when that is. A request kept without that holds its stream until the
     * connection ends.
     */
    public suspend fun acceptRequest(): Http3ServerRequest {
        check(role == Http3Role.Server) { "acceptRequest() is server-only" }
        return session.requests.receive() ?: throw ClosedReceiveChannelException("the connection is closed")
    }

    /**
     * Graceful shutdown with GOAWAY (RFC 9114 section 5.2). A server announces 2^62-4, waits about two round trips, then
     * announces the first request id it will not process (those are reset with H3_REQUEST_REJECTED, which clients may
     * retry elsewhere); once its accepted requests are answered and acknowledged, and their responses decodable (the QPACK
     * inserts they refer to acknowledged, waited for at most ten seconds), the client closes the connection with
     * H3_NO_ERROR (a Kuicksilver client does once it read its responses), or the server does three seconds later. A client
     * sends GOAWAY(0) and stops issuing requests (a request after it fails with [Http3Exception.RequestNotProcessed],
     * retry-safe, as one above a received GOAWAY); a client that receives GOAWAY closes with H3_NO_ERROR once it is idle.
     */
    public suspend fun goAway() {
        session.goAway()
    }

    /**
     * Server: [goAway] after which an idle connection the client does not close is closed by the server [closeFallback]
     * after the final GOAWAY (or 4 smoothed RTTs, the longer) instead of three seconds; a longer value changes nothing. A stop
     * whose grace period is shorter than those three seconds can then end gracefully. A round whose final GOAWAY went out
     * already keeps its wait.
     */
    @InternalKuicksilverApi
    public suspend fun goAway(closeFallback: Duration) {
        withContext(session.dispatcher) {
            if (closeFallback < session.goAwayCloseFallback) session.goAwayCloseFallback = closeFallback
        }
        session.goAway()
    }

    /**
     * Closes with an HTTP/3 error code (H3_NO_ERROR by default) in CONNECTION_CLOSE 0x1d, at once: exchanges under way are
     * cut. A close with H3_NO_ERROR says in a GOAWAY, in the same packet, which requests were taken (RFC 9114 sections 3.3
     * and 5.3), so the client may send the others again; [goAway] is the way that lets them finish.
     */
    public suspend fun close(
        code: Long = Http3ErrorCode.NO_ERROR,
        reason: String = "",
    ) {
        session.close(code, reason)
    }

    /** Closes with H3_NO_ERROR, without waiting for the close to finish. */
    override fun close() {
        session.scope.launch { session.close(Http3ErrorCode.NO_ERROR, "") }
    }

    /** Factories that start HTTP/3 on a QUIC connection. */
    public companion object {
        /**
         * Starts the client side on an established QUIC connection; returns once our SETTINGS went out. Throws
         * [Http3Exception.Protocol] (H3_GENERAL_PROTOCOL_ERROR) when the server's transport parameters do not let us open
         * the control and QPACK streams (RFC 9114 section 6.2). A server that sent GOAWAY before that (it is stopping) does
         * not make this throw: the connection is returned with [goAwayReceived] set and already closing, and a request on it
         * fails with [Http3Exception.RequestNotProcessed] (retry-safe, RFC 9114 section 5.2). Any other connection error
         * that ends the session before our SETTINGS went out is thrown as well.
         */
        public suspend fun client(
            quic: QuicConnection,
            settings: Http3Settings = Http3Settings.Default,
        ): Http3Connection = start(quic, Http3Role.Client, settings)

        /**
         * Starts the server side on an accepted QUIC connection. Returns at once, without waiting for the client: the
         * control and QPACK streams are opened in the background, and a client whose transport parameters do not allow
         * them (RFC 9114 section 6.2) has its connection closed with H3_GENERAL_PROTOCOL_ERROR (see [closed]).
         */
        public suspend fun server(
            quic: QuicConnection,
            settings: Http3Settings = Http3Settings.Default,
        ): Http3Connection = start(quic, Http3Role.Server, settings)

        /** [client] and [server]; tests shorten [criticalStreamsDeadline]; [host] is the server engine's, if any. */
        internal suspend fun start(
            quic: QuicConnection,
            role: Http3Role,
            settings: Http3Settings,
            criticalStreamsDeadline: Duration = H3Session.CRITICAL_STREAMS_DEADLINE,
            host: Http3ServerHost? = null,
        ): Http3Connection {
            val s = H3Session(quic, role, settings, host)
            s.start(criticalStreamsDeadline)
            return Http3Connection(s)
        }
    }
}

/**
 * A request as a server sees it (RFC 9114 section 4.1). Respond with [respond]; interim responses first with [sendInformational].
 *
 * The request holds one of the client's streams, so that a client that resets its requests at once cannot have more of
 * them running than it may open streams (RFC 9114 section 10.5; Rapid Reset, CVE-2023-44487). The stream goes back to
 * the client once the application is done with the request, which is when the first of these happens:
 * - its response ended: [Http3ResponseWriter.finish] returned or failed, its output was closed or cancelled, or the
 *   stream of [acceptConnect] ended in both directions;
 * - [reset] was called;
 * - [respond] or [acceptConnect] failed (the exception tells the application the request is over);
 * - the application read the request's failure from [body] (a read, or [ByteReadChannel.closedCause], showed the
 *   client's reset or another error): from then on the request is over for the transport, also if the application keeps
 *   working on it.
 * A request the application drops without any of these keeps its stream until the connection ends. The Ktor engine
 * gives the stream back when its handler returns instead, and cancels the handler when the client abandons the request.
 */
@SubclassOptInRequired(ExperimentalKuicksilverApi::class)
public interface Http3ServerRequest {
    /** The QUIC id of the request stream (a client-initiated bidirectional stream, RFC 9114 section 6.1). */
    public val streamId: Long

    /**
     * The request arrived in 0-RTT and reached the application before the handshake completed, so it may be a replay
     * (RFC 9846 section 8); only requests the server's `Http3EarlyDataPolicy.replayable` admits are handed over this way.
     */
    @ExperimentalKuicksilverApi
    public val receivedEarly: Boolean get() = false

    /** The `:method` pseudo-header, as sent (case-sensitive, RFC 9110 section 9.1). */
    public val method: String

    /** The `:scheme` pseudo-header; null only for a classic CONNECT, which carries none (RFC 9114 section 4.4). */
    public val scheme: String?

    /** The `:authority` pseudo-header (or the `host` field when it is absent), null when the request has neither. */
    public val authority: String?

    /** The `:path` pseudo-header (path and query); null only for a classic CONNECT (RFC 9114 section 4.4). */
    public val path: String?

    /** `:protocol` of an Extended CONNECT (RFC 9220), else null. */
    public val protocol: String?

    /**
     * A WebTransport session request: an Extended CONNECT with `:protocol` `webtransport-h3` (draft-15 and later) or
     * `webtransport` (older drafts, what browsers send), on a connection with `Http3Settings.webTransport`. Accept it with
     * `acceptWebTransport`, or refuse it with [respond].
     */
    @ExperimentalKuicksilverApi
    public val isWebTransport: Boolean get() = false

    /**
     * The application protocols a WebTransport client offers in `WT-Available-Protocols` (draft-ietf-webtrans-http3-17
     * section 3.3), in its order of preference; empty when it offers none or the field is not a valid list of Strings.
     */
    @ExperimentalKuicksilverApi
    public val availableProtocols: List<String> get() = emptyList()

    /** The validated request fields, pseudo-headers excluded (RFC 9114 section 4.2). */
    public val headers: Http3Headers

    /**
     * The request content from DATA frames; it ends at the client's FIN (and trailers, if any). A body cut short — the
     * client's reset, a lost connection — fails every read with its cause ([Http3Exception] or the connection's
     * [io.kuicksilver.quic.QuicException.ConnectionLost]) and is never `isClosedForRead`, so it cannot pass for complete.
     * Content still unread when the response is complete is dropped with `STOP_SENDING H3_NO_ERROR`.
     */
    public val body: ByteReadChannel

    /** Completes when the body ended: the trailers, or null. */
    public val trailers: Deferred<Http3Headers?>

    /** The client's priority signal (RFC 9218): the `priority` field, later PRIORITY_UPDATE frames. */
    public val priority: StateFlow<StreamPriority>

    /** The client's address on the path the connection uses now; it changes when the client migrates. */
    public val remoteAddress: InetSocketAddress

    /**
     * Sends an interim response (100..199 except 101), such as 103 Early Hints. Interim and final responses go out one
     * after another in the order they were asked for; once [respond] was called this throws IllegalStateException.
     * Cancelling the call (a `withTimeout` that expired while the client gave no credit) stops only the wait: the interim
     * response may still go out, ahead of the final one.
     */
    public suspend fun sendInformational(
        status: Int,
        headers: Http3Headers = Http3Headers.Empty,
    )

    /**
     * Sends the final response HEADERS; the body goes through the returned writer. [priority] overrides the client's signal
     * for the scheduling of the response; without it a `priority` field in [headers] is sent and merged into the stream's
     * current priority (RFC 9218 section 8: a parameter it leaves out keeps that value). Either way later PRIORITY_UPDATEs
     * from the client no longer change the scheduling. A CONNECT without a signal from its client has the defaults
     * (section 4), and a field such as `u=1` keeps i=?0.
     * A response to HEAD, and a 204, 205 or 304, has no content (RFC 9110 sections 9.3.2, 15.3.5, 15.3.6, 15.4.5): what is
     * written to its writer is dropped, while its `content-length` is sent as given (a 205 takes only 0). Fields the client
     * would have to treat as malformed throw IllegalArgumentException and reset the stream with H3_REQUEST_CANCELLED, among
     * them `capsule-protocol` outside a 2xx (RFC 9297 section 3.4) and, for a CONNECT, a 2xx that enables the Capsule
     * Protocol with `content-length`, `content-type` or `transfer-encoding`, or as a 204, 205 or 206 (section 3.2).
     */
    public suspend fun respond(
        status: Int,
        headers: Http3Headers = Http3Headers.Empty,
        priority: StreamPriority? = null,
    ): Http3ResponseWriter

    /**
     * Accepts an Extended CONNECT (RFC 9220): `:status 200`, then the stream carries data both ways. Unknown protocols
     * deserve 501 instead. A request that enables the Capsule Protocol (`Capsule-Protocol: ?1`) with `content-length`,
     * `content-type` or `transfer-encoding` is malformed (RFC 9297 section 3.2): it is answered 400 and stopped with
     * H3_MESSAGE_ERROR instead (RFC 9114 section 4.1.2), and [Http3Exception.MessageError] is thrown.
     *
     * A client that stops reading fails the writes of the stream's output and leaves its own half open: a CONNECT proxy
     * then calls [reset], which ends both directions (RFC 9114 section 4.4).
     */
    public suspend fun acceptConnect(headers: Http3Headers = Http3Headers.Empty): Http3Stream

    /** Aborts the request stream in both directions with [code]. */
    public fun reset(code: Long)
}

/** The body of a server response: bytes written to [output] become DATA frames. */
@SubclassOptInRequired(ExperimentalKuicksilverApi::class)
public interface Http3ResponseWriter {
    /**
     * The response content; the transport's flow control applies backpressure to writes. Cancelling it (with any cause, a
     * CancellationException included) abandons the response: the stream is reset with H3_REQUEST_CANCELLED (RFC 9114
     * section 4.1.1), never ended as if the content were complete.
     */
    public val output: ByteWriteChannel

    /**
     * Flushes [output], sends [trailers] if any, then FIN. Closing [output] without calling this ends the response without trailers.
     * Trailers above the peer's `SETTINGS_MAX_FIELD_SECTION_SIZE` throw [Http3Exception.FieldSectionTooLarge] and reset the
     * stream with H3_REQUEST_CANCELLED; trailers with a pseudo-header, a connection-specific field or `te` (RFC 9114 section
     * 4.2), or with `host` or `content-length` (their definitions do not permit trailers, RFC 9110 section 6.5.1), throw
     * IllegalArgumentException and reset it the same way. Trailers on a 2xx to CONNECT, a tunnel where only DATA
     * may follow (RFC 9114 section 4.4), throw IllegalArgumentException before anything is sent: the stream stays as it
     * was, and `finish()` without trailers still ends it.
     */
    public suspend fun finish(trailers: Http3Headers? = null)
}

/**
 * Suspends until every request let go with [io.kuicksilver.http3.runtime.release] before this call came to its end: the
 * server ended its response, or did not within the bound of `release`, or the connection is gone. For a close: what the
 * server has acknowledged its handler need not have read, and the close would end the handler. That the server has all of the
 * request then holds only for a caller that let what was sent settle first (`QuicConnection.awaitSendsSettled`): a request that
 * stopped moving is given up as well. No other exchange is waited for, a tunnel or a session neither.
 */
@InternalKuicksilverApi
public suspend fun Http3Connection.awaitReleased(): Unit = session.awaitReleased()

/**
 * Test hook: [hook] runs in each request this connection sends, with the request's stream, between the request's head
 * (its HEADERS frame) and what follows it, the FIN of a request without a body or the body (see
 * `H3Session.afterRequestHeadersForTest`); null removes it. The head is not held back: writing it sent it (the stream's
 * output flushes every write), so the server can answer while the hook runs. A test holds that moment, for instance until
 * the server's STOP_SENDING closed the stream's output, so the flush or FIN after the hook meets the stop.
 */
@InternalKuicksilverApi
public fun Http3Connection.afterRequestHeadersForTest(hook: (suspend (io.kuicksilver.quic.QuicStream) -> Unit)?) {
    session.afterRequestHeadersForTest = hook
}

/**
 * Test hook: [hook] runs in each response this server connection sends, with the response's stream, once its FIN was
 * handed to the transport and before the response is marked complete (see `H3Session.afterResponseFinForTest`); null
 * removes it. A test holds that moment, for instance until the client, which has the whole response, closed the connection
 * ([abandonmentMeetsFinalFlushForTest] says when the engine's abandonment watch has seen it).
 */
@InternalKuicksilverApi
public fun Http3Connection.afterResponseFinForTest(hook: (suspend (io.kuicksilver.quic.QuicStream) -> Unit)?) {
    session.afterResponseFinForTest = hook
}

/**
 * Test hook: [hook] runs when an abandonment of one of this server connection's requests (the connection's end, a
 * STOP_SENDING) meets the response's final flush under way, before it waits for that flush to settle (see
 * `H3Session.abandonmentMeetsFinalFlushForTest`); null removes it. With [afterResponseFinForTest], a test holds the
 * flush until the abandonment has seen it, without a fixed wait.
 */
@InternalKuicksilverApi
public fun Http3Connection.abandonmentMeetsFinalFlushForTest(hook: (() -> Unit)?) {
    session.abandonmentMeetsFinalFlushForTest = hook
}

/**
 * Test hook: runs once this connection's QUIC transport ended, before its HTTP/3 session takes note and completes
 * [Http3Connection.closed]; a test holds that moment with it (see `H3Session.beforeTransportClosedForTest`).
 */
@InternalKuicksilverApi
public var Http3Connection.beforeTransportClosedForTest: (suspend () -> Unit)?
    get() = session.beforeTransportClosedForTest
    set(v) {
        session.beforeTransportClosedForTest = v
    }

/**
 * Test hook: the monotonic clock (nanoseconds) of this connection's glitch and request-reset budgets, which refill 33 tokens
 * a second (see `H3Session.glitchClock`). A test that freezes it (`{ 0L }`) leaves exactly the 1000 tokens of a full bucket,
 * so a flood ends the connection however slowly the host lets it arrive.
 */
@InternalKuicksilverApi
public var Http3Connection.glitchClockForTest: () -> Long
    get() = session.glitchClock
    set(v) {
        session.glitchClock = v
    }

/**
 * For a server engine, once [this] request's handler is over, whether or not it ran: a request that got no response and was
 * not reset is reset with [code] (H3_REQUEST_CANCELLED, RFC 9114 section 4.1.1), so it ends in both directions and no
 * longer counts toward the connection's requests, also when its handler was cancelled before it started its work.
 */
@InternalKuicksilverApi
public fun Http3ServerRequest.resetIfUnanswered(code: Long) {
    (this as? io.kuicksilver.http3.runtime.ServerRequestImpl)?.resetIfUnanswered(code)
}

/** Test hook: the requests of this connection that have not ended yet (as the GOAWAY idle close counts them). */
@InternalKuicksilverApi
public val Http3Connection.activeRequestsForTest: kotlinx.coroutines.flow.StateFlow<Int>
    get() = session.activeRequestsForTest

/** The `:status` as the server sent it: [Http3Response.status], unless that one was invalid (RFC 9110 section 15). */
@InternalKuicksilverApi
public val Http3Response.receivedStatus: Int
    get() = (this as? io.kuicksilver.http3.runtime.ResponseImpl)?.receivedStatus ?: status

/**
 * The bytes written to [this] stream's [Http3Stream.output] that have been handed to the QUIC stream and from there to
 * the connection's send buffer: once it equals what was written, nothing waits in front of the transport (a client
 * WebSocket engine decides from it whether a session its close wait cut may still end with a FIN, as a TCP socket whose
 * kernel took everything). Null for streams of other implementations.
 */
@InternalKuicksilverApi
public val Http3Stream.contentHandedToTransport: Long?
    get() = (this as? io.kuicksilver.http3.runtime.Http3StreamImpl)?.handedToTransport

/**
 * Why [this] response was abandoned when its content did not match its content-length (RFC 9114 section 4.1.2), null
 * otherwise: an engine tells the application's mistake by it, whatever failure the application's write met. Set before
 * that write fails or the request's handler is cancelled for it. Null for writers of other implementations.
 */
@InternalKuicksilverApi
public val Http3ResponseWriter.contentLengthFailure: kotlinx.io.IOException?
    get() = (this as? io.kuicksilver.http3.runtime.ResponseWriterImpl)?.mismatch

/**
 * What [Http3ResponseWriter.output] failed with because the client abandoned the request, for which the engine's handler was
 * cancelled first ([cancelOnAbandonment]); null otherwise, and for writers of other implementations.
 */
@InternalKuicksilverApi
public val Http3ResponseWriter.clientLeftFailure: Throwable?
    get() = (this as? io.kuicksilver.http3.runtime.ResponseWriterImpl)?.clientLeft

/**
 * Abandons [this] response, whose content the application's cancellation [e] ended: reset with H3_REQUEST_CANCELLED (RFC 9114
 * section 4.1.1) at once, not when the client next takes some of it, as [Http3ResponseWriter.finish] does when cancelled.
 * Without effect on a response that went out whole, and on writers of other implementations.
 */
@InternalKuicksilverApi
public suspend fun Http3ResponseWriter.giveUp(e: kotlinx.coroutines.CancellationException) {
    (this as? io.kuicksilver.http3.runtime.ResponseWriterImpl)?.giveUp(e)
}

/**
 * Whether the peer reset its direction of [this] stream (RESET_STREAM, whatever its code: RFC 9220 section 3 makes any of
 * them an abort of a tunnel), read from the QUIC stream itself. False for streams of other implementations.
 */
@InternalKuicksilverApi
public val Http3Stream.receiveResetByPeer: Boolean
    get() = (this as? io.kuicksilver.http3.runtime.Http3StreamImpl)?.receiveResetByPeer == true

/**
 * Returns once the first [bytes] written to [Http3Stream.output] were acknowledged by the peer. Until then a reset of the
 * stream or the connection's close may discard them. Neither the output's flush nor [contentHandedToTransport] says so:
 * the flush returns once the stream's channel holds less than its capacity, and the connection's send buffer takes data
 * beyond the peer's flow-control credit. A buffer released otherwise (a reset, the connection's end) also ends the wait.
 * Returns at once for streams of other implementations. Waits for good when the peer never acknowledges them (it gives
 * no credit): the caller bounds the wait.
 */
@InternalKuicksilverApi
public suspend fun Http3Stream.awaitContentAcknowledged(bytes: Long) {
    (this as? io.kuicksilver.http3.runtime.Http3StreamImpl)?.awaitAcknowledged(bytes)
}

/**
 * For a server engine that runs one handler per request: from now on [this] request keeps its stream's MAX_STREAMS credit
 * until [handlerEnded], whatever happens to the request meanwhile (the client's reset, a failed response), so the client
 * never has more handlers running than it may open streams (RFC 9114 section 10.5; Rapid Reset, CVE-2023-44487). Call it
 * right after [Http3Connection.acceptRequest], and [handlerEnded] exactly when the handler returned or failed.
 */
@InternalKuicksilverApi
public fun Http3ServerRequest.holdStreamUntilHandled() {
    (this as? io.kuicksilver.http3.runtime.ServerRequestImpl)?.engineManaged = true
}

/**
 * Suspends until the client abandoned [this] request: it sent STOP_SENDING for the response, reset the request other
 * than with H3_NO_ERROR (RFC 9114 section 4.1.1), or the connection is gone. A server engine cancels the request's handler then, so the stream it
 * holds ([holdStreamUntilHandled]) goes back to the client at once (as Go's CVE-2023-44487 fix cancels the handler's
 * context). Never returns for a request the client keeps, once the response was sent in full, nor for requests of other
 * implementations. A request accepted as a WebTransport session is abandoned only by the connection's end: the client's
 * STOP_SENDING on its CONNECT stream belongs to the session's close, which the session's `closed` reports. Returns what the
 * client did, with its code. The handler can meet the failure before the engine that waits here cancels it: [cancelOnAbandonment].
 */
@InternalKuicksilverApi
public suspend fun Http3ServerRequest.awaitAbandoned(): Throwable =
    (this as? io.kuicksilver.http3.runtime.ServerRequestImpl)?.awaitAbandoned() ?: kotlinx.coroutines.awaitCancellation()

/**
 * Has [cancel] cancel the engine's handler of [this] request before a call of the handler's fails for its client's leaving (see
 * [awaitAbandoned], which stays the way to learn of it for a handler that calls nothing): the response's sends and the reads of
 * the request's body then end with the handler's own cancellation, or, from a read of the body's buffer and a write to the
 * response's output, with the failure, the handler being cancelled by then. The request's `trailers` do not ask here: they are a
 * Deferred that fails by itself. [cancel] gets what the client did, or this side's own error when it closed the connection, may
 * run more than once and on any thread, and must not wait. To call before the handler uses the request. Without effect on
 * requests of other implementations.
 */
@InternalKuicksilverApi
public fun Http3ServerRequest.cancelOnAbandonment(cancel: (Throwable) -> Unit) {
    (this as? io.kuicksilver.http3.runtime.ServerRequestImpl)?.cancelHandler = cancel
}

/** The engine's handler of [this] request ended (see [holdStreamUntilHandled]). Idempotent. */
@InternalKuicksilverApi
public fun Http3ServerRequest.handlerEnded() {
    (this as? io.kuicksilver.http3.runtime.ServerRequestImpl)?.handlerEnded()
}
