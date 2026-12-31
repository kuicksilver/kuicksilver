// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http3.runtime.ServerRequestImpl
import io.kuicksilver.http3.webtransport.webTransport
import io.kuicksilver.quic.DatagramSendResult
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.flow.StateFlow
import kotlinx.io.IOException

/**
 * A WebTransport session over HTTP/3 (draft-ietf-webtrans-http3-17): an Extended CONNECT stream that groups
 * WebTransport streams and datagrams. With WebTransport flow control (section 5, on when both sides declare it in their
 * SETTINGS) its streams and stream data stay within the peer's limits and a violation by the peer closes the session
 * ([WebTransportException.FlowControl]); without it a connection carries one session (section 5.1).
 *
 * The session ends with [close] on either side (WT_CLOSE_SESSION with a code and a reason, then FIN), with the peer's
 * FIN on the CONNECT stream (code 0), or with a failure (a malformed capsule, a reset CONNECT stream, a lost
 * connection); [closed] says which. Its streams are then reset and stopped with WT_SESSION_GONE, opening and accepting
 * throw [WebTransportException.SessionClosed], and the connection's session slot is free once both directions of the
 * CONNECT stream ended. Application error codes, of the session and of its streams, are 0..2^32-1 (section 4.4), but a
 * stream's are 0..255 on a session of draft-02, which Chrome and Firefox negotiate as of this writing (docs/spec/interop.md;
 * [maxStreamErrorCode]).
 */
@ExperimentalKuicksilverApi
public interface WebTransportSession {
    /** The session's id: the QUIC stream id of its Extended CONNECT, which every WebTransport stream and datagram names. */
    public val sessionId: Long

    /** The peer's header section: the CONNECT request's fields on the server (`origin` among them), the 2xx response's on the client. */
    public val headers: Http3Headers

    /** The application protocol the server chose from the client's offer (`WT-Protocol`, section 3.3), or null when none was. */
    public val protocol: String?

    /**
     * The highest application code a stream of this session can reset or stop with, either way: 255 on a session
     * of draft-02, whose stream codes are "limited to an unsigned 8-bit integer" (draft-ietf-webtrans-http3-02
     * section 4.3), which Chrome and Firefox negotiate as of this writing (docs/spec/interop.md); 2^32-1 on
     * later drafts (section 4.4). The session's own close code is 32-bit in every draft. The default, for
     * implementations outside this library, is 2^32-1.
     */
    @ExperimentalKuicksilverApi
    public val maxStreamErrorCode: Long get() = 0xffffffffL

    /**
     * Opens a bidirectional stream (section 4.3). Waits for the peer's QUIC stream credit (its `initial_max_streams_bidi`
     * and MAX_STREAMS), without a deadline of its own: bound it with `withTimeout`. Throws
     * [WebTransportException.SessionClosed] once the session is over.
     */
    public suspend fun openBidi(): WebTransportBidiStream

    /** Opens a unidirectional stream (section 4.2); waits for stream credit like [openBidi]. */
    public suspend fun openUni(): WebTransportSendStream

    /**
     * The next bidirectional stream the peer opened; [WebTransportException.SessionClosed] once the session is over. A
     * caller cancelled while it waits leaves the stream for the next call; a wrapper cancelled after this returned
     * (`withTimeout`, `async`) may still drop it, so accept in one long-lived loop rather than polling with a timeout.
     */
    public suspend fun acceptBidi(): WebTransportBidiStream

    /**
     * The next unidirectional stream the peer opened; [WebTransportException.SessionClosed] once the session is over.
     * Cancellation as for [acceptBidi].
     */
    public suspend fun acceptUni(): WebTransportReceiveStream

    /**
     * Sends an HTTP datagram of the session (section 4.5), as [Http3Stream.trySendDatagram] answers: `TooLarge` carries the
     * largest payload, the session's quarter stream ID already taken off (never negative: 0 also when not even an empty
     * datagram fits); `Closed` once the session is over.
     */
    public fun trySendDatagram(payload: ByteArray): DatagramSendResult

    /**
     * [trySendDatagram] that waits for room in the transport's queue instead of dropping, and throws, as
     * [Http3Stream.sendDatagram] does; [WebTransportException.SessionClosed] once the session is over, also when it ends
     * while this call waits. The room is the session's own; what still waits when the session ends is dropped.
     */
    public suspend fun sendDatagram(payload: ByteArray)

    /**
     * The next datagram from the peer. While nobody receives, the newest `datagrams { receiveQueue }` of the QUIC configuration
     * are kept (128, at most 1 MiB; four times that for all sessions of the connection besides the newest of each), and
     * `ConnectionStats.datagramsDropped` counts those dropped for them. Throws
     * [WebTransportException.SessionClosed] once the session is over and the received ones were taken.
     */
    public suspend fun receiveDatagram(): ByteArray

    /**
     * True once the session is to be wound down (section 4.7): the peer asked (its WT_DRAIN_SESSION, or an HTTP/3
     * GOAWAY), or this side did with [drain] (the Ktor client engine does in `closeHttp3Connections()`).
     */
    public val drainRequested: StateFlow<Boolean>

    /**
     * Asks the peer to wind the session down (WT_DRAIN_SESSION, section 4.7) and sets [drainRequested] here too; the session
     * stays usable.
     */
    public suspend fun drain()

    /**
     * Closes the session (section 6): WT_CLOSE_SESSION with [code] (0..2^32-1) and [reason] (cut to 1024 bytes of UTF-8
     * at a character boundary), then FIN; the session's streams are reset with WT_SESSION_GONE. Returns once the peer's
     * FIN answered, which ends the CONNECT stream both ways; a peer that does not answer within five seconds is stopped
     * with STOP_SENDING WT_SESSION_GONE. Writing the capsule waits at most five seconds for the peer's flow-control
     * credit, after which the CONNECT stream is reset instead. Cancelling the call stops only its wait. Calling it on a
     * closed session does nothing; once the connection is gone nothing can be sent, and it waits for the session's end,
     * which the peer's last capsule decides (a WT_CLOSE_SESSION that came with the connection's close is reported).
     */
    public suspend fun close(
        code: Long = 0,
        reason: String = "",
    )

    /** Completes when the session is over, with how it ended. */
    public val closed: Deferred<WebTransportCloseInfo>
}

/**
 * How a WebTransport session ended.
 *
 * @property code the application code of the WT_CLOSE_SESSION (ours or the peer's); 0 when the session ended without
 *   one (a FIN, or a failure).
 * @property reason the reason of the WT_CLOSE_SESSION, empty without one.
 * @property cause what ended the session abruptly (an [Http3Exception], a lost connection, a
 *   [WebTransportException.SessionClosed] such as the peer's STOP_SENDING of the CONNECT stream without a close), or null
 *   for a clean close or FIN.
 */
@ExperimentalKuicksilverApi
public class WebTransportCloseInfo(
    public val code: Long,
    public val reason: String,
    public val cause: Throwable?,
) {
    /** Equal when the code, the reason and the cause are. */
    override fun equals(other: Any?): Boolean =
        other is WebTransportCloseInfo && other.code == code && other.reason == reason && other.cause == cause

    /** Consistent with [equals]. */
    override fun hashCode(): Int = (code.hashCode() * 31 + reason.hashCode()) * 31 + (cause?.hashCode() ?: 0)

    /** For logs. */
    override fun toString(): String = "WebTransportCloseInfo(code=$code, reason=$reason, cause=$cause)"
}

/**
 * The receiving side of a WebTransport stream. A reset by the peer fails [input] with
 * [WebTransportException.StreamReset].
 */
@ExperimentalKuicksilverApi
public interface WebTransportReceiveStream {
    /** The QUIC stream id. */
    public val streamId: Long

    /** The bytes the peer sends; it ends at the peer's FIN. */
    public val input: ByteReadChannel

    /**
     * Asks the peer to stop sending with the application [code] (STOP_SENDING); [input] then fails. [code] is
     * 0..[WebTransportSession.maxStreamErrorCode]: 0..2^32-1, and 0..255 on a session of draft-02, whose stream codes are
     * "limited to an unsigned 8-bit integer" (draft-ietf-webtrans-http3-02 section 4.3); IllegalArgumentException otherwise.
     */
    public fun stopSending(code: Long)
}

/** The sending side of a WebTransport stream. The peer's STOP_SENDING fails [output] with [WebTransportException.StreamStopped]. */
@ExperimentalKuicksilverApi
public interface WebTransportSendStream {
    /** The QUIC stream id. */
    public val streamId: Long

    /** Bytes for the peer; closing it sends FIN. The transport's flow control applies backpressure to writes. */
    public val output: ByteWriteChannel

    /**
     * Abandons sending with the application [code] (RESET_STREAM); [output] then fails. [code] is
     * 0..[WebTransportSession.maxStreamErrorCode]: 0..2^32-1, and 0..255 on a session of draft-02, whose stream codes are
     * "limited to an unsigned 8-bit integer" (draft-ietf-webtrans-http3-02 section 4.3); IllegalArgumentException otherwise.
     */
    public fun reset(code: Long)

    /**
     * Abandons sending with the application [code] (its range as in [reset] with one argument), but still delivers the
     * first [reliableOffset] bytes of the stream to the peer's application, however many packets are lost, before it sees
     * the reset: the "abort send side" with an offset of draft-ietf-webtrans-overview section 4.3, carried by
     * RESET_STREAM_AT whose Reliable Size is the stream's header plus [reliableOffset] (draft-ietf-webtrans-http3-17
     * section 4.4). [output] fails at once for new
     * writes; the bytes written and flushed before the call are sent up to [reliableOffset] (as the peer's flow control lets
     * them; without a flush they may still be in [output]'s own buffer, which the call never touches as another coroutine may
     * be writing, and are not sent),
     * then the reset goes, also when [output] was already closed (its FIN not yet acknowledged). Sending those bytes can
     * wait indefinitely for the peer's flow-control credit; the offset is never cut on a deadline, as that would break the
     * reliability asked for. A later [reset] (one argument), or the session's end, takes over at once: it resets with the
     * bytes already sent kept (Reliable Size = header + bytes sent). The call closes [output], so cancelling [output]
     * afterwards does nothing: a later [reset] or the session's end is the way to take over. A later call with an offset
     * takes over from one that still waits, with its own code and offset; once the bytes up to the first one's offset are
     * sent, that one goes, and a later [reset] of either kind changes nothing. A [reliableOffset] beyond the bytes written
     * and flushed before the call is cut to them; 0 is [reset].
     *
     * Throws IllegalArgumentException for a negative [reliableOffset], and IllegalStateException, without resetting, for
     * an offset above 0 on a session without RESET_STREAM_AT (draft-02, which browsers speak: the transport must not send
     * the frame to a peer that did not advertise `reset_stream_at`, draft-ietf-quic-reliable-stream-reset section 3, and a
     * RESET_STREAM would not keep the bytes). The default, for implementations outside this library, takes 0 only and
     * throws UnsupportedOperationException for any other offset.
     */
    public fun reset(
        code: Long,
        reliableOffset: Long,
    ) {
        require(reliableOffset >= 0) { "reliableOffset $reliableOffset is negative" }
        if (reliableOffset == 0L) return reset(code)
        throw UnsupportedOperationException("this stream does not keep a reliable offset")
    }
}

/** A bidirectional WebTransport stream: both sides, each ending on its own. */
@ExperimentalKuicksilverApi
public interface WebTransportBidiStream :
    WebTransportReceiveStream,
    WebTransportSendStream

/** A WebTransport session failed in a way specific to WebTransport; HTTP/3 failures stay [Http3Exception]. */
@ExperimentalKuicksilverApi
public sealed class WebTransportException(
    message: String,
) : IOException(message) {
    /**
     * The server chose an application protocol the client did not offer (section 3.3); the session was closed with
     * WT_ALPN_ERROR.
     *
     * @property offered the protocols the client offered in `WT-Available-Protocols`.
     * @property selected the protocol the server's `WT-Protocol` names. A `WT-Protocol` that is no valid Structured Field
     *   String is ignored instead, as if the server chose none (section 3.3).
     */
    public class Alpn(
        public val offered: List<String>,
        public val selected: String,
    ) : WebTransportException("the server chose WebTransport protocol '$selected', not one of $offered")

    /** The peer did not answer within the deadline of a session's handshake (ten seconds per step); the CONNECT was reset. */
    public class Timeout(
        message: String,
    ) : WebTransportException(message)

    /** The session is over (closed by either side, its CONNECT stream ended, or the connection lost): see [WebTransportSession.closed]. */
    public class SessionClosed(
        message: String,
    ) : WebTransportException(message)

    /**
     * Client: the connection cannot take one more session: it has one and no WebTransport flow control (section 5.1:
     * "If flow control is not enabled, clients MUST NOT attempt to establish more than one simultaneous WebTransport
     * session"), or it carries `Http3Settings.webTransportMaxSessions` already. Nothing was sent; another connection to
     * the same server can take it.
     */
    public class ConnectionFull(
        message: String,
    ) : WebTransportException(message)

    /**
     * The session broke WebTransport flow control (draft-ietf-webtrans-http3-17 section 5): the peer opened more streams or
     * sent more data than our limits allowed, or sent a flow-control capsule that lowered a limit or went beyond 2^60
     * streams, or a WT_MAX_STREAM_DATA or WT_STREAM_DATA_BLOCKED capsule. The session was closed by resetting its CONNECT
     * stream with WT_FLOW_CONTROL_ERROR. A session the peer closed that way ends with the peer's reset as the cause instead.
     */
    public class FlowControl(
        message: String,
    ) : WebTransportException(message)

    /**
     * The peer reset the stream (RESET_STREAM).
     *
     * @property code the peer's application code, or null when its HTTP/3 code is outside the WebTransport range (such as
     *   WT_SESSION_GONE when the session closed) or, on a session of draft-02, carries a code above 255 (draft-02 section
     *   4.3 limits stream codes to 8 bits).
     */
    public class StreamReset(
        public val code: Long?,
    ) : WebTransportException("WebTransport stream reset by the peer with ${code ?: "a code outside the application range"}")

    /**
     * The peer asked us to stop sending on the stream (STOP_SENDING).
     *
     * @property code the peer's application code, or null when its HTTP/3 code is outside the WebTransport range or, on a
     *   session of draft-02, carries a code above 255 (draft-02 section 4.3 limits stream codes to 8 bits).
     */
    public class StreamStopped(
        public val code: Long?,
    ) : WebTransportException("WebTransport stream stopped by the peer with ${code ?: "a code outside the application range"}")
}

/**
 * Waits until [session]'s CONNECT stream ended in both directions: after [WebTransportSession.closed], what the session
 * sent, its close capsule and FIN included, was answered, so the connection may now close without the peer seeing a lost
 * connection instead of the session's close. Returns at once for a session of another implementation; it does not return
 * when the connection is lost first, so bound the wait.
 */
@InternalKuicksilverApi
public suspend fun awaitWebTransportExchangeEnd(session: WebTransportSession) {
    (session as? io.kuicksilver.http3.webtransport.WtSessionImpl)?.exchangeEnded?.await()
}

/**
 * Client: opens a WebTransport session with an Extended CONNECT to [request]'s authority and path (its method is replaced
 * by CONNECT). Needs `Http3Settings.webTransport` on this connection (IllegalStateException otherwise) and waits up to
 * ten seconds for the server's SETTINGS, which must offer WebTransport, Extended CONNECT and HTTP datagrams
 * ([Http3Exception.Settings] otherwise), then up to ten seconds for the answer to the CONNECT
 * ([WebTransportException.Timeout] otherwise; the CONNECT is reset with H3_REQUEST_CANCELLED). The draft the server
 * speaks picks the `:protocol` token: `webtransport-h3` for draft-15 and later, else `webtransport` with
 * `sec-webtransport-http3-draft02: 1`. [protocols] are offered in `WT-Available-Protocols` (printable ASCII each); a
 * `WT-Protocol` answer that names another protocol closes the session with WT_ALPN_ERROR and throws
 * [WebTransportException.Alpn], one that is no valid Structured Field String is ignored ([WebTransportSession.protocol]
 * is null). A [request] with `content-length`, `content-type` or `transfer-encoding`, which rule the session's capsules out
 * (RFC 9297 section 3.2), throws IllegalArgumentException before anything is sent. A non-2xx answer throws
 * [Http3Exception.ConnectRejected]
 * (redirects are not followed, section 3.2). Several sessions share the connection when both sides declared WebTransport
 * flow control (section 5.1), up to `Http3Settings.webTransportMaxSessions`; one more, or a second without flow control,
 * throws [WebTransportException.ConnectionFull] before anything is sent, and a server that refuses one more (its limit,
 * section 5.2) answers with H3_REQUEST_REJECTED, [Http3Exception.RequestNotProcessed]. On a connection that ended before
 * the CONNECT went out it throws [Http3Exception.RequestNotProcessed] with `neverSent`: nothing of it was sent, so another
 * connection may carry it; any failure after that may follow a CONNECT the server acted on.
 *
 * A caller cancelled before it has the session ends the CONNECT one of two ways (both end the session as section 6
 * allows): before the session is set up, the server sees RESET_STREAM and STOP_SENDING with H3_REQUEST_CANCELLED; once
 * it has started and its end is watched (cancelled as this call returns), it is closed as [WebTransportSession.close]
 * with code 0 would: WT_CLOSE_SESSION with code 0 and no reason, then FIN. A setup that fails there for a reason of its
 * own resets the CONNECT with H3_INTERNAL_ERROR.
 */
@ExperimentalKuicksilverApi
public suspend fun Http3Connection.webTransport(
    request: Http3Request,
    protocols: List<String> = emptyList(),
): WebTransportSession {
    check(role == Http3Role.Client) { "webTransport() is client-only" }
    return session.webTransport(request, protocols)
}

/**
 * Server: accepts a WebTransport session ([Http3ServerRequest.isWebTransport] must be true, IllegalStateException
 * otherwise). Waits up to ten seconds for the client's SETTINGS (section 7.1); without them, or without
 * `SETTINGS_H3_DATAGRAM=1`, the request is malformed (section 3.1): it is answered with 400 and
 * [Http3Exception.Settings] is thrown. A request with `content-length`, `content-type` or `transfer-encoding` cannot carry the session's
 * capsules (RFC 9297 section 3.2): it is answered with 400 and [Http3Exception.MessageError] is thrown.
 * Then answers 200 with [headers] (none of those fields either: IllegalArgumentException with nothing sent), `WT-Protocol` when [protocol] is set (it must be one of
 * [Http3ServerRequest.availableProtocols], IllegalArgumentException otherwise) and, for a draft-02 client, the
 * `sec-webtransport-http3-draft: draft02` field it requires. Streams the client opened for the session before this are
 * delivered to it. To refuse a session, answer with [Http3ServerRequest.respond] instead (a 4xx).
 */
@ExperimentalKuicksilverApi
public suspend fun Http3ServerRequest.acceptWebTransport(
    headers: Http3Headers = Http3Headers.Empty,
    protocol: String? = null,
): WebTransportSession {
    check(isWebTransport) { "acceptWebTransport() needs a WebTransport CONNECT on a connection with Http3Settings.webTransport" }
    val impl = this as? ServerRequestImpl ?: throw IllegalStateException("acceptWebTransport() needs a request from Http3Connection")
    return impl.acceptWebTransport(headers, protocol)
}

/**
 * Diagnostics of a WebTransport session for the engines' logs; the sessions of this library implement it.
 */
@InternalKuicksilverApi
public interface WebTransportDiagnostics {
    /**
     * Completes with a description when a draft-14 peer that declared WebTransport flow control only by
     * `SETTINGS_WT_MAX_SESSIONS` above 1 (its initial limits then 0, draft-14 sections 5.1 and 5.5) left this side
     * blocked at zero credit for ten seconds: it never sent the WT_MAX_STREAMS or WT_MAX_DATA our streams wait for. Never
     * completes otherwise.
     */
    public val creditStall: Deferred<String>
}
