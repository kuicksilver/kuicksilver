// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server.h3

import io.ktor.http.Headers
import io.ktor.http.HeadersBuilder
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.server.application.PipelineCall
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.discard
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.http3.Http3Stream
import io.kuicksilver.http3.receiveResetByPeer
import io.kuicksilver.ktor.network.DEFAULT_WEBSOCKET_MAX_MESSAGE_SIZE
import io.kuicksilver.ktor.network.isWebSocketFrameCut
import io.kuicksilver.ktor.server.ServerWebSocket
import io.kuicksilver.ktor.server.awaitWebSocketHeldEnd
import io.kuicksilver.ktor.server.checkWebSocketRsvConflicts
import io.kuicksilver.ktor.server.h2.WebSocketOverH2
import io.kuicksilver.ktor.server.releaseHeldEndOnStop
import io.kuicksilver.ktor.server.startServerWebSocket
import io.kuicksilver.ktor.server.webSocketHandshakeRefusal
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.CoroutineContext
import kotlin.io.encoding.Base64
import kotlin.random.Random

/**
 * WebSockets over HTTP/3 (RFC 9220) for Ktor's `webSocket {}` routes: an Extended CONNECT with
 * `:protocol = websocket` is presented to the pipeline as the HTTP/1.1 upgrade request Ktor knows — `GET` with
 * `Connection: Upgrade`, `Upgrade: websocket` and a `Sec-WebSocket-Key` — and the upgrade is answered with `:status 200`.
 */
internal object WebSocketOverH3 {
    const val PROTOCOL: String = "websocket"

    /** The synthetic HTTP/1.1 upgrade headers for an Extended CONNECT request. */
    fun upgradeHeaders(r: Http3ServerRequest): Headers {
        val b = HeadersBuilder()
        H3Call.appendFields(b, r)
        if (b["host"] == null) r.authority?.let { b.append("host", it) }
        b["connection"] = "Upgrade"
        b["upgrade"] = PROTOCOL
        // the client's sec-websocket-version is used as defined in RFC 6455 (RFC 8441 section 5): none, or one other than
        // 13, is refused (webSocketHandshakeRefusal), never made up here. RFC 9220 has no key: Ktor's handshake needs one
        if (b["sec-websocket-key"] == null) b.append("sec-websocket-key", Base64.encode(Random.nextBytes(16)))
        return b.build()
    }

    /**
     * Headers of the 101 that Ktor produced, minus what RFC 9220 section 3 leaves out of the `:status 200` answer, and
     * `content-length`, which a 2xx to CONNECT never carries (RFC 9110 section 9.3.6).
     */
    val DROPPED: Set<String> =
        setOf("connection", "upgrade", "sec-websocket-accept", "transfer-encoding", "keep-alive", "proxy-connection", "content-length")
}

/** The response of a WebSocket-over-HTTP/3 call: the upgrade becomes `acceptConnect()` and the stream carries the frames. */
internal class H3UpgradeResponse(
    call: PipelineCall,
    h3: Http3ServerRequest,
    private val engineDispatcher: CoroutineContext,
    private val userDispatcher: CoroutineContext,
    private val beforeUpgradeForTest: (() -> Unit)? = null,
    /** The engine's `webSockets { maxMessageSize }`: the largest WebSocket message a client may send (RFC 6455 section 10.4). */
    private val webSocketMaxMessageSize: Long = DEFAULT_WEBSOCKET_MAX_MESSAGE_SIZE,
    /** The engine's stop request: from then on the client's FIN is not waited for (the close wait). */
    private val stopping: Job? = null,
) : H3Response(call, h3) {
    override suspend fun respondOutgoingContent(content: OutgoingContent) {
        // before anything is committed, so the refusal can still be an ordinary error response: a handshake without
        // sec-websocket-version 13 gets 400 instead of the upgrade (RFC 8441 section 5, RFC 6455 section 4.2.1)
        if (content is OutgoingContent.ProtocolUpgrade) {
            webSocketHandshakeRefusal(call.request.headers, http3 = true)?.let { return super.respondOutgoingContent(it.content) }
            checkWebSocketRsvConflicts(call.attributes)
        }
        super.respondOutgoingContent(content)
    }

    /**
     * A 2xx that does not come from the upgrade (a route other than `webSocket` answered the CONNECT) would tell the client
     * a WebSocket is open that nobody accepted (RFC 9110 section 9.3.6: "Any 2xx (Successful) response indicates that the
     * sender ... will switch to tunnel mode"): it is answered 501 instead, as RFC 9220 section 3 has an unsupported
     * `:protocol` answered. The upgrade's own 101 and errors pass as they are. Mapped in status(), not setStatus(), so
     * that `call.response.status()` reports the 501 that goes out. An accepted upgrade keeps reporting 101: Ktor's model
     * of the switch, which RFC 9220 carries as a 2xx.
     */
    override fun status(value: HttpStatusCode) {
        super.status(if (value.value in 200..299) HttpStatusCode.NotImplemented else value)
    }

    override suspend fun respondUpgrade(upgrade: OutgoingContent.ProtocolUpgrade) {
        beforeUpgradeForTest?.invoke()
        val headers =
            Http3Headers(h3Headers().fields.filter { it.first !in WebSocketOverH3.DROPPED }).let { h ->
                val marked = call.attributes.getOrNull(io.kuicksilver.ktor.server.NeverIndexKey).orEmpty()
                @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                if (marked.isEmpty()) h else h.withNeverIndexed(*marked.toTypedArray())
            }
        val stream =
            try {
                h3.acceptConnect(headers)
            } catch (_: Http3Exception.MessageError) {
                // the client's fault, a request that announces capsules and breaks RFC 9297 section 3.2: acceptConnect
                // answered it with 400 and stopped it with H3_MESSAGE_ERROR, which the engine's reset must not overtake
                status(HttpStatusCode.BadRequest)
                answered = true
                return
            }
        answered = true
        // the frames are checked against the extensions negotiated here (RFC 6455 section 5.2, RFC 9220 section 3) and the
        // limits; the check ends with the upgrade. The server's frames go out unmasked (RFC 6455 section 5.1)
        val guard = Job()
        // the frame guard stopped reading the client's direction (its end, a failure, or the guard's cancellation)
        val guardStopped = CompletableDeferred<Unit>()
        var webSocket: ServerWebSocket? = null
        // the session's guarded output: whether its last frame went out whole decides between a FIN and a reset
        var sessionOutput: io.ktor.utils.io.ByteWriteChannel? = null
        var stopWatch: kotlinx.coroutines.Job? = null
        // the session ended (its join returned), or never started (the 1011 refusal): the try did not fail. Otherwise the
        // stream is aborted, and only then may a cancellation of the held end be thrown from the finally
        var sessionEnded = false
        try {
            val input =
                startServerWebSocket(
                    stream.input,
                    call.request.headers,
                    headersBuilder,
                    call.attributes,
                    engineDispatcher + guard,
                    webSocketMaxMessageSize,
                    stream.output,
                    call.application.environment.log,
                    onInputEnd = { guardStopped.complete(Unit) },
                ) ?: run {
                    sessionEnded = true // a Close with 1011 went out instead: the stream ends in order after it
                    return
                }
            webSocket = input
            // the client's RESET_STREAM ends the session through its input, and Ktor's writer then ends its output in order:
            // the transport end turns that into the abort (RFC 9220 section 3) before a FIN can go out
            val out = input.output(AbortOnPeerReset(stream))
            sessionOutput = out
            // a stop lets the end held for Pongs after the server's Close go at once, and ends a session still waiting for
            // the client's Close
            stopWatch = releaseHeldEndOnStop(out, stopping, engineDispatcher) { guard.cancel() }
            upgrade.upgrade(input.channel, out, engineDispatcher, userDispatcher).join()
            sessionEnded = true
        } finally {
            stopWatch?.cancel()
            // the stream end the frame guard held for Pongs after the server's Close is ended first, while the guard still
            // reads the client's Pings and Close (RFC 6455 section 5.5.2): a handler that returns right after its Close
            // (at once in order when the server is stopping, as the wait for the client's FIN below). A call cancelled
            // meanwhile ends that wait, not the cleanup below; a call cancelled before it, while the session ran, is the
            // isActive check below (the wait returns at once then, with no held end, or throws)
            val heldEndCancelled =
                try {
                    awaitWebSocketHeldEnd(sessionOutput, stopping)
                    null
                } catch (e: CancellationException) {
                    e
                }
            // a call cancelled while the session ran, or while its end was held, cannot end the stream in order: RFC 9220
            // section 3 has "RST exceptions" as a stream error of type H3_REQUEST_CANCELLED, so both directions are aborted
            // with it, STOP_SENDING first (RFC 9114 section 4.1.1), never left with neither a FIN nor a reset. A session
            // whose writer ended inside a frame (the guard resets that already) gets no FIN after the cut frame: the same
            // reset, both directions. So does a session that failed (its output cancelled with a cause, at a frame
            // boundary: Ktor's writer failed or the client stopped our direction), as over HTTP/2: a failed session is not
            // an orderly closure (RFC 9220 section 3); nor is a session whose upgrade failed (the try threw), nor one the
            // client reset (any RESET_STREAM, whatever its code: the abandoned request's watch cancels the call only for a
            // STOP_SENDING or a reset other than H3_NO_ERROR, and the reset may end the session through its input first;
            // [AbortOnPeerReset] aborted the stream already then, and no STOP_SENDING goes to a direction the client reset,
            // RFC 9000 section 3.5). Before the guard stops, so that nothing else stops the client's direction first (RFC
            // 9000 section 3.5: a STOP_SENDING's code is the first one sent)
            val aborted =
                !sessionEnded ||
                    heldEndCancelled != null ||
                    !currentCoroutineContext().isActive ||
                    stream.output.closedCause != null ||
                    stream.receiveResetByPeer ||
                    sessionOutput?.isWebSocketFrameCut() == true
            if (aborted) {
                runCatching { stream.stopSending(Http3ErrorCode.REQUEST_CANCELLED) }
                runCatching { stream.reset(Http3ErrorCode.REQUEST_CANCELLED) }
            }
            // the session is over: nothing reads its input any more, so the guard stops, before it copies what the client
            // still sends into a channel nobody reads; then the extension's state is freed (the guard inflates with a codec
            // of its own)
            guard.cancel()
            webSocket?.done()
            if (aborted) {
                stream.input.cancel()
                // never in place of a failure the session's join was already propagating
                if (sessionEnded) {
                    heldEndCancelled?.let { throw it }
                    currentCoroutineContext().ensureActive()
                }
            } else {
                // After an orderly end the server's FIN goes at once (RFC 6455 section 5.5.1: "The server MUST close the
                // underlying TCP connection immediately"; RFC 9220 section 3: "Orderly TCP-level closures are represented as
                // a FIN bit on the stream"), and the client's FIN is awaited after it, what it still sends read and dropped
                // (RFC 6455 section 7.1.1: "discarding any trailing bytes"): a client "SHOULD wait for the server to close the
                // connection" and sends its FIN then. Only a client that has not ended its side within the close wait is
                // stopped, with H3_NO_ERROR (RFC 9114 section 4.1: the code "SHOULD be used when requesting that the client
                // stop sending"); one that did gets no STOP_SENDING (RFC 9000 section 3.5: once all stream data was received
                // "sending a STOP_SENDING frame is unnecessary"). A call cancelled while the flush waits is aborted as above
                try {
                    currentCoroutineContext().ensureActive()
                    stream.output.flushAndClose()
                    // not once the server is stopping: the client is then stopped at once (H3_NO_ERROR, as after the close
                    // wait), so the stop's grace period is not spent waiting for it
                    val clientEnded =
                        io.kuicksilver.tls.completedWithinUnless(stopping ?: WebSocketOverH2.NEVER_STOPS, WebSocketOverH2.CLOSE_WAIT) {
                            guardStopped.await() // the guard's last read is over: the input is this coroutine's now
                            try {
                                stream.input.discard()
                            } catch (e: CancellationException) {
                                throw e
                            } catch (_: Throwable) {
                                // the client reset its direction: it ended all the same
                            }
                        }
                    if (clientEnded == null) runCatching { stream.stopSending(Http3ErrorCode.NO_ERROR) }
                } catch (e: CancellationException) {
                    runCatching { stream.stopSending(Http3ErrorCode.REQUEST_CANCELLED) }
                    runCatching { stream.reset(Http3ErrorCode.REQUEST_CANCELLED) }
                    throw e
                } finally {
                    stream.input.cancel()
                }
            }
        }
    }
}

/**
 * [stream]'s output as the session's frame guard ends it: an orderly end ([flushAndClose]) once the client has reset its
 * direction is an abort instead, STOP_SENDING and RESET_STREAM with H3_REQUEST_CANCELLED (RFC 9220 section 3: "RST
 * exceptions are represented with a stream error ... of type H3_REQUEST_CANCELLED"; whatever the reset's code), never a FIN.
 * The reset is the transport's record ([receiveResetByPeer]), which comes before the session sees its input fail, so a
 * writer that ends in order because of it always finds it here. Taking an H3_NO_ERROR reset for an abort is safe only
 * because this server sends no STOP_SENDING (H3_NO_ERROR) on the stream before its own FIN: the request body's cancel
 * (ServerRequestStream's BodyReadChannel onCancel) would send one if the stream's input were cancelled early.
 */
@OptIn(io.ktor.utils.io.InternalAPI::class)
private class AbortOnPeerReset(
    private val stream: Http3Stream,
) : ByteWriteChannel by stream.output {
    override suspend fun flushAndClose() {
        if (stream.receiveResetByPeer) {
            runCatching { stream.stopSending(Http3ErrorCode.REQUEST_CANCELLED) }
            runCatching { stream.reset(Http3ErrorCode.REQUEST_CANCELLED) }
            return
        }
        stream.output.flushAndClose()
    }
}
