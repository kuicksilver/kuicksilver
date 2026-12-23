// Copyright 2014-2021 JetBrains s.r.o and contributors. Use of this source code is governed by the Apache 2.0 license.
// Modifications Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
// Vendored from Ktor 3.6.0 ktor-server-cio CIOApplicationResponse.kt (internal there), adapted: Alt-Svc for HTTP/3 (RFC 7838),
// `Connection: close` once the server is stopping, WebSocket handshakes and frames checked (RFC 6455), no
// framing fields and no content where a response has none (RFC 9110 sections 8.6 and 9.3.2), 501 for a 2xx to CONNECT.
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server.h1

import io.ktor.http.HeadersBuilder
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.HttpStatusCode
import io.ktor.http.cio.RequestResponseBuilder
import io.ktor.http.cio.encodeChunked
import io.ktor.http.content.OutgoingContent
import io.ktor.server.engine.BaseApplicationResponse
import io.ktor.server.response.ResponseHeaders
import io.ktor.util.cio.use
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.ReaderJob
import io.ktor.utils.io.asByteWriteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.close
import io.ktor.utils.io.reader
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writePacket
import io.kuicksilver.http3.runtime.KeptCauseWriteChannel
import io.kuicksilver.io.keptCause
import io.kuicksilver.ktor.network.DEFAULT_WEBSOCKET_MAX_MESSAGE_SIZE
import io.kuicksilver.ktor.network.fieldListElements
import io.kuicksilver.ktor.network.isWebSocketFrameCut
import io.kuicksilver.ktor.server.ServerWebSocket
import io.kuicksilver.ktor.server.awaitWebSocketHeldEnd
import io.kuicksilver.ktor.server.checkWebSocketRsvConflicts
import io.kuicksilver.ktor.server.copyContentFrom
import io.kuicksilver.ktor.server.releaseHeldEndOnStop
import io.kuicksilver.ktor.server.startServerWebSocket
import io.kuicksilver.ktor.server.webSocketHandshakeRefusal
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import kotlinx.io.discardingSink
import kotlin.coroutines.CoroutineContext

internal class H1Response(
    call: H1Call,
    private val output: ByteWriteChannel,
    private val input: ByteReadChannel,
    private val engineDispatcher: CoroutineContext,
    private val userDispatcher: CoroutineContext,
    private val upgraded: CompletableDeferred<Boolean>?,
    /** The engine's `Alt-Svc` value, read as the head goes out (the HTTP/3 switch may change between responses); null for none. */
    private val altSvc: () -> String?,
    /** True once the connection ends after this response (the server is stopping): it then says `Connection: close`. */
    private val closing: () -> Boolean = { false },
    /**
     * Completed as the response head goes out with whether the connection ends after this response: the head says
     * `Connection: close` (RFC 9112 section 9.6), set by the application, by [closing], or because the close delimits
     * the body of a response of unknown length to an HTTP/1.0 request.
     */
    private val endsConnection: CompletableDeferred<Boolean>? = null,
    /** The engine's `webSockets { maxMessageSize }`: the largest WebSocket message a client may send (RFC 6455 section 10.4). */
    private val webSocketMaxMessageSize: Long = DEFAULT_WEBSOCKET_MAX_MESSAGE_SIZE,
    /** The engine's stop request: it ends a WebSocket's held end at once ([awaitWebSocketHeldEnd]). */
    private val stopping: Job? = null,
) : BaseApplicationResponse(call) {
    private var statusCode: HttpStatusCode = HttpStatusCode.OK
    private val headersBuilder = HeadersBuilder()

    private var chunkedChannel: ByteWriteChannel? = null

    private var chunkedJob: Job? = null

    override val headers =
        object : ResponseHeaders() {
            override fun engineAppendHeader(
                name: String,
                value: String,
            ) {
                headersBuilder.append(name, value)
            }

            override fun getEngineHeaderNames(): List<String> = headersBuilder.names().toList()

            override fun getEngineHeaderValues(name: String): List<String> = headersBuilder.getAll(name).orEmpty()
        }

    override suspend fun responseChannel(): ByteWriteChannel {
        sendResponseMessage(false)
        return preparedBodyChannel()
    }

    override suspend fun respondUpgrade(upgrade: OutgoingContent.ProtocolUpgrade) {
        // the protocol this 101 switches to, as its own Upgrade field names it (the content's headers are committed)
        val isWebSocket = switchesToWebSocket(headersBuilder.getAll(HttpHeaders.Upgrade).orEmpty())
        switching = true
        sendResponseMessage(contentReady = false)

        // a WebSocket's frames are checked against the extensions negotiated here (RFC 6455 section 5.2) and its limits;
        // the check ends with the upgrade. Its frames go out unmasked (section 5.1)
        val guard = Job()
        var webSocket: ServerWebSocket? = null
        // a WebSocket's guarded output: whether its last frame went out whole decides between a clean end and a reset
        var sessionOutput: ByteWriteChannel? = null
        var stopWatch: Job? = null
        // the session ended (its join returned), or never started (the 1011 refusal): the try did not fail. Otherwise the
        // output is cancelled, and only then may a cancellation of the held end be thrown from the finally
        var sessionEnded = false
        try {
            val upgradedInput =
                if (isWebSocket) {
                    val ws =
                        startServerWebSocket(
                            input,
                            call.request.headers,
                            headersBuilder,
                            call.attributes,
                            engineDispatcher + guard,
                            webSocketMaxMessageSize,
                            output,
                            call.application.environment.log,
                        ) ?: run {
                            sessionEnded = true // a Close with 1011 went out instead: the connection ends in order after it
                            return
                        }
                    webSocket = ws
                    ws.channel
                } else {
                    input
                }
            val upgradedOutput = webSocket?.output(output)?.also { sessionOutput = it } ?: output
            // a stop lets the end held for Pongs after the server's Close go at once, and ends a session still waiting for
            // the client's Close
            stopWatch = sessionOutput?.let { releaseHeldEndOnStop(it, stopping, engineDispatcher) { guard.cancel() } }
            val upgradedJob = upgrade.upgrade(upgradedInput, upgradedOutput, engineDispatcher, userDispatcher)
            upgradedJob.join()
            sessionEnded = true
        } finally {
            stopWatch?.cancel()
            // the transport end the frame guard held for Pongs after the server's Close is ended first, while the guard
            // still reads the client's Pings and Close (RFC 6455 section 5.5.2): a handler that returns right after its
            // Close (a raw session) leaves that to the engine; a stop of the server ends it at once, in order. A call
            // cancelled meanwhile ends that wait, not the cleanup below
            val heldEndCancelled =
                try {
                    awaitWebSocketHeldEnd(sessionOutput, stopping)
                    null
                } catch (e: CancellationException) {
                    e
                }
            try {
                if (sessionOutput?.isWebSocketFrameCut() == true) {
                    // a session whose writer ended inside a frame (the guard resets that already): never a FIN after the cut
                    // frame, which would end a truncated stream as if whole (RFC 6455 section 7.1.1); a failed response resets
                    // the connection
                    output.cancel(kotlinx.io.IOException("the WebSocket session ended inside a frame"))
                } else if (!sessionEnded || heldEndCancelled != null || !currentCoroutineContext().isActive) {
                    // an upgrade that failed (the try threw: an orderly end would present it as whole, and a flushAndClose
                    // that failed in turn would replace its failure), or cancelled while the session ran or its end was
                    // held (the isActive check: a cancellation that ended the session itself, not the wait above): its
                    // writer (a child of the upgrade's job, which the join above did not wait for) may still be inside a
                    // write of [output], and flushAndClose moves the channel's write buffer unsynchronized against it
                    // (ktor-io's flushWriteBuffer). A cancel touches neither buffer, and a session cut by a cancellation is
                    // not a stream that ended whole
                    val cancelled = heldEndCancelled != null || !currentCoroutineContext().isActive
                    val why = if (cancelled) "the call was cancelled while its upgraded session ran" else "the upgraded session failed"
                    output.cancel(kotlinx.io.IOException(why))
                } else {
                    output.flushAndClose()
                }
            } finally {
                // then the frame guard stops and the extension's state is freed, also when the output's end failed (the guard
                // inflates with a codec of its own, so that order is for clarity, not safety)
                guard.cancel()
                webSocket?.done()
                input.cancel()
            }
            // never in place of a failure the session's join was already propagating
            if (sessionEnded) {
                heldEndCancelled?.let { throw it }
                currentCoroutineContext().ensureActive()
            }
        }
    }

    override suspend fun respondFromBytes(bytes: ByteArray) {
        // bytes in hand that do not match the Content-Length the response declares: nothing of it goes out
        // ([refuseWrongLength]); a 2xx to CONNECT is replaced whole by the engine's 501, whatever it declared
        if (!hasNoContent() && !(call.request.local.method.value == "CONNECT" && statusCode.value in 200..299)) {
            declaredLength(bytes.size.toLong())
        }
        sendResponseMessage(contentReady = true)
        if (hasNoContent()) return output.flushAndClose()
        val channel = preparedBodyChannel()
        return withContext(Dispatchers.Unconfined) {
            channel.writeFully(bytes)
            channel.flushAndClose()
        }
    }

    override suspend fun respondNoContent(content: OutgoingContent.NoContent) {
        if (!contentDropped()) {
            // a coding frames content too, and there is not even a last chunk: the response is empty, and says so
            if (headersBuilder.contains(HttpHeaders.TransferEncoding)) {
                headersBuilder.remove(HttpHeaders.TransferEncoding)
                headersBuilder[HttpHeaders.ContentLength] = "0"
            }
            // as bytes in hand: a length other than 0 is not this content's, and nothing of it goes out ([refuseWrongLength])
            declaredLength(0)
        }
        sendResponseMessage(contentReady = true)
        output.flushAndClose()
    }

    override suspend fun respondOutgoingContent(content: OutgoingContent) {
        var sent = content
        // the protocols the 101 would switch to: the content's Upgrade field and any the application set on the response
        val switched =
            if (content is OutgoingContent.ProtocolUpgrade) {
                headersBuilder.getAll(HttpHeaders.Upgrade).orEmpty() + content.headers.getAll(HttpHeaders.Upgrade).orEmpty()
            } else {
                emptyList()
            }
        if (content is OutgoingContent.ProtocolUpgrade && upgraded != null) {
            // RFC 9110 section 7.8: a server that sends a 101 MUST send an Upgrade field naming the new protocol, and MUST
            // NOT switch to a protocol the client did not indicate in its request's Upgrade. An application upgrade that
            // breaks either is a server error: 500 instead of the switch, and the connection stays HTTP/1.1
            val problem =
                upgradeProblem(
                    call.request.headers
                        .getAll(HttpHeaders.Upgrade)
                        .orEmpty(),
                    switched,
                )
            if (problem != null) {
                call.application.environment.log
                    .error("Refusing an upgrade the request did not offer (RFC 9110 section 7.8): $problem; answering 500")
                sent = InvalidUpgradeContent
            }
        }
        if (sent is OutgoingContent.ProtocolUpgrade && switchesToWebSocket(switched)) {
            // before anything is committed, so the refusal can still be an ordinary error response: a handshake that is
            // not RFC 6455's gets 400 or 426 instead of the upgrade (section 4.2.1)
            val refusal = webSocketHandshakeRefusal(call.request.headers, http3 = false)
            if (refusal != null) {
                if (refusal.upgradeRequired) {
                    headersBuilder.append(HttpHeaders.Upgrade, "websocket")
                    headersBuilder.append(HttpHeaders.Connection, "Upgrade")
                }
                sent = refusal.content
            } else {
                checkWebSocketRsvConflicts(call.attributes)
            }
        }
        if (sent is OutgoingContent.ProtocolUpgrade) {
            upgraded?.complete(true) ?: throw IllegalStateException(
                "Unable to perform upgrade as it is not requested by the client: " +
                    "request should have Upgrade and Connection headers filled properly",
            )
        } else {
            upgraded?.complete(false)
        }

        try {
            super.respondOutgoingContent(sent)
        } catch (cause: Throwable) {
            if (sent !is OutgoingContent.ProtocolUpgrade) failResponse(cause)
            throw cause
        }
        chunkedChannel?.flushAndClose()
        chunkedJob?.join()
        // the response is whole: its channel ends here, not with the handler, which may work on after it (the pipeline then
        // leaves it alone when the client goes away). A no-op after an encoder that failed, which ended it with its failure
        if (bodyDiscarded || chunkedJob != null) output.flushAndClose()
    }

    /**
     * A response without content ([hasNoContent], or a 2xx to CONNECT that [refuseTunnel] will replace) goes out without
     * running the application's writer: what it writes would only go to a discarding sink. Ktor's AutoHeadResponse does
     * the same for HEAD.
     */
    override suspend fun respondWriteChannelContent(content: OutgoingContent.WriteChannelContent) {
        if (contentDropped()) {
            responseChannel()
            return
        }
        super.respondWriteChannelContent(content)
    }

    /**
     * As [respondWriteChannelContent]: the application's channel is not read for a response without content. A channel
     * that failed cuts the response short, never ends it with the last chunk (RFC 9112 section 7.1) or, delimited by the
     * close, with a FIN (section 8; [copyContentFrom]).
     */
    override suspend fun respondFromChannel(readChannel: ByteReadChannel) {
        if (contentDropped()) {
            responseChannel()
            return
        }
        responseChannel().use { copyContentFrom(readChannel, headers[HttpHeaders.ContentLength]?.toLong()) }
    }

    /** Whether the application's content of this response is dropped, decided before its head goes out. */
    private fun contentDropped(): Boolean = hasNoContent() || (call.request.local.method.value == "CONNECT" && statusCode.value in 200..299)

    override fun setStatus(statusCode: HttpStatusCode) {
        this.statusCode = statusCode
    }

    private suspend fun sendResponseMessage(contentReady: Boolean) {
        if (statusCode.value in 100..199 && !switching) replaceFinalInterim()
        if (call.request.local.method.value == "CONNECT" && statusCode.value in 200..299) refuseTunnel()
        // HTTP/3 on the same port is announced (or withdrawn with `clear`, RFC 7838 section 3) on every response that does not
        // carry its own Alt-Svc (RFC 7838)
        if (headersBuilder["Alt-Svc"] == null && statusCode.value != 421) altSvc()?.let { headersBuilder.append("Alt-Svc", it) }
        // the server is stopping and reads no further request here: say so (RFC 9112 section 9.6), as Go's Shutdown does
        if (closing() && statusCode != HttpStatusCode.SwitchingProtocols) announceClose()
        // a request that ends the connection: the server SHOULD send "close" in its final response (RFC 9112 section 9.6);
        // a CONNECT always ends it (RFC 9931 section 8: a refused one MUST; the engine refuses every one, see refuseTunnel)
        if (statusCode != HttpStatusCode.SwitchingProtocols &&
            !saysClose() &&
            (
                call.request.local.method.value == "CONNECT" ||
                    requestEndsConnection(
                        HttpProtocolVersion.parse(call.request.local.version),
                        call.request.headers
                            .getAll(HttpHeaders.Connection)
                            .orEmpty(),
                    )
            )
        ) {
            announceClose()
        }
        dropFramingFieldsOfAResponseWithoutContent()
        // RFC 9110 section 6.6.1: an origin server with a clock MUST send Date (2xx to 4xx; MAY in 5xx)
        if (statusCode.value >= 200 && !headersBuilder.contains(HttpHeaders.Date)) headersBuilder.append(HttpHeaders.Date, httpDateNow())
        if (HttpProtocolVersion.parse(call.request.local.version) == HttpProtocolVersion.HTTP_1_0 &&
            headersBuilder.contains(HttpHeaders.TransferEncoding)
        ) {
            // HTTP/1.0 request: a server MUST NOT send Transfer-Encoding (RFC 9112 section 6.1). A body of unknown length
            // (Ktor asked for chunked) goes out raw and the close delimits it (section 6.3 item 8), which `Connection:
            // close` announces (section 9.6), whatever the request's keep-alive; a response without content needs no close
            headersBuilder.remove(HttpHeaders.TransferEncoding)
            if (!hasNoContent()) announceClose()
        }
        // a sender MUST NOT send Content-Length in a message that contains Transfer-Encoding (RFC 9112 section 6.2): an
        // application's Content-Length on content Ktor frames with `chunked` goes, the coding frames the body
        if (headersBuilder.contains(HttpHeaders.TransferEncoding)) headersBuilder.remove(HttpHeaders.ContentLength)
        // a response with content says one length, on one line: lines that disagree fail it before its head goes out
        // ([declaredLength]), and lines that agree become one (RFC 9110 section 8.6: a sender does not repeat the field). A
        // response without content keeps its fields as the application set them (a HEAD response's length is the GET's)
        if (!hasNoContent()) {
            val length = declaredLength()
            if (length != null && headersBuilder.getAll(HttpHeaders.ContentLength).orEmpty().size > 1) {
                headersBuilder[HttpHeaders.ContentLength] = length.toString()
            }
        }
        // a server that sends the "close" option MUST initiate the close after this response and MUST NOT process any
        // further request on the connection (RFC 9112 section 9.6); a 101 hands the connection to the new protocol
        endsConnection?.complete(statusCode != HttpStatusCode.SwitchingProtocols && saysClose())
        val builder = RequestResponseBuilder()
        try {
            builder.responseLine("HTTP/1.1", statusCode.value, reasonPhrase(statusCode))
            for (name in headersBuilder.names()) {
                for (value in headersBuilder.getAll(name)!!) {
                    builder.headerLine(name, value)
                }
            }
            builder.emptyLine()
            output.writePacket(builder.build())
            headWritten = true
            if (tunnelRefused) output.writeFully(TUNNEL_NOT_SUPPORTED)

            if (!contentReady) {
                // no content follows: the head is all of the response
                val headOnly = !switching && (hasNoContent() || declaredLength() == 0L)
                if (headOnly) output.flushLastBytes() else output.flush()
            }
        } finally {
            builder.release()
        }
    }

    /** The response is the 101 of an upgrade ([respondUpgrade]), the one 1xx that ends the HTTP exchange. */
    private var switching = false

    /** The application's final 1xx was replaced by a 500 without content ([replaceFinalInterim]): its content is dropped. */
    private var interimReplaced = false

    /**
     * A 1xx is an interim response (RFC 9110 section 15.2): sent as the final one it leaves the client waiting for the
     * response that never comes, and the next response on the connection is taken for it. A 101 without an upgrade also
     * promises a protocol nobody speaks. The server error goes out as 500 without content and is logged, as over HTTP/2.
     */
    private fun replaceFinalInterim() {
        call.application.environment.log.warn(
            "HTTP/1.1: the application answered ${call.request.local.uri} with $statusCode as its final response; sent 500 instead",
        )
        status(HttpStatusCode.InternalServerError) // the call's status too: listeners and logs see what was sent
        headersBuilder.clear()
        headersBuilder.append(HttpHeaders.ContentLength, "0")
        interimReplaced = true
    }

    /** The application answered CONNECT with a 2xx, which [refuseTunnel] turned into a 501: its content is dropped. */
    private var tunnelRefused = false

    /**
     * A 2xx to CONNECT promises a tunnel (RFC 9110 section 9.3.6: "Any 2xx (Successful) response indicates that the
     * sender (and all inbound proxies) will switch to tunnel mode immediately after the response header section"), and
     * the engine cannot tunnel: the handler gets neither the connection nor the bytes behind the request, which the
     * pipeline reads and drops before it closes (RFC 9931 section 8). So the response becomes `501 Not Implemented` with
     * a short text instead of the application's fields and content, and the application log gets a warning (a CONNECT
     * ends its connection, so that is one per connection at most). Tunnels are a 0.3.0 feature.
     */
    private fun refuseTunnel() {
        call.application.environment.log.warn(
            "HTTP/1.1: the application answered CONNECT ${call.request.local.uri} with $statusCode; the engine cannot tunnel " +
                "and sends 501 Not Implemented instead",
        )
        tunnelRefused = true
        status(HttpStatusCode.NotImplemented) // the call's status too: listeners and logs see what was sent
        headersBuilder.clear()
        headersBuilder.append(HttpHeaders.ContentType, "text/plain; charset=utf-8")
        headersBuilder.append(HttpHeaders.ContentLength, TUNNEL_NOT_SUPPORTED.size.toString())
    }

    /**
     * A 1xx or 204 response has no content: a server MUST NOT send Content-Length
     * in it (RFC 9110 section 8.6) nor Transfer-Encoding (RFC 9112 section 6.1). A 304 has none either: no Transfer-Encoding, and Content-Length only
     * when it equals the length a 200 would have had (RFC 9110 section 8.6), which `Content-Length: 0` does not say for a
     * non-empty resource: Ktor adds it for every empty content (`respond(HttpStatusCode.NotModified)`), so it is dropped
     * (a 304 MAY omit it); another value is the application's and stays.
     */
    private fun dropFramingFieldsOfAResponseWithoutContent() {
        val status = statusCode.value
        if (status in 100..199 || status == 204) {
            headersBuilder.remove(HttpHeaders.ContentLength)
            headersBuilder.remove(HttpHeaders.TransferEncoding)
        } else if (status == 304) {
            headersBuilder.remove(HttpHeaders.TransferEncoding)
            if (headersBuilder.getAll(HttpHeaders.ContentLength) == listOf("0")) headersBuilder.remove(HttpHeaders.ContentLength)
        }
        if (hasNoContent()) headersBuilder.dropKtorsEmptyLengthNextToTheApplications()
    }

    /**
     * The reason phrase for [status]: its description when that is a reason-phrase, `*( HTAB / SP / VCHAR / obs-text )`
     * (RFC 9112 section 4; obs-text is what a character above U+007F becomes in UTF-8), else the registered reason of the
     * code, or none for an unregistered code. An application's description with CR LF would otherwise split the response
     * and start fields of its own; Netty refuses such a reason, Go's net/http never takes one from the handler.
     */
    private fun reasonPhrase(status: HttpStatusCode): String {
        val description = status.description
        if (description.all { it == '\t' || it.code in 0x20..0x7E || it.code >= 0x80 }) return description
        return HttpStatusCode.allStatusCodes.firstOrNull { it.value == status.value }?.description ?: ""
    }

    /**
     * Adds the `close` option to the response's Connection field, after the options the application listed: each names
     * a hop-by-hop field an intermediary must remove (RFC 9110 section 7.6.1), so they stay; `keep-alive`, which `close`
     * contradicts, goes. One field line results.
     */
    private fun announceClose() {
        if (saysClose()) return
        val options =
            headersBuilder
                .getAll(HttpHeaders.Connection)
                .orEmpty()
                .flatMap { it.split(',') }
                .map { it.trim(' ', '\t') }
                .filter { it.isNotEmpty() && !it.equals("keep-alive", ignoreCase = true) }
        headersBuilder[HttpHeaders.Connection] = (options + "close").joinToString(", ")
    }

    /** Whether a Connection field line of the response carries the `close` option (RFC 9110 section 7.6.1, any case). */
    private fun saysClose(): Boolean =
        headersBuilder.getAll(HttpHeaders.Connection).orEmpty().any { line ->
            line.split(',').any { it.trim(' ', '\t').equals("close", ignoreCase = true) }
        }

    /**
     * Whether this response has no content, whatever the application writes: the response to HEAD (RFC 9110 section
     * 9.3.2: the server MUST NOT send content), a 1xx, a 204 or a 304 (sections 15.2, 15.3.5, 15.4.5; RFC 9112 section
     * 6.3 item 1: such a response ends with its header section). Its fields stay as they are: a HEAD response keeps the
     * Content-Length or Transfer-Encoding a GET would have had (RFC 9110 sections 8.6 and 9.3.2). Also the 501 that
     * replaced a 2xx to CONNECT ([refuseTunnel]): the application's content is dropped, the engine writes its own; and the
     * 500 that replaced a final 1xx ([replaceFinalInterim]), which has none.
     */
    private fun hasNoContent(): Boolean {
        val status = statusCode.value
        return tunnelRefused || interimReplaced || call.request.local.method == HttpMethod.Head || status in 100..199 || status == 204 ||
            status == 304
    }

    /**
     * A response whose content failed with [cause] is cut short here, on the connection's channel for this response
     * ([output]), before the call returns. The chunk encoder fails [output] with the cause too, but only when it runs: it is
     * resumed through Dispatchers.Unconfined, and a failure that arose inside another unconfined resumption (a content
     * channel failed from a coroutine that runs on Dispatchers.Unconfined) queues it behind that one, on another thread.
     * Meanwhile the call ended (the engine's call phase handles the failure, the call returns normally) and the pipeline
     * closed [output] cleanly; the encoder's failure then came too late, the cut response passed for a whole one without its
     * last chunk, and the next pipelined response followed it on the same connection. A response without content
     * ([bodyDiscarded]) is complete on the wire: it ends as it is. Nothing is cut before the head was written ([headWritten]):
     * the call is then answered as any failed one (Ktor's `handleFailure`, a 500 where nothing was committed), and the
     * connection goes on.
     */
    private fun failResponse(cause: Throwable) {
        if (bodyDiscarded || !headWritten) return
        chunkedChannel?.close(keptCause(cause))
        output.close(keptCause(cause))
    }

    /**
     * The Content-Length this response declares for its content, or null when it declares none or frames its content with
     * Transfer-Encoding (the head then goes out without Content-Length, RFC 9112 section 6.2). A response whose
     * Content-Length lines do not say one length (two different values: the application's own next to the one Ktor adds
     * for content of a known size; or a value that is no number), or do not say [known] when the content's size is known
     * in hand, cannot go out as declared: [refuseWrongLength].
     */
    private fun declaredLength(known: Long? = null): Long? {
        if (headersBuilder.contains(HttpHeaders.TransferEncoding)) return null
        val lines = headersBuilder.getAll(HttpHeaders.ContentLength).orEmpty()
        if (lines.isEmpty()) return null
        val length =
            lines
                .first()
                .trim()
                .toLongOrNull()
                ?.takeIf { it >= 0 }
        if (length == null || lines.any { it.trim() != lines.first().trim() }) {
            refuseWrongLength(IllegalStateException("the response's Content-Length lines $lines do not say one length"))
        }
        if (known != null && known != length) {
            refuseWrongLength(
                if (known > length) {
                    BaseApplicationResponse.BodyLengthIsTooLong(length)
                } else {
                    BaseApplicationResponse.BodyLengthIsTooSmall(length, known)
                },
            )
        }
        return length
    }

    /**
     * Fails a response that would go out with a Content-Length its content does not have (RFC 9110 section 8.6: a sender
     * MUST NOT forward a message with a Content-Length known to be incorrect), before or after its head: [output] is
     * failed, so the connection ends with the responses before this one (a close when nothing of this one went out, a
     * reset after), never with this one taken for whole and the next response read in its place. Ktor has committed the
     * response by now, so no error response can take its place; the application sees [why].
     */
    private fun refuseWrongLength(why: Throwable): Nothing {
        output.close(why)
        throw why
    }

    /** Set once the response head is in [output]: from then on a failed response can only be cut short ([failResponse]). */
    private var headWritten = false

    /**
     * The body channel of a response without content (or with the engine's own, [tunnelRefused]) was handed out: its
     * writes are dropped, [output] closed at the end.
     */
    private var bodyDiscarded = false

    private fun preparedBodyChannel(): ByteWriteChannel {
        if (hasNoContent()) {
            // a keep-alive client would read what the application writes as the start of the next response
            bodyDiscarded = true
            return discardingSink().asByteWriteChannel()
        }
        val chunked = headers[HttpHeaders.TransferEncoding] == "chunked"
        // content delimited by its Content-Length is held to it; without one the close delimits it (RFC 9112 section 6.3)
        if (!chunked) return declaredLength()?.let { DeclaredLengthOutput(output, it) } ?: output

        val encoderJob = encodeChunkedResponse(output)
        val chunkedOutput = encoderJob.channel

        chunkedChannel = chunkedOutput
        chunkedJob = encoderJob.job

        // the encoder's channel is ktor-io's own: ended with a job's cancellation (Ktor's `use` under a cancelled call),
        // which ktor-io drops outside the coroutines debug mode, the encoder took the cut content for whole and wrote the
        // last chunk (RFC 9112 section 7.1). Kept, the encoder fails the response instead
        return KeptCauseWriteChannel(chunkedOutput)
    }
}

/**
 * Ktor's chunk encoder ([encodeChunked]) into [output]: content that ended whole ends the response, with its last chunk
 * ([CountedOutput.endsWithNextFlush]) and in the encoder's own coroutine; content that failed fails it.
 */
@OptIn(DelicateCoroutinesApi::class)
internal fun encodeChunkedResponse(output: ByteWriteChannel): ReaderJob =
    GlobalScope.reader(Dispatchers.Unconfined, autoFlush = false) {
        val content = EncodedContent(channel) { (output as? CountedOutput)?.endsWithNextFlush() }
        encodeChunked(output, content)
        if (content.endedWhole) output.flushAndClose()
    }

/**
 * [inner] as the chunk encoder reads it; [onEnd] runs once the encoder saw its clean end, before it writes the last chunk.
 * A failure is thrown where the encoder looks for the end: it asks only a [ByteChannel] itself for its cause, and would take
 * content that failed while it waited for room in the output for content that ended.
 */
@OptIn(InternalAPI::class)
private class EncodedContent(
    private val inner: ByteReadChannel,
    private val onEnd: () -> Unit,
) : ByteReadChannel by inner {
    var endedWhole = false
        private set

    override val isClosedForRead: Boolean
        get() {
            if (!inner.isClosedForRead) return false
            inner.closedCause?.let { throw it }
            if (!endedWhole) {
                endedWhole = true
                onEnd()
            }
            return true
        }
}

/** The content of the 501 that replaces a 2xx to CONNECT. */
private val TUNNEL_NOT_SUPPORTED = "This server does not support CONNECT tunnels.\n".encodeToByteArray()

/** Whether the protocols of the Upgrade field lines [upgrade] include `websocket` (RFC 6455 section 4.2.2), in any case. */
internal fun switchesToWebSocket(upgrade: List<String>): Boolean =
    fieldListElements(upgrade).any { it.equals("websocket", ignoreCase = true) }

/**
 * Why a 101 with the Upgrade field lines [switched] breaks RFC 9110 section 7.8 for a request that offered the Upgrade
 * field lines [offered], or null when it does not: it names no protocol (the server MUST send Upgrade), or names one the
 * client did not indicate (MUST NOT switch to it). Protocols compare case-insensitively (a SHOULD of section 7.8); a
 * switched `name` without a version matches an offered `name/version`, while a switched version must be the offered one.
 */
internal fun upgradeProblem(
    offered: List<String>,
    switched: List<String>,
): String? {
    val offers = fieldListElements(offered)
    val switches = fieldListElements(switched)
    if (switches.isEmpty()) return "the 101 has no Upgrade field naming the new protocol"
    for (protocol in switches) {
        val matches =
            offers.any { offer ->
                offer.equals(protocol, ignoreCase = true) ||
                    ('/' !in protocol && offer.substringBefore('/').equals(protocol, ignoreCase = true))
            }
        if (!matches) return "the 101 switches to a protocol the request's Upgrade did not offer"
    }
    return null
}

/** The 500 that replaces an application's upgrade the request did not offer ([upgradeProblem]). */
private val InvalidUpgradeContent: OutgoingContent =
    object : OutgoingContent.NoContent() {
        override val status: HttpStatusCode = HttpStatusCode.InternalServerError
    }
