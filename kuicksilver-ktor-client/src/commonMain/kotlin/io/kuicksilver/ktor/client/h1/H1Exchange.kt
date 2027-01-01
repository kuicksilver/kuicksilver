// Copyright 2014-2026 JetBrains s.r.o and contributors. Use of this source code is governed by the Apache 2.0 license.
// Modifications Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
// Vendored from Ktor 3.6.0 ktor-client-cio utils.kt (internal there), adapted: keep-alive release hook, no Unix sockets,
// WebSocket extension and RSV checks, the request's priority field.
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client.h1

import io.ktor.client.call.UnsupportedContentTypeException
import io.ktor.client.plugins.websocket.WEBSOCKETS_KEY
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.client.request.ResponseAdapterAttributeKey
import io.ktor.http.HeadersImpl
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.HttpStatusCode
import io.ktor.http.Url
import io.ktor.http.cio.ParserException
import io.ktor.http.cio.RequestResponseBuilder
import io.ktor.http.cio.encodeChunked
import io.ktor.http.content.OutgoingContent
import io.ktor.http.isSecure
import io.ktor.util.AttributeKey
import io.ktor.util.date.GMTDate
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.ClosedReadChannelException
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writePacket
import io.ktor.websocket.RawWebSocket
import io.kuicksilver.http3.message.PriorityField
import io.kuicksilver.io.keptCause
import io.kuicksilver.ktor.client.HeldTransportEnd
import io.kuicksilver.ktor.client.SERVER_WIDE
import io.kuicksilver.ktor.client.WEBSOCKET_CLOSE_WAIT_MILLIS
import io.kuicksilver.ktor.client.WebSocketLifetime
import io.kuicksilver.ktor.client.bodyLengthMismatch
import io.kuicksilver.ktor.client.checkWebSocketUpgrade
import io.kuicksilver.ktor.client.declaredContentLength
import io.kuicksilver.ktor.client.explicitSocketTimeoutMillis
import io.kuicksilver.ktor.client.h3.H3Pool.Companion.isReplayable
import io.kuicksilver.ktor.client.h3.H3Pool.Companion.unwrap
import io.kuicksilver.ktor.client.h3.KeptRequestBody
import io.kuicksilver.ktor.client.h3.KeptRequestBodyKey
import io.kuicksilver.ktor.client.mergeRequestFields
import io.kuicksilver.ktor.client.omitsContentLength
import io.kuicksilver.ktor.client.priority
import io.kuicksilver.ktor.client.requestTarget
import io.kuicksilver.ktor.client.requireSendable
import io.kuicksilver.ktor.client.sentContent
import io.kuicksilver.ktor.client.webSocketAfterHandshake
import io.kuicksilver.ktor.client.wireAuthority
import io.kuicksilver.ktor.client.wireHostWithPort
import io.kuicksilver.ktor.client.withSocketTimeout
import io.kuicksilver.ktor.network.DEFAULT_WEBSOCKET_MAX_MESSAGE_SIZE
import io.kuicksilver.ktor.network.WebSocketPongs
import io.kuicksilver.ktor.network.connectionOptions
import io.kuicksilver.ktor.network.copyToKeepingCause
import io.kuicksilver.ktor.network.guardWebSocketInput
import io.kuicksilver.ktor.network.guardWebSocketOutput
import io.kuicksilver.ktor.network.http1.CONTENT_LENGTH_TOO_LARGE
import io.kuicksilver.ktor.network.http1.PeerTruncation
import io.kuicksilver.ktor.network.http1.contentLengthOf
import io.kuicksilver.ktor.network.http1.decodeChunkedBody
import io.kuicksilver.ktor.network.http1.transferCodingsOf
import io.kuicksilver.tls.completedWithin
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield
import kotlinx.io.readByteArray
import kotlin.coroutines.CoroutineContext
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Request line and headers (absolute-form through an HTTP proxy, RFC 9112 section 3.2.2). Proxy-Authorization applies
 * only to the proxy that asked for it (RFC 9110 section 11.7.2): it goes out only in the absolute form ([overProxy]); to
 * the origin, directly or inside a [tunneled] connection (HTTP CONNECT, where it went on the CONNECT ([startTunnel]), or
 * SOCKS5), it is dropped, so the origin never receives the proxy's credentials. Inside a tunnel Proxy-Connection is dropped too.
 * In the absolute form [proxyAuthorization] (the configured credentials) is sent unless the request has its own. A
 * WebSocket handshake goes out with [webSocketKey] as its one `Sec-WebSocket-Key`, in place of the key of Ktor's
 * request body ([io.kuicksilver.ktor.client.newWebSocketKey]). The [last] request on its connection says so (RFC 9112 section
 * 9.6: "A client that sends a "close" connection option MUST NOT send further requests on that connection"), once, next to the
 * application's own options; one that asks for an upgrade does not, the connection is then the new protocol's.
 */
@OptIn(InternalAPI::class)
internal suspend fun writeHeaders(
    request: HttpRequestData,
    output: ByteWriteChannel,
    overProxy: Boolean,
    tunneled: Boolean = false,
    proxyAuthorization: String? = null,
    webSocketKey: String? = null,
    last: Boolean = false,
) {
    requireSendable(request)
    val builder = RequestResponseBuilder()
    val method = request.method
    val url = request.url
    val headers = request.headers
    val body = request.body
    val contentBody = request.sentContent()

    val contentLength = framingLength(request)
    val hasContent = contentBody !is OutgoingContent.NoContent
    val transferEncoding = if (hasContent) chunkedTransferEncoding(request) else null

    try {
        // The authority without userinfo (RFC 9110 section 4.2.4: a sender MUST NOT generate it in a target URI), the
        // port only when not the scheme's default (RFC 9112 section 3.2); the same value for Host and the absolute-form.
        // an IPv6 zone is this host's own and is never sent (wireHost)
        val authority = url.wireAuthority()
        // Absolute-form (RFC 9112 section 3.2.2) is scheme "://" authority path-abempty ["?" query], never Url.toString(),
        // which carries the userinfo and the fragment (no fragment in a request-target, RFC 9110 section 7.1).
        // A server-wide OPTIONS is "*", and to a proxy the URI with an empty path (section 3.2.4).
        val target = url.requestTarget(method)
        val urlString = if (overProxy) "${url.protocol.name}://$authority${if (target == SERVER_WIDE) "" else target}" else target

        builder.requestLine(method, urlString, HttpProtocolVersion.HTTP_1_1.toString())
        // always the target's authority (section 3.2, MUST), never a Host field of the application's: HTTP/2 and HTTP/3
        // send the same value as `:authority` and no `host`, so the request names one host whatever protocol carries it
        builder.headerLine(HttpHeaders.Host, authority)

        // never Content-Length with Transfer-Encoding (RFC 9112 section 6.2)
        if (contentLength != null && transferEncoding == null) {
            if (!omitsContentLength(request)) builder.headerLine(HttpHeaders.ContentLength, contentLength)
        }

        val ownPriority = request.priority // HttpRequestBuilder.priority replaces a raw field: one signal
        if (overProxy && proxyAuthorization != null && headers[HttpHeaders.ProxyAuthorization] == null) {
            builder.headerLine(HttpHeaders.ProxyAuthorization, proxyAuthorization)
        }
        // RFC 9110 section 10.1.4: "A sender of TE MUST also send a "TE" connection option within the Connection header
        // field": the Connection line is written after the fields, with the option added when a TE field went out
        var connection: String? = null
        var sendsTe = false
        mergeRequestFields(request) { key, value ->
            // the engine's own lines (above and below), whatever case the application spelled the name in (RFC 9110
            // section 5.1): one line each, and never Content-Length next to Transfer-Encoding (RFC 9112 section 6.2)
            if (key.equals(HttpHeaders.ContentLength, true)) return@mergeRequestFields
            if (key.equals(HttpHeaders.TransferEncoding, true)) return@mergeRequestFields // the framing below
            if (key.equals(HttpHeaders.Host, true)) return@mergeRequestFields // the line above
            if (ownPriority != null && key.equals("Priority", true)) return@mergeRequestFields
            // Proxy-Authorization goes only on a hop to a proxy (the CONNECT, or this absolute-form request), never on one to
            // the origin, directly or inside a tunnel (RFC 9110 section 11.7.2), as HTTP/2 and HTTP/3 drop it (HOP_BY_HOP)
            if (!overProxy && key.equals(HttpHeaders.ProxyAuthorization, true)) return@mergeRequestFields
            if (tunneled && key.equals("Proxy-Connection", true)) return@mergeRequestFields
            if (webSocketKey != null && key.equals(HttpHeaders.SecWebSocketKey, true)) return@mergeRequestFields
            if (key.equals(HttpHeaders.Connection, true)) {
                connection = connection?.let { "$it, $value" } ?: value
                return@mergeRequestFields
            }
            if (key.equals(HttpHeaders.Expect, true)) {
                sentExpectation(request, value)?.let { builder.headerLine(HttpHeaders.Expect, it) }
                return@mergeRequestFields
            }
            if (key.equals(HttpHeaders.TE, true)) sendsTe = true
            builder.headerLine(key, value)
        }
        val named = connectionOptions(listOfNotNull(connection))
        val added =
            listOfNotNull(
                "TE".takeIf { sendsTe && "te" !in named },
                "close".takeIf { last && "close" !in named && "upgrade" !in named },
            )
        val options = if (added.isEmpty()) connection else (listOfNotNull(connection?.ifBlank { null }) + added).joinToString()
        options?.let { builder.headerLine(HttpHeaders.Connection, it) }
        webSocketKey?.let { builder.headerLine(HttpHeaders.SecWebSocketKey, it) }

        ownPriority?.let { p -> PriorityField.format(p)?.let { builder.headerLine("Priority", it) } }

        transferEncoding?.let { builder.headerLine(HttpHeaders.TransferEncoding, it) }

        builder.emptyLine()
        output.writePacket(builder.build())
        output.flush()
    } finally {
        builder.release()
    }
}

/**
 * Whether the request goes out with a 100-continue expectation: only with content, which then waits for the server's
 * answer, and not on the request sent again after a 417 to it. That expectation alone: "The only expectation defined by
 * this specification is "100-continue"" (RFC 9110 section 10.1.1, in any case), so for another one the content does not
 * wait and a 417 is the call's answer. The content's length is the one the head carries ([framingLength]), so a body
 * [prepareFirstContact] read and found empty expects nothing.
 */
internal fun expectsContinue(request: HttpRequestData): Boolean =
    request.headers.getAll(HttpHeaders.Expect)?.any { line -> expectationsOf(line).any(::isContinue) } == true &&
        !request.attributes.contains(ExpectationFailedKey) &&
        framingLength(request)?.toLongOrNull() != 0L

/**
 * The Expect value [value] of [request] as it goes out, over every protocol: as given, but without its 100-continue member
 * when the request does not expect that ([expectsContinue]; RFC 9110 section 10.1.1: "A client MUST NOT generate a
 * 100-continue expectation in a request that does not include content"). Null when nothing is left of it. Any other
 * expectation is a condition the application set and always goes out.
 */
internal fun sentExpectation(
    request: HttpRequestData,
    value: String,
): String? {
    if (expectsContinue(request)) return value
    val all = expectationsOf(value)
    val kept = all.filterNot(::isContinue)
    return if (kept.size == all.size) value else kept.joinToString(", ").ifEmpty { null }
}

private fun isContinue(expectation: String): Boolean = expectation.equals("100-continue", ignoreCase = true)

/**
 * The members of an Expect value: `#expectation`, `expectation = token [ "=" ( token / quoted-string ) parameters ]` (RFC
 * 9110 section 10.1.1), so a comma inside a quoted string separates nothing.
 */
private fun expectationsOf(value: String): List<String> {
    val out = ArrayList<String>()
    val member = StringBuilder()
    var quoted = false
    var escaped = false
    for (c in "$value,") {
        if (c == ',' && !quoted) {
            member.trim(' ', '\t').let { if (it.isNotEmpty()) out += it.toString() }
            member.clear()
            continue
        }
        if (c == '"' && !escaped) quoted = !quoted
        escaped = quoted && c == '\\' && !escaped
        member.append(c)
    }
    if (member.isNotEmpty()) out += member.toString().removeSuffix(",") // a quoted string that never ends
    return out
}

/** Set on a request answered with 417 to its `Expect: 100-continue`: it is sent again without that expectation. */
internal val ExpectationFailedKey = io.ktor.util.AttributeKey<Unit>("kuicksilver.ExpectationFailed")

/**
 * How long a request with `Expect: 100-continue` waits for the server to answer before it sends its body anyway (RFC 9110
 * section 10.1.1): 1 s, as Ktor's CIO engine and curl.
 */
internal val CONTINUE_TIMEOUT = 1.seconds

/**
 * The request body; the connection's output stays open for the next request (keep-alive). A streamed one is read through
 * [source] ([io.kuicksilver.ktor.client.RequestBodySource]).
 */
internal suspend fun writeBody(
    request: HttpRequestData,
    output: ByteWriteChannel,
    callContext: CoroutineContext,
    source: (ByteReadChannel) -> ByteReadChannel = { it },
) {
    val body = request.sentContent()
    if (body is OutgoingContent.NoContent) return
    // defence in depth: KuicksilverEngine.route refuses such a body before any connection
    if (body is OutgoingContent.ProtocolUpgrade) throw UnsupportedContentTypeException(body)
    request.firstContactBody()?.let {
        output.writeInPieces(it)
        return
    }

    if (chunkedTransferEncoding(request) == null) {
        // the Content-Length sent is the body's length (RFC 9112 section 6.2; section 6.3: the recipient reads that many
        // octets as the body): a body that gives fewer bytes leaves the server waiting for the rest or reading the next
        // request's bytes as them, one that gives more puts its excess where the next request goes. Neither is sent as
        // complete: the request fails (an IllegalStateException, never retried) and the connection is closed
        val declared = framingLength(request)?.toLongOrNull()
        val written = processOutgoingContent(body, output, declared, request.attributes.getOrNull(KeptRequestBodyKey), source)
        output.flush()
        if (declared != null && written < declared) throw bodyLengthMismatch(longer = false, declared)
        return
    }
    val encoder = encodeChunked(output, callContext)
    try {
        processOutgoingContent(body, encoder.channel, kept = request.attributes.getOrNull(KeptRequestBodyKey), read = source)
    } catch (e: Throwable) {
        // a body that failed is not complete: closing the encoder's channel would send the last chunk, and the server
        // would take the cut body for the whole; failed, the encoder ends the connection's output with the failure instead.
        // Kept (keptCause): the call's own cancellation, a JobCancellationException, is dropped by ktor-io outside the
        // coroutines debug mode, and the encoder then took the cancelled body for a complete one and sent the last chunk
        encoder.channel.cancel(keptCause(e))
        // and the connection's output itself, now: the encoder is a child of the call's job, which ends with this failure
        // right after, and an encoder cancelled before it read the failure ended the output with the job's own
        // JobCancellationException, which ktor-io drops outside the debug mode (a clean end). A cancel moves no buffer of
        // the encoder's writes; its later end of the output is then a no-op
        output.cancel(keptCause(e))
        throw e
    }
    encoder.channel.flushAndClose()
    encoder.job.join()
    output.flush()
}

/**
 * The most bytes of a request body of unknown length that are buffered to frame it by Content-Length for a server not
 * known to handle HTTP/1.1 (RFC 9112 section 6.1, [prepareFirstContact]).
 */
internal const val FIRST_CONTACT_BODY_LIMIT: Int = 1 shl 20

/** A request body buffered by [prepareFirstContact]; it holds only while the request still carries [content]. */
internal class FirstContactBody(
    val content: OutgoingContent,
    val bytes: ByteArray,
)

internal val FirstContactBodyKey: AttributeKey<FirstContactBody> = AttributeKey("kuicksilver.FirstContactBody")

/** Test hook: runs once [prepareFirstContact] read the body to its end, still inside its deadline. */
@kotlin.concurrent.Volatile
internal var firstContactBufferedForTest: (suspend () -> Unit)? = null

/** The body [prepareFirstContact] buffered for this request, or null. */
internal fun HttpRequestData.firstContactBody(): ByteArray? =
    attributes
        .getOrNull(FirstContactBodyKey)
        ?.takeIf {
            it.content === body
        }?.bytes

/**
 * RFC 9112 section 6.1: "A client MUST NOT send a request containing Transfer-Encoding unless it knows the server will
 * handle HTTP/1.1 requests (or later minor revisions); such knowledge might be in the form of specific user configuration
 * or by remembering the version of a prior received response." Called for a route not known to handle HTTP/1.1 after the
 * probe ([H1Pool]'s `probeVersion`) was answered with another version (an HTTP/1.0 server): a request that would go out
 * chunked because its body has no length is buffered (at most [FIRST_CONTACT_BODY_LIMIT] bytes) and goes out with
 * Content-Length instead. A longer body, or a transfer coding the application applied itself, cannot be framed without
 * Transfer-Encoding: IllegalStateException, before anything of the request is sent. The same for a body that does not end
 * within [withinMillis] (the connect timeout, or the request timeout when that is shorter): a slow body, or a duplex one
 * that waits for the response before it ends, cannot be framed by Content-Length, as nothing is sent before it ended; it
 * fails then instead of holding the request until the request timeout, or for ever without one.
 */
internal suspend fun prepareFirstContact(
    request: HttpRequestData,
    withinMillis: Long,
) {
    val body = request.sentContent()
    if (body is OutgoingContent.NoContent || body is OutgoingContent.ProtocolUpgrade) return // no body to frame
    val te = chunkedTransferEncoding(request) ?: return
    val server = "${request.url.protocol.name}://${request.url.host}:${request.url.port}"
    val codings = transferCodingsOf(listOf(te))
    if (codings == null || codings.any { !it.name.equals("chunked", ignoreCase = true) }) {
        throw IllegalStateException(
            "the request applies the transfer coding $te, but $server is not known to handle HTTP/1.1 yet " +
                "(no HTTP/1.1 response on this route, no ALPN http/1.1): " +
                "RFC 9112 section 6.1 forbids Transfer-Encoding then; send a request without it first",
        )
    }
    // boxed: null is a body over the bound, a missing box the deadline; completedWithin: a body read to its end as the
    // deadline fires is kept (it was consumed, and a streamed body cannot be read again)
    val buffered =
        completedWithin(withinMillis.coerceAtLeast(1).milliseconds) {
            listOf(bufferBody(body, FIRST_CONTACT_BODY_LIMIT, request.attributes.getOrNull(KeptRequestBodyKey))).also {
                firstContactBufferedForTest?.invoke()
            }
        } ?: throw IllegalStateException(
            "the request body has no length and did not end within $withinMillis ms, but $server answered as an " +
                "HTTP/1.0 server (no HTTP/1.1 response on this route, no ALPN http/1.1): RFC 9112 section 6.1 forbids " +
                "chunked framing then, and a body framed by Content-Length is sent only once it ended (a body that " +
                "waits for the response cannot be); give the body a length, or send a request without a body first",
        )
    val bytes =
        buffered.single() ?: throw IllegalStateException(
            "the request body has no length and is longer than $FIRST_CONTACT_BODY_LIMIT bytes, but " +
                "$server is not known to handle HTTP/1.1 yet " +
                "(no HTTP/1.1 response on this route, no ALPN http/1.1): RFC 9112 section 6.1 forbids chunked framing then; " +
                "give the body a length, or send a request without a body first",
        )
    request.attributes.put(FirstContactBodyKey, FirstContactBody(request.body, bytes))
}

/** Whether [request] would go out with Transfer-Encoding: it has content that its Content-Length does not frame. */
internal fun needsTransferEncoding(request: HttpRequestData): Boolean {
    val body = request.sentContent()
    if (body is OutgoingContent.NoContent || body is OutgoingContent.ProtocolUpgrade) return false
    return chunkedTransferEncoding(request) != null
}

/**
 * [body]'s bytes, or null when it has more than [limit]. A failing body fails with its own exception; one that throws a
 * CancellationException of its own (a `withTimeout` in its `writeTo`) fails with IllegalStateException, so the caller
 * does not take it for the call's own cancellation.
 */
private suspend fun bufferBody(
    body: OutgoingContent,
    limit: Int,
    kept: KeptRequestBody? = null,
): ByteArray? =
    coroutineScope {
        val channel = ByteChannel()
        var failure: Throwable? = null // set before [channel] is cancelled, so the reader sees it once that wakes it
        val writer =
            launch {
                try {
                    processOutgoingContent(body, channel, kept = kept)
                    channel.flushAndClose()
                } catch (e: Throwable) {
                    // the reader waits on [channel]: it ends with the failure, whoever failed or cancelled (the body, or
                    // the call, whose cancellation the reader sees for itself)
                    val f = if (e is kotlinx.coroutines.CancellationException) bodyCancelled(e) else e
                    failure = f
                    channel.cancel(f)
                    if (e is kotlinx.coroutines.CancellationException) throw e
                }
            }
        val bytes =
            try {
                channel.readBuffer(limit + 1L).readByteArray()
            } catch (e: Throwable) {
                ensureActive() // the call's own cancellation (or the caller's deadline) goes on as it is
                throw failure ?: if (e is kotlinx.coroutines.CancellationException) bodyCancelled(e) else e
            }
        failure?.let {
            writer.cancel()
            throw it
        }
        if (bytes.size > limit) {
            channel.cancel(IllegalStateException("over the first-contact bound"))
            writer.cancel()
            null
        } else {
            writer.join()
            bytes
        }
    }

/** A request body that ended with a CancellationException of its own: a failure of the body, not of the call. */
private fun bodyCancelled(e: kotlinx.coroutines.CancellationException): IllegalStateException =
    IllegalStateException("the request body was cancelled while it was written: ${e.message}", e)

/**
 * Whether a response of this version shows that its server handles HTTP/1.1: HTTP/1.1 "or later minor revisions"
 * (RFC 9112 section 6.1), so an HTTP/1.2 one too. RFC 9110 section 2.5: "A recipient that receives a message with a
 * major version number that it implements and a minor version number higher than what it implements SHOULD process the
 * message as if it were in the highest minor version within that major version to which the recipient is conformant."
 * The status line already reads HTTP/1.x above 1 as HTTP/1.1 (`statusLineOf`); the rule is stated here as well.
 */
internal fun HttpProtocolVersion.handlesHttp11(): Boolean = name == "HTTP" && major == 1 && minor >= 1

/** The Content-Length a request goes out with when it is not chunked: the buffered body's, else [declaredContentLength]'s. */
internal fun framingLength(request: HttpRequestData): String? =
    request.firstContactBody()?.size?.toString() ?: declaredContentLength(request)

/**
 * Whether a byte follows in this channel. One that is open and comes back from its wait with nothing, as an application's own
 * may, is asked again: that is neither a byte nor the end.
 */
@OptIn(InternalAPI::class)
private suspend fun ByteReadChannel.hasMore(): Boolean {
    while (awaitContent()) {
        if (!readBuffer.exhausted()) return true
        if (isClosedForRead) return false
        yield() // whoever gives the content may need this thread
    }
    return false
}

/**
 * Writes [body] to [channel]; returns the bytes written. With a [limit] (the Content-Length sent), at most [limit] bytes
 * are written, and a body that has more fails without writing the excess; one with fewer returns what it had.
 */
private suspend fun processOutgoingContent(
    body: OutgoingContent,
    channel: ByteWriteChannel,
    limit: Long? = null,
    // the application's channel a 421 over HTTP/3 kept for the repeat: taken instead of opening the content again
    kept: KeptRequestBody? = null,
    // what a streamed body's channel is read through
    read: (ByteReadChannel) -> ByteReadChannel = { it },
): Long {
    /** Copies [source], up to [limit]: fails when [source] has bytes past it. */
    suspend fun copy(source: ByteReadChannel): Long {
        // kept (copyToKeepingCause): ktor's copyTo failed [channel] with a call's cancellation that ktor-io drops outside the
        // coroutines debug mode, and the chunked encoder took the cut body for a complete one and sent the last chunk
        if (limit == null) return source.copyToKeepingCause(channel)
        val copied = source.copyToKeepingCause(channel, limit)
        if (copied == limit && source.hasMore()) {
            // the rest is never read: a producer waiting for room in [source] ends with the failure instead of waiting for ever
            val e = bodyLengthMismatch(longer = true, limit)
            runCatching { source.cancel(e) }.exceptionOrNull()?.let { if (it !== e) e.addSuppressed(it) } // the application's channel
            throw e
        }
        return copied
    }
    return when (body) {
        is OutgoingContent.ByteArrayContent -> {
            val bytes = body.bytes()
            if (limit != null && bytes.size.toLong() != limit) throw bodyLengthMismatch(bytes.size > limit, limit)
            channel.writeInPieces(bytes)
            bytes.size.toLong()
        }

        is OutgoingContent.ReadChannelContent -> {
            // the copy ends on a source that failed as on one that ended: only a clean end is the body's end
            val source = read(kept?.take() ?: body.readFrom())
            val n = copy(source)
            source.closedCause?.let { throw it }
            n
        }

        // writeTo may close the channel it gets: give it its own, the connection's output stays open for keep-alive
        is OutgoingContent.WriteChannelContent -> {
            coroutineScope {
                val own = ByteChannel()
                launch {
                    try {
                        body.writeTo(own)
                    } catch (e: Throwable) {
                        // kept (keptCause): a writer cancelled with the call ends [own] failed, not cleanly, so the cut
                        // body fails here and is never sent as complete (RFC 9112 section 8)
                        own.cancel(keptCause(e))
                        throw e
                    } finally {
                        own.flushAndClose()
                    }
                }
                val source = read(own)
                val n = copy(source) // one longer than its Content-Length fails, which cancels its writer
                source.closedCause?.let { throw it }
                n
            }
        }

        is OutgoingContent.ContentWrapper -> {
            processOutgoingContent(body.delegate(), channel, limit, kept, read)
        }

        is OutgoingContent.ProtocolUpgrade, is OutgoingContent.NoContent -> {
            error("unreachable code")
        }
    }
}

/**
 * Writes and flushes [bytes] a piece at a time, as a streamed body goes out: each flush waits for room, so the connection
 * never holds a second copy of a large body, and each says that the request moves (the socket timeout measures inactivity).
 */
private suspend fun ByteWriteChannel.writeInPieces(bytes: ByteArray) {
    var at = 0
    while (at < bytes.size) {
        val end = minOf(at + BODY_PIECE, bytes.size)
        writeFully(bytes, at, end)
        flush()
        at = end
    }
}

private const val BODY_PIECE = 65_536

/** No request body is being sent, or all of it went out: a concurrent one still under way or failed is not out. */
@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
private fun Deferred<Boolean>?.isOut(): Boolean = this == null || (isCompleted && !isCancelled && getCompleted())

/** After a response whose connection may persist when [reusable]: reused, or closed after a request body still under way. */
private fun afterResponse(
    reusable: Boolean,
    requestBodySent: Deferred<Boolean>?,
): AfterResponse =
    when {
        !reusable -> AfterResponse.Close
        requestBodySent.isOut() -> AfterResponse.Reuse
        !requestBodySent!!.isCompleted -> AfterResponse.CloseAfterUpload
        else -> AfterResponse.Close // the request body failed: its connection is closed already
    }

/** What happens to the connection after a response. */
internal enum class AfterResponse {
    Reuse,

    /** closed at once, which also ends a request body still being sent (RFC 9112 section 9.5) */
    Close,

    /**
     * a reusable response whose request body is still being sent: not reused, and closed once that body ends (sent,
     * failed, or cancelled with the call), so the upload is not cut off
     */
    CloseAfterUpload,

    /** an upgraded connection lives as long as the call */
    HandOver,
}

/**
 * The largest response head (status line, header section and their line ends) the client reads: 64 KiB, the default
 * `maxFieldSectionSize` our HTTP/3 client advertises (`Http3Settings`), so both protocols take the same headers, and the
 * server's limit for request heads. Above it the request fails with a [ParserException] and the connection is closed.
 */
internal const val MAX_RESPONSE_HEAD_BYTES: Int = 65_536

/**
 * The most field lines a response head may have, the lines of an obs-fold included: 2,048, as many as the 64 KiB field
 * section of HTTP/2 and HTTP/3 can hold, where every field counts for 32 bytes more than its name and value (RFC 9113
 * section 6.5.2, RFC 9114 section 4.2.2). Above it the request fails with a [ParserException] and the connection is closed.
 */
internal const val MAX_RESPONSE_FIELD_LINES: Int = MAX_RESPONSE_HEAD_BYTES / 32

/**
 * The interim (1xx) heads skipped before one final response may add up to this many bytes; beyond it the request fails
 * with a [ParserException] and the connection is closed. A client MUST be able to parse any number of 1xx responses
 * (RFC 9110 section 15.2), so the bound is on bytes, not on their count; without one a server streaming 103 Early Hints
 * holds the request (and the socket timeout, which measures inactivity, never fires). Each head keeps its own
 * [MAX_RESPONSE_HEAD_BYTES] limit, the final one included.
 */
internal const val MAX_INTERIM_HEAD_BYTES: Int = 65_536

/**
 * Counts the bytes of the interim heads before one final response against [MAX_INTERIM_HEAD_BYTES]; [what] names the
 * final response in the failure.
 */
internal class InterimHeads(
    private val what: String,
) {
    private var bytes = 0L

    /** One more interim head of [size] bytes was skipped; [ParserException] once they are more than the bound. */
    fun skipped(size: Int) {
        bytes += size
        if (bytes > MAX_INTERIM_HEAD_BYTES) {
            throw ParserException("More than $MAX_INTERIM_HEAD_BYTES bytes of interim (1xx) responses before $what")
        }
    }
}

/**
 * Parses the response head (interim 1xx heads other than 101 are skipped, any number of them up to
 * [MAX_INTERIM_HEAD_BYTES] in all) and starts the body reader. [onBodyDone] runs when the body was read to its end (reuse allowed) or failed; WebSocket upgrades hand
 * the connection to the session (never reused). With [head], the connection's input under [input], every head is limited
 * to its size limit ([MAX_RESPONSE_HEAD_BYTES] for a pooled connection): a larger one fails with [ParserException],
 * which is not an IOException, so a pooled connection is not retried. With [continueBody] (a request with
 * `Expect: 100-continue` whose body waits) a 100 Continue sends the body, or the end of the wait for one
 * ([ContinueWait]); a final response before it is the answer, the
 * body is never sent and the connection, which promised one, is closed after the response.
 *
 * [requestBodySent] is the request body sent while the response is read (a streamed or a large one), completed with whether all of
 * it went out; null when there is none. A reusable connection is given back ([AfterResponse.Reuse]) before the response's
 * body ends, so the application that sees that end, and sends its next request at once, finds it idle; only when that
 * request body is already out. One still being sent when a reusable response ends makes it
 * [AfterResponse.CloseAfterUpload] at once: the response never waits for the upload (a duplex application closes it after
 * reading the response, a server that answered early may have stopped reading), and the caller closes the connection once
 * the upload ends. A response after which the connection does not persist ([AfterResponse.Close]: `Connection: close`,
 * HTTP/1.0, a close-delimited or failed body) closes it at once, the upload with it (RFC 9112 section 9.5: the client
 * SHOULD immediately cease transmitting and close).
 */
@OptIn(InternalAPI::class)
internal suspend fun readResponse(
    requestTime: GMTDate,
    request: HttpRequestData,
    input: ByteReadChannel,
    output: ByteWriteChannel,
    callContext: CoroutineContext,
    head: HeadLimitedInput? = null,
    continueBody: (suspend () -> Unit)? = null,
    requestBodySent: () -> Deferred<Boolean>? = { null },
    webSocketKey: String? = null,
    webSocketMaxMessageSize: Long = DEFAULT_WEBSOCKET_MAX_MESSAGE_SIZE,
    webSocketCloseWaitMillis: Long = WEBSOCKET_CLOSE_WAIT_MILLIS,
    /**
     * Called at a WebSocket's hand-over: a wait until the bytes handed to [output] from then on have left the engine
     * (H1Connection.outputTakenFromNow), for the session's Close to count as written; null: [output]'s flush says it.
     */
    webSocketOutputTaken: (() -> (suspend (handed: Long) -> Unit))? = null,
    onHandOver: (H1WebSocketHandOver) -> Unit = {},
    // the socket timeout of the body for its Content-Type (HttpRequestData.bodySocketTimeoutMillis); HttpTimeout's alone by default
    bodySocketTimeoutMillis: (contentType: String?) -> Long? = { request.explicitSocketTimeoutMillis() },
    onBodyDone: (AfterResponse) -> Unit,
): HttpResponseData =
    withContext(callContext) {
        val interim = InterimHeads("the final response")
        val waiting = continueBody?.let { ContinueWait(input, CoroutineScope(callContext), it) }
        var response: ResponseHead
        try {
            while (true) {
                response = readLimitedHead(waiting ?: input, head)
                    ?: throw ClosedReadChannelException(
                        PeerTruncation("Failed to parse HTTP response: the server prematurely closed the connection"),
                    )
                // an interim 1xx (100 Continue, 103 Early Hints) is not the response: drop it and read the next head (RFC 9110 section 15.2)
                if (response.status / 100 != 1 || response.status == HttpStatusCode.SwitchingProtocols.value) break
                interim.skipped(response.size)
                if (response.status == HttpStatusCode.Continue.value) waiting?.continued()
            }
        } finally {
            waiting?.end()
        }

        val status = HttpStatusCode(response.status, response.reason)
        val version = response.version
        val fields = response.fields
        val framing = ResponseFraming.of(fields, http10 = version == HttpProtocolVersion.HTTP_1_0)
        // an empty Connection field, or one of only empty list elements, carries no option (RFC 9110 section 5.6.1.2)
        val responseOptions = connectionOptions(fields.valuesOf(HttpHeaders.Connection))
        // Transfer-Encoding overrides Content-Length (RFC 9112 section 6.3 item 3): the stale length is not shown to Ktor,
        // which would check the body against it
        val headers =
            HeadersImpl(
                fields.let {
                    if (framing.transferEncoding !=
                        null
                    ) {
                        it.filterKeys { k -> !k.equals(HttpHeaders.ContentLength, ignoreCase = true) }
                    } else {
                        it
                    }
                },
            )
        // a request that said `Connection: close` is the last one on the connection (RFC 9112 section 9.6); a response
        // with both Content-Length and Transfer-Encoding may be a smuggling or splitting attempt (section 6.3 item 3)
        val keepAlive =
            version.handlesHttp11() && "close" !in responseOptions &&
                "close" !in connectionOptions(request.headers.getAll(HttpHeaders.Connection).orEmpty()) &&
                !framing.lengthAndEncoding &&
                waiting?.unsent != true &&
                // a 417 the pool repeats (its body made again, H1Pool): the answer is dropped unread, so its connection
                // ends with it and the repeat takes a fresh one (one never sent closes by the unsent body above)
                !(status.value == 417 && expectsContinue(request) && request.body.isReplayable())

        if (status == HttpStatusCode.SwitchingProtocols) {
            // RFC 9110 section 15.2.2: a server switches only to a protocol the request's Upgrade asked for
            val key = webSocketKey ?: throw ParserException("A 101 (Switching Protocols) response to a request without an upgrade")
            // the server's answer is checked (RFC 6455 section 4.1) before the connection is handed over
            checkWebSocketUpgrade(key, headers)
            // the session runs under a job of its own: a call that ends with a cancellation right after the session's
            // Close was queued (Ktor's webSocketSession() always ends so) still writes that Close (WebSocketLifetime);
            // the extensions' state lives as long as the session
            val lifetime = WebSocketLifetime(request, callContext, webSocketCloseWaitMillis)
            // a refused answer (or anything else before the session exists) gives the lifetime up: nothing waits for it
            val session =
                try {
                    val handshake =
                        webSocketAfterHandshake(
                            request,
                            headers.getAll(HttpHeaders.SecWebSocketExtensions).orEmpty(),
                            headers.getAll(HttpHeaders.SecWebSocketProtocol).orEmpty(),
                            lifetime.context,
                        )
                    // the connection's end is the engine's, after the session (RFC 6455 section 7.1.1: the server closes
                    // the TCP connection first); the guard stops reading at the server's Close, the rest is read and
                    // dropped by that end
                    // the session's Close is written once it left the engine, not once the socket's channel took it
                    val held = HeldTransportEnd(output, lifetime, webSocketOutputTaken?.invoke())
                    val inputDone = kotlinx.coroutines.CompletableDeferred<Unit>()
                    val handOver = H1WebSocketHandOver(lifetime, held, inputDone)
                    onHandOver(handOver)
                    onBodyDone(AfterResponse.HandOver)
                    val wsConfig = request.attributes[WEBSOCKETS_KEY]
                    // the engine answers Pings itself (RFC 6455 section 5.5.2), after its own Close too, until the server's
                    val pongs = WebSocketPongs(lifetime.closeWait.milliseconds)
                    val guarded =
                        guardWebSocketInput(
                            input,
                            handshake.allowedRsv,
                            untilClose = true,
                            peerMasks = false,
                            context = lifetime.context,
                            inflate = handshake.inflate,
                            perMessageDeflate = handshake.perMessageDeflate,
                            maxMessageSize = webSocketMaxMessageSize,
                            checkText = handshake.checkText,
                            onEnd = { inputDone.complete(Unit) },
                            pongs = pongs,
                        )
                    // Ktor writes unmasked frames; the guard masks each with a key from the CSPRNG (RFC 6455 section 5.3)
                    val guard =
                        guardWebSocketOutput(
                            held,
                            masking = true,
                            handshake.checkText,
                            handshake.sentCompression,
                            pongs = pongs,
                            onFailure = lifetime::reportFailure,
                        )
                    handOver.guard = guard
                    lifetime.holdsOutput(guard, discardsUnread = false)
                    val raw =
                        RawWebSocket(
                            input = guarded,
                            output = guard,
                            masking = false,
                            coroutineContext = lifetime.context,
                            channelsConfig = wsConfig.channelsConfig,
                        )
                    lifetime.watch(raw)
                } catch (e: Throwable) {
                    lifetime.abandon(e)
                    throw e
                }
            return@withContext HttpResponseData(status, requestTime, headers, version, session, callContext)
        }

        val body =
            when {
                request.method == HttpMethod.Head || status == HttpStatusCode.NotModified || status == HttpStatusCode.NoContent -> {
                    val reusable = keepAlive && !framing.invalidLength && !framing.invalidEncoding
                    onBodyDone(afterResponse(reusable, requestBodySent()))
                    ByteReadChannel.Empty
                }

                // an invalid Content-Length: the framing is unknown, the response is discarded and the connection
                // closed (RFC 9112 section 6.3 item 5); not an IOException, so a pooled connection is not retried
                framing.invalidLength -> {
                    throw ParserException(
                        "Invalid or conflicting Content-Length in the response: " +
                            fields.valuesOf(HttpHeaders.ContentLength).joinToString(),
                    )
                }

                // a valid Content-Length of 10^18 bytes or more (RFC 9110 section 8.6): a limit of this client, not an
                // invalid length; refused the same way, the body is never read
                framing.transferEncoding == null && framing.contentLength == CONTENT_LENGTH_TOO_LARGE -> {
                    throw ParserException(
                        "The response's Content-Length is larger than this client reads (10^18 bytes or more): " +
                            fields.valuesOf(HttpHeaders.ContentLength).joinToString(),
                    )
                }

                // an invalid Transfer-Encoding: the framing is unknown, handled as an invalid Content-Length (RFC 9112
                // sections 6.1 and 6.3 items 4 and 5)
                framing.invalidEncoding -> {
                    throw ParserException(
                        "Invalid Transfer-Encoding in the response: " +
                            fields.valuesOf(HttpHeaders.TransferEncoding).joinToString(),
                    )
                }

                else -> {
                    val scope = CoroutineScope(callContext + CoroutineName("kuicksilver-h1-body-reader"))
                    // reusable only when the whole body went through and ended by its framing (length or chunks), not
                    // by connection close: a writer whose reader gave up (an abandoned body) can complete without an
                    // exception, and that connection still has the rest of the body on the wire. A body framed by
                    // Content-Length or by the close is settled before its channel closes (the parser closes it after
                    // onBodyDone): the application that sees the body's end, and sends its next request at once, finds
                    // the connection idle (or knows it gone). A chunked body's channel is closed by decodeChunkedBody
                    // itself, in its finally, just before onBodyDone runs: its reader may see the end first. Settled
                    // when the parser completed, the connection could be missing then and the next request opened
                    // another one. [settled] only once onBodyDone returned: one that threw is
                    // settled again, as Close
                    var settled = false
                    // not ktor's writer {}: it ends its channel with its job's own cancellation (a call cancelled before
                    // the parser ran, or after the body was read but before the writer's end), which ktor-io drops
                    // outside the coroutines debug mode, so the cut body read as complete (and a complete one lost
                    // what its reader had not taken yet). Every end with a cause is kept here (keptCause), and a body
                    // read to its framed end stays complete whatever happens to the call after
                    val channel = ByteChannel(autoFlush = true)
                    val parser =
                        scope.launch {
                            try {
                                framing.readBody(
                                    input.withSocketTimeout(request, bodySocketTimeoutMillis(headers[HttpHeaders.ContentType])),
                                    channel,
                                )
                                onBodyDone(afterResponse(keepAlive && framing.delimited, requestBodySent()))
                                settled = true
                            } catch (e: Throwable) {
                                // the body's failure is its reader's, not the call's (as in ktor's writer {}): a cut body,
                                // or the call cancelled while its body was read, fails the body with the kept cause
                                channel.cancel(keptCause(e))
                                return@launch
                            }
                            channel.flushAndClose()
                        }
                    parser.invokeOnCompletion { cause ->
                        // a parser cancelled before it ran never reached its catch: the body fails with the kept cause
                        if (cause != null) channel.cancel(keptCause(cause))
                        if (!settled) onBodyDone(AfterResponse.Close)
                    }
                    H1ResponseBody(channel)
                }
            }

        val responseBody: Any =
            request.attributes.getOrNull(ResponseAdapterAttributeKey)?.adapt(request, status, headers, body, request.body, callContext)
                ?: body
        return@withContext HttpResponseData(status, requestTime, headers, version, responseBody, callContext)
    }

/**
 * One response head from [input] ([readResponseHead]), within [head]'s size limit when there is one; null when the
 * connection ended before it.
 */
private suspend fun readLimitedHead(
    input: ByteReadChannel,
    head: HeadLimitedInput?,
): ResponseHead? {
    head?.startHead()
    val response =
        try {
            readResponseHead(input)
        } catch (e: Throwable) {
            // a head cut at the limit ends like a closed connection
            if (head?.exceeded == true) throw responseHeadTooLarge()
            throw e
        }
    if (head?.exceeded == true) throw responseHeadTooLarge()
    head?.endHead()
    return response
}

/**
 * [startTunnel] through [proxy]: an `https://` proxy's refusal of this client's credentials after this side's TLS 1.3
 * handshake completed (RFC 9846 section 4.5.1.3) comes while the CONNECT is under way, and is the proxy's TLS failure
 * ([lateProxyRefusal]).
 */
internal suspend fun startTunnelThrough(
    proxy: io.kuicksilver.ktor.client.ResolvedProxy,
    url: Url,
    userAgent: String?,
    proxyAuthorization: String?,
    output: ByteWriteChannel,
    input: ByteReadChannel,
    target: Pair<String, Int>?,
) {
    if (!proxy.tls) return startTunnel(url, userAgent, proxyAuthorization, output, input, target)
    try {
        startTunnel(url, userAgent, proxyAuthorization, output, input, target)
    } catch (e: Throwable) {
        throw lateProxyRefusal(proxy, e) ?: e
    }
}

/**
 * HTTP CONNECT through a proxy (RFC 9110 section 9.3.6), before TLS to the origin or a WebSocket. The proxy's response
 * head is limited as a response's ([readResponseHead], [ParserException] beyond); interim 1xx heads before it are skipped, at
 * most [MAX_INTERIM_HEAD_BYTES] in all; any final status but 2xx, 101 included, fails the tunnel with a ProxyException
 * carrying it (407: the proxy wants credentials; not retried). No `Proxy-Connection`: RFC 9112 appendix C.2.2,
 * "clients are encouraged not to send the Proxy-Connection header field in any requests".
 */
internal suspend fun startTunnel(
    url: Url,
    userAgent: String?,
    proxyAuthorization: String?,
    output: ByteWriteChannel,
    input: ByteReadChannel,
    // an HTTPS record endpoint's TargetName and port (RFC 9460 section 3.2); null: the URL's host and port
    target: Pair<String, Int>? = null,
) {
    val builder = RequestResponseBuilder()
    try {
        // without an IPv6 zone, this host's own (wireHost)
        val hostWithPort = target?.let { (h, p) -> "${io.kuicksilver.ktor.client.wireHost(h)}:$p" } ?: url.wireHostWithPort()
        builder.requestLine(HttpMethod("CONNECT"), hostWithPort, HttpProtocolVersion.HTTP_1_1.toString())
        builder.headerLine(HttpHeaders.Host, hostWithPort)
        userAgent?.let { builder.headerLine(HttpHeaders.UserAgent, it) }
        proxyAuthorization?.let { builder.headerLine(HttpHeaders.ProxyAuthorization, it) }
        builder.emptyLine()
        output.writePacket(builder.build())
        output.flush()

        // the proxy's heads within the response-head limit, each read up to its end: the bytes after the final one are
        // the tunnel's; interim 1xx heads before it are skipped as for a request (RFC 9110 section 15.2), 101 is final
        val interim = InterimHeads("the CONNECT response")
        var response: ResponseHead
        while (true) {
            response = readResponseHead(input)
                ?: throw ClosedReadChannelException(PeerTruncation("Failed to parse CONNECT response: unexpected EOF"))
            if (response.status / 100 != 1 || response.status == HttpStatusCode.SwitchingProtocols.value) break
            interim.skipped(response.size)
        }
        // a 2xx makes the connection a tunnel at the end of the head: Content-Length and Transfer-Encoding are ignored
        // (RFC 9110 section 9.3.6), the bytes that follow are the origin's
        if (response.status / 100 != 2) {
            @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
            throw io.kuicksilver.ktor.client.ProxyException(
                "the proxy refused the CONNECT to $hostWithPort: ${response.status}" +
                    if (response.status == 407) {
                        " (it wants credentials: proxies { credentials } or a Proxy-Authorization header)"
                    } else {
                        ""
                    },
                response.status,
            )
        }
    } finally {
        builder.release()
    }
}

/** All values of [name], comma-joined (RFC 9110 section 5.3), or null when absent. */

/**
 * How a response body ends (RFC 9112 section 6.3), for a response that has one: by the chunked coding when it is the final
 * transfer coding (item 4), by the connection's close for another transfer coding (item 4) or without any framing (item 8),
 * else by Content-Length (item 6). Content-Length is 1*DIGIT, and several values (repeated fields or a list) must be
 * identical (RFC 9110 section 8.6); anything else is [invalidLength] (item 5). A Transfer-Encoding that is not a list of
 * transfer codings, that applies `chunked` twice (RFC 9112 section 6.1) or gives the final `chunked` parameters is
 * [invalidEncoding]: the framing is unknown, as with an invalid length. OWS is only SP and HTAB (RFC 9110 section
 * 5.6.3): `Content-Length: 5<VT>` or `Transfer-Encoding: chunked<U+00A0>` is invalid, not 5 or `chunked`. In an
 * HTTP/1.0 response ([of] with `http10`) Transfer-Encoding makes the framing faulty, Content-Length included (RFC 9112
 * section 6.1 MUST): neither frames the body, which is read as it is until the close (item 8); HTTP/1.0 is not kept alive.
 */
internal class ResponseFraming private constructor(
    val transferEncoding: String?,
    val contentLength: Long,
    val invalidLength: Boolean,
    val invalidEncoding: Boolean,
    /** Content-Length and Transfer-Encoding together: framed by the coding, the connection is not reused (item 3). */
    val lengthAndEncoding: Boolean,
    private val chunked: Boolean,
) {
    /** Whether the body ends by its own framing, so the connection can carry the next response. */
    val delimited: Boolean get() = chunked || (transferEncoding == null && contentLength >= 0)

    /** Copies the body from [input] to [out]; a body that ends before its framing says is incomplete (RFC 9112 section 8). */
    suspend fun readBody(
        input: ByteReadChannel,
        out: ByteWriteChannel,
    ) {
        when {
            chunked -> {
                // as in the head: a bare LF ends a trailer line (RFC 9112 section 2.2 MAY; the client is the last
                // recipient, so no second parser can disagree), an obs-fold continues one (section 5.2: a user agent
                // MUST replace it with SP; the trailers are discarded)
                decodeChunkedBody(input, out, allowBareLf = true, acceptObsFold = true)
            }

            transferEncoding == null && contentLength >= 0 -> {
                // kept (copyToKeepingCause): a call cancelled inside ktor's copyTo ended [out] as if the body were complete
                val copied = input.copyToKeepingCause(out, contentLength)
                if (copied < contentLength) {
                    throw PeerTruncation("The connection closed after $copied of $contentLength body bytes")
                }
            }

            // the copy ends on a connection that failed (a reset) as on one that closed: only the close ends this body,
            // or a cut one would pass for the whole
            else -> {
                input.copyToKeepingCause(out)
                input.closedCause?.let { throw it }
            }
        }
    }

    companion object {
        fun of(
            headers: Map<String, List<String>>,
            http10: Boolean = false,
        ): ResponseFraming {
            val teValues = headers.valuesOf(HttpHeaders.TransferEncoding)
            val te = teValues.takeIf { it.isNotEmpty() }?.joinToString(",")
            if (http10 && te != null) {
                return ResponseFraming(te, -1L, invalidLength = false, invalidEncoding = false, lengthAndEncoding = false, chunked = false)
            }
            val codings = if (te == null) emptyList() else transferCodingsOf(teValues)
            val last = codings?.lastOrNull()
            val invalidEncoding =
                te != null &&
                    (codings == null || codings.count { it.name == "chunked" } > 1 || (last?.name == "chunked" && last.hasParameters))
            val values = headers.valuesOf(HttpHeaders.ContentLength)
            val length = if (values.isEmpty()) -1L else contentLengthOf(values)
            return ResponseFraming(
                transferEncoding = te,
                contentLength = length ?: -1L,
                invalidLength = te == null && length == null,
                invalidEncoding = invalidEncoding,
                lengthAndEncoding = te != null && values.isNotEmpty(),
                chunked = !invalidEncoding && last?.name == "chunked",
            )
        }
    }
}

/** The values of [name] in these fields, in order, whatever the spelling of the name. */
internal fun Map<String, List<String>>.valuesOf(name: String): List<String> =
    entries.filter { it.key.equals(name, ignoreCase = true) }.flatMap { it.value }

/**
 * The Transfer-Encoding a request with content goes out with, or null when its Content-Length frames it. The codings the
 * application set (the request's and the content's Transfer-Encoding) come first, and `chunked` is added as the final one
 * unless it already is: a sender that applies a coding other than chunked MUST apply chunked last (RFC 9112 section
 * 6.1). With any coding, or without a length, the body is chunk-encoded and Content-Length is not sent (section 6.2:
 * MUST NOT with Transfer-Encoding).
 */
internal fun chunkedTransferEncoding(request: HttpRequestData): String? {
    if (request.firstContactBody() != null) return null
    val body = request.sentContent()
    val codings =
        (request.headers.getAll(HttpHeaders.TransferEncoding).orEmpty() + body.headers.getAll(HttpHeaders.TransferEncoding).orEmpty())
            .filter { it.isNotBlank() }
    if (codings.isEmpty()) return if (framingLength(request) == null) "chunked" else null
    val value = codings.joinToString(", ")
    return if (transferCodingsOf(codings)?.lastOrNull()?.name == "chunked") value else "$value, chunked"
}

internal fun Url.isHttps(): Boolean = protocol.isSecure()

/**
 * What an HTTP/1.1 connection handed over to a WebSocket session needs for its end: the session's [lifetime], the
 * session's channel to the connection ([output], whose end the engine owns), and [inputDone], completed once the
 * session's frame guard stopped reading the connection (at the server's Close, or the end of the input).
 */
internal class H1WebSocketHandOver(
    val lifetime: WebSocketLifetime,
    val output: HeldTransportEnd,
    val inputDone: kotlinx.coroutines.Job,
) {
    /** The session's frame guard over [output] (its frame boundary), set once it is made. */
    @kotlin.concurrent.Volatile var guard: io.ktor.utils.io.ByteWriteChannel? = null
}
