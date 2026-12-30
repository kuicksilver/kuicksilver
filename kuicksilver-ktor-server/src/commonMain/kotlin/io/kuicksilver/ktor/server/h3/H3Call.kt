// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server.h3

import io.ktor.http.Headers
import io.ktor.http.HeadersBuilder
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.http.Parameters
import io.ktor.http.RequestConnectionPoint
import io.ktor.http.content.OutgoingContent
import io.ktor.http.parseQueryString
import io.ktor.http.withEmptyStringForValuelessKeys
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.application.Application
import io.ktor.server.application.PipelineCall
import io.ktor.server.engine.BaseApplicationCall
import io.ktor.server.engine.BaseApplicationRequest
import io.ktor.server.engine.BaseApplicationResponse
import io.ktor.server.http.content.HttpStatusCodeContent
import io.ktor.server.request.ApplicationReceivePipeline
import io.ktor.server.request.RequestCookies
import io.ktor.server.request.encodeParameters
import io.ktor.server.response.ResponseHeaders
import io.ktor.server.response.respond
import io.ktor.util.cio.use
import io.ktor.util.pipeline.PipelinePhase
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3ResponseWriter
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.http3.clientLeftFailure
import io.kuicksilver.http3.contentLengthFailure
import io.kuicksilver.http3.giveUp
import io.kuicksilver.ktor.network.DEFAULT_WEBSOCKET_MAX_MESSAGE_SIZE
import io.kuicksilver.ktor.network.checkSentField
import io.kuicksilver.ktor.server.ConnectUdpRequestKey
import io.kuicksilver.ktor.server.ConnectUdpUpgrade
import io.kuicksilver.ktor.server.EARLY_DATA_FIELD
import io.kuicksilver.ktor.server.PeerCertificatesKey
import io.kuicksilver.ktor.server.PluginEndResponse
import io.kuicksilver.ktor.server.ReceivedEarlyKey
import io.kuicksilver.ktor.server.RequestPriorityKey
import io.kuicksilver.ktor.server.WebTransportRequestKey
import io.kuicksilver.ktor.server.WebTransportUpgrade
import io.kuicksilver.ktor.server.checkSentFields
import io.kuicksilver.ktor.server.contentFailure
import io.kuicksilver.ktor.server.copyContentFrom
import io.kuicksilver.ktor.server.h1.httpDateNow
import io.kuicksilver.ktor.server.responseHasNoContent
import io.kuicksilver.ktor.server.settleContentLength
import io.kuicksilver.ktor.server.uriHost
import io.kuicksilver.ktor.server.writeInPieces
import io.kuicksilver.quic.ipLiteral
import io.kuicksilver.tls.Certificate
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.io.IOException
import kotlin.coroutines.CoroutineContext

/** One HTTP/3 request as a Ktor call: version "HTTP/3", the scheme from `:scheme` ("https" for a classic CONNECT), no Transfer-Encoding. */
internal class H3Call(
    application: Application,
    val h3: Http3ServerRequest,
    local: InetSocketAddress,
    peerCertificates: List<Certificate>,
    override val coroutineContext: CoroutineContext,
    engineDispatcher: CoroutineContext,
    userDispatcher: CoroutineContext,
    /** An Extended CONNECT for `websocket`: presented as Ktor's HTTP/1.1 upgrade request (RFC 9220). */
    webSocket: Boolean = false,
    /** A WebTransport CONNECT: a CONNECT call marked for `webTransport(path)` routes. */
    webTransport: Boolean = false,
    /** KuicksilverApplicationEngine.beforeH3UpgradeForTest. */
    beforeUpgradeForTest: (() -> Unit)? = null,
    /** The engine's `Alt-Svc` for a plain response, read as its head goes out (`clear` while HTTP/3 is withdrawn); null for none. */
    altSvc: () -> String? = { null },
    /** The engine's `webSockets { maxMessageSize }`, for an Extended CONNECT for `websocket`. */
    webSocketMaxMessageSize: Long = DEFAULT_WEBSOCKET_MAX_MESSAGE_SIZE,
    /** A CONNECT-UDP request (RFC 9298) on an engine with `connectUdp`: a CONNECT call marked for `connectUdp(proxy)` routes. */
    connectUdp: Boolean = false,
    /** The engine's stop request (KuicksilverApplicationEngine.stopping), for an Extended CONNECT for `websocket`. */
    stopping: kotlinx.coroutines.Deferred<io.kuicksilver.ktor.server.StopRequest>? = null,
    /** The engine's `http3 { idleTimeout }`: the longest wait for a byte of the request body; null for no bound. */
    bodyIdle: kotlin.time.Duration? = null,
    /**
     * Test hook (KuicksilverApplicationEngine.afterWebTransportFailureClosedForTest): runs once a WebTransport handler that
     * threw has had its session closed, before its exception goes on to Ktor and its log.
     */
    afterWebTransportFailureClosedForTest: (suspend () -> Unit)? = null,
) : BaseApplicationCall(application),
    CoroutineScope {
    override val request =
        H3Request(
            this,
            h3,
            local,
            if (webSocket) WebSocketOverH3.upgradeHeaders(h3) else toKtorHeaders(h3),
            if (webSocket) HttpMethod.Get else HttpMethod.parse(h3.method),
            // a CONNECT has no request body: its stream carries the tunnel, which has its own life
            if (webSocket || webTransport || connectUdp) null else bodyIdle,
        )
    override val response: H3Response =
        if (webTransport) {
            H3WebTransportResponse(this, h3, beforeUpgradeForTest, afterWebTransportFailureClosedForTest)
        } else if (connectUdp) {
            H3ConnectUdpResponse(this, h3)
        } else if (webSocket) {
            H3UpgradeResponse(
                this,
                h3,
                engineDispatcher,
                userDispatcher,
                beforeUpgradeForTest,
                webSocketMaxMessageSize,
                stopping,
            )
        } else {
            H3Response(this, h3, altSvc)
        }

    init {
        putResponseAttribute()
        if (webTransport) attributes.put(WebTransportRequestKey, h3)
        if (connectUdp) attributes.put(ConnectUdpRequestKey, h3)
        attributes.put(PeerCertificatesKey, peerCertificates)
        attributes.put(RequestPriorityKey, h3.priority)
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        if (h3.headers.neverIndexed.isNotEmpty()) {
            attributes.put(
                io.kuicksilver.ktor.server.NeverIndexedReceivedKey,
                h3.headers.neverIndexed,
            )
        }
        // in 0-RTT here, or forwarded from early data by a gateway (RFC 8470 section 5.1)
        val gatewayMarked = h3.headers[EARLY_DATA_FIELD.lowercase()] != null
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        if (h3.receivedEarly || gatewayMarked) attributes.put(ReceivedEarlyKey, true)
        if (!webSocket && !webTransport && !connectUdp) answerExpectation()
    }

    /**
     * RFC 9110 section 10.1.1: `Expect: 100-continue` gets its interim 100 as the call starts (Http3Listener sends it, as on
     * HTTP/1.1 and HTTP/2), never twice. Another expectation is answered 417 when the application reads.
     */
    private fun answerExpectation() {
        val expect = request.headers[HttpHeaders.Expect]?.lowercase() ?: return
        if (expect == "100-continue") return
        val phase = PipelinePhase("H3ExpectedHeaderPhase")
        request.pipeline.insertPhaseBefore(ApplicationReceivePipeline.Before, phase)
        var sent = false
        request.pipeline.intercept(phase) {
            if (sent || response.isCommitted) return@intercept
            sent = true
            this@H3Call.respond(HttpStatusCode.ExpectationFailed)
        }
    }

    companion object {
        /**
         * HTTP/3 fields as Ktor headers; `:authority` becomes `Host` (HTTP/1.1 routing and `host()` matchers rely on it)
         * without the userinfo a scheme other than http and https may carry: Host is `uri-host [ ":" port ]` (RFC 9110
         * section 7.2).
         */
        fun toKtorHeaders(r: Http3ServerRequest): Headers =
            io.kuicksilver.ktor.server
                .requestHeaders(r.headers.fields, r.authority)
                .build()
    }
}

internal class H3Request(
    call: PipelineCall,
    private val h3: Http3ServerRequest,
    local: InetSocketAddress,
    override var engineHeaders: Headers,
    method: HttpMethod,
    /** The longest wait for a byte of the body (the engine's `http3 { idleTimeout }`); null for no bound. */
    bodyIdle: kotlin.time.Duration? = null,
) : BaseApplicationRequest(call) {
    override val cookies: RequestCookies by lazy { RequestCookies(this) }

    /**
     * The request body, each wait for its content bounded as on HTTP/1.1 and HTTP/2: a client that stops sending fails the
     * read with `RequestBodyTimeout`, which the engine's call phase answers 408 when no response has started. The stream
     * stays for that answer; a complete response then stops the client's sending (H3_NO_ERROR, RFC 9114 section 4.1).
     */
    private val body: ByteReadChannel =
        if (bodyIdle == null) {
            h3.body
        } else {
            io.kuicksilver.ktor.server.h2
                .IdleBoundedBody(h3.body, bodyIdle)
        }
    override val engineReceiveChannel: ByteReadChannel get() = body
    override val rawQueryParameters: Parameters by lazy {
        val uri =
            h3.path ?: ""
        val q = uri.indexOf('?')
        if (q <
            0
        ) {
            Parameters.Empty
        } else {
            parseQueryString(uri, startIndex = q + 1, decode = false)
        }
    }

    @OptIn(io.ktor.utils.io.InternalAPI::class)
    override val queryParameters: Parameters by lazy {
        encodeParameters(rawQueryParameters).withEmptyStringForValuelessKeys()
    } // as the CIO request: `?auto` gives ""
    override val local: RequestConnectionPoint = H3ConnectionPoint(h3, local, method)
}

@OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
internal class H3ConnectionPoint(
    private val h3: Http3ServerRequest,
    private val localAddr: InetSocketAddress,
    override val method: HttpMethod,
) : RequestConnectionPoint {
    /** The request's `:scheme` (`http` too, RFC 9114 section 3.1.2); `https` for a classic CONNECT, which has none. */
    override val scheme: String get() = h3.scheme ?: "https"
    override val version: String get() = "HTTP/3"
    override val uri: String get() = h3.path ?: "/"

    @Deprecated("Use localHost or serverHost instead")
    override val host: String get() = serverHost

    @Deprecated("Use localPort or serverPort instead")
    override val port: Int get() = serverPort
    override val localPort: Int get() = localAddr.port
    override val serverPort: Int get() = h3.authority?.let(::authorityPort) ?: defaultPort(h3.scheme)
    override val localHost: String get() = localAddr.ipLiteral()

    // without an authority the connection's address, an IPv6 one in brackets as an authority writes it
    override val serverHost: String get() = h3.authority?.let(::authorityHost) ?: uriHost(localHost)

    override val localAddress: String get() = localAddr.ipLiteral()

    /** The client's address on the current path: it changes when the client migrates (RFC 9000 section 9). */
    override val remoteHost: String get() = h3.remoteAddress.ipLiteral() // the literal, not a reverse lookup per request
    override val remotePort: Int get() = h3.remoteAddress.port
    override val remoteAddress: String get() = h3.remoteAddress.ipLiteral()

    override fun toString(): String = "H3ConnectionPoint(uri=$uri, method=$method, remote=$remoteAddress:$remotePort)"
}

/** Connection-specific fields HTTP/3 forbids (RFC 9114 section 4.2) and `te`, a request-only field (RFC 9110 section 10.1.4): dropped from Ktor's response headers. */
private val HOP_BY_HOP = setOf("connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "te")

internal open class H3Response(
    call: PipelineCall,
    protected val h3: Http3ServerRequest,
    /** The engine's `Alt-Svc` value, read as the head goes out; null for none. */
    private val altSvc: () -> String? = { null },
) : BaseApplicationResponse(call),
    PluginEndResponse {
    protected var statusCode: HttpStatusCode = HttpStatusCode.OK
    protected val headersBuilder = HeadersBuilder()
    private var writer: Http3ResponseWriter? = null

    /**
     * The request stream was given an answer (a response head, an accepted CONNECT or a WebTransport session) or ends on its
     * own: when a call is over without one, the engine resets the stream (handleHttp3).
     */
    internal var answered: Boolean = false

    override var pluginsWait: Boolean = false

    override val headSent: Boolean get() = answered

    override fun commitUnsent(status: HttpStatusCode) = if (isCommitted) status(status) else commitHeaders(HttpStatusCodeContent(status))

    /** The engine's `allowNonAsciiFieldValues`, set as the call is made. */
    internal var allowNonAsciiFieldValues: Boolean = true

    override val headers =
        object : ResponseHeaders() {
            override fun engineAppendHeader(
                name: String,
                value: String,
            ) {
                checkSentField(name, value, allowNonAsciiFieldValues)
                headersBuilder.append(name, value)
            }

            override fun getEngineHeaderNames(): List<String> = headersBuilder.names().toList()

            override fun getEngineHeaderValues(name: String): List<String> = headersBuilder.getAll(name).orEmpty()
        }

    /**
     * The fields of the final response head, as HTTP/3 carries them. Every head the call sends is built here (a plain
     * response, the 200 that opens a WebSocket or a WebTransport session), so this is where it gets its `Date` when the
     * application set none: RFC 9110 section 6.6.1, "An origin server with a clock (as defined in Section 5.6.7) MUST
     * generate a Date header field in all 2xx (Successful), 3xx (Redirection), and 4xx (Client Error) responses" (MAY in a
     * 5xx; sent there too, as over HTTP/1.1 and HTTP/2).
     */
    protected fun h3Headers(): Http3Headers {
        if (!headersBuilder.contains(HttpHeaders.Date)) headersBuilder.append(HttpHeaders.Date, httpDateNow())
        return fieldsOf(headersBuilder)
    }

    private fun fieldsOf(headersBuilder: HeadersBuilder): Http3Headers =
        Http3Headers(
            buildList {
                for (name in headersBuilder.names()) {
                    val n = name.lowercase()
                    if (n in
                        HOP_BY_HOP
                    ) {
                        continue
                    }
                    for (v in headersBuilder.getAll(name)!!) add(n to v.trim { it == ' ' || it == '\t' })
                } // Ktor allows OWS around a value; HTTP/3 field values carry none (RFC 9110 section 5.5)
            },
        )

    private fun hasNoContent(): Boolean = responseHasNoContent(statusCode.value, call.request.local.method == HttpMethod.Head)

    /** What Ktor committed the response with. */
    private var committed: OutgoingContent? = null

    /** Sends the head, once. */
    private suspend fun start(): Http3ResponseWriter =
        writer ?: run {
            // an alternative is authoritative for its origin and may clear it (RFC 7838 section 2.2): the engine's `clear`
            // on every response that does not carry its own Alt-Svc, a 421 excepted, as on HTTP/1.1
            if (headersBuilder["Alt-Svc"] == null && statusCode.value != 421) altSvc()?.let { headersBuilder.append("Alt-Svc", it) }
            // one content-length at most, the content's; lines that disagree fail the call before the head goes out
            headersBuilder.settleContentLength(statusCode.value, call.request.local.method == HttpMethod.Head, committed)
            @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
            val marked = call.attributes.getOrNull(io.kuicksilver.ktor.server.NeverIndexKey).orEmpty()
            h3.respond(statusCode.value, h3Headers().let { if (marked.isEmpty()) it else it.withNeverIndexed(*marked.toTypedArray()) })
        }.also {
            writer = it
            answered = true
        }

    override suspend fun responseChannel(): ByteWriteChannel = start().output

    private var mismatchLogged = false

    /**
     * Content that does not match its length (RFC 9114 section 4.1.2) fails every kind of response here: whatever the write
     * or the wait it ended threw (a closed channel, the call's cancellation), the call fails with the reason, unless the
     * application's own exception came of it. Ktor logs an I/O failure at debug, as the client's doing; this one is the
     * application's, and gets a warning, one also for content in a wrapper, which comes through here twice. A response whose
     * writing or wait was cancelled (the handler's own timeout, the call's end) is cut at once, as over HTTP/2.
     */
    override suspend fun respondOutgoingContent(content: OutgoingContent) {
        content.checkSentFields(allowNonAsciiFieldValues)
        committed = content
        try {
            super.respondOutgoingContent(content)
        } catch (e: Throwable) {
            val mismatch = writer?.contentLengthFailure
            if (mismatch == null) {
                if (e is CancellationException) writer?.giveUp(e)
                // a write that met the client's leaving: the call was cancelled for it, and ends as cancelled
                val left = writer?.clientLeftFailure
                if (left != null && generateSequence(e) { it.cause }.any { it === left }) currentCoroutineContext().ensureActive()
                throw e
            }
            if (!mismatchLogged) {
                mismatchLogged = true
                call.application.environment.log
                    .warn("${call.request.local.uri}: HTTP/3 response: ${mismatch.message}")
            }
            throw if (e is IOException || e is CancellationException) mismatch else e
        }
    }

    override suspend fun respondFromBytes(bytes: ByteArray) {
        val w = start()
        if (!hasNoContent()) {
            try {
                w.output.writeInPieces(bytes)
            } catch (e: Throwable) {
                // the head is out, and the engine resets only a stream without an answer: the writer resets this one with
                // H3_REQUEST_CANCELLED (RFC 9114 section 4.1.1), as Ktor's `use` has it do for the other contents
                w.output.cancel(e)
                throw e
            }
        }
        w.finish()
    }

    /**
     * Ktor (from 3.6.2 on) comes here with other contents too, dropped for a status that has none (204, 205); where a CONNECT's
     * response turns that status into a 501, the length already said is the dropped content's, and none goes out.
     */
    override suspend fun respondNoContent(content: OutgoingContent.NoContent) {
        if (committed !is OutgoingContent.NoContent && !hasNoContent()) headersBuilder[HttpHeaders.ContentLength] = "0"
        start().finish()
    }

    /**
     * As on HTTP/1.1 and HTTP/2: the application's writer does not run for a response without content, and the call goes on
     * once the content has gone out, or fails with the reason it did not (Ktor only starts the close of the channel).
     */
    override suspend fun respondWriteChannelContent(content: OutgoingContent.WriteChannelContent) {
        if (hasNoContent()) return start().finish()
        super.respondWriteChannelContent(content)
        try {
            start().finish()
        } catch (e: CancellationException) {
            currentCoroutineContext().ensureActive() // the call's end, or the handler's own
            throw contentFailure(e) // the writer cancelled its channel and returned: a failed content, no end of this call
        }
    }

    /**
     * A channel that failed cuts the response short (the stream is reset, RFC 9114 section 4.1.1), never ends it with a FIN
     * ([copyContentFrom]). A response without content ([responseHasNoContent]) does not read the channel: it ends after its head.
     */
    override suspend fun respondFromChannel(readChannel: ByteReadChannel) {
        if (hasNoContent()) {
            readChannel.cancel(null)
            start().finish()
            return
        }
        val w = start()
        w.output.use { copyContentFrom(readChannel, headers[HttpHeaders.ContentLength]?.toLong()) }
        w.finish()
    }

    override suspend fun respondUpgrade(upgrade: OutgoingContent.ProtocolUpgrade) {
        // An HTTP/1.1 upgrade has no meaning in HTTP/3 (RFC 9114 section 4.5); WebSockets come through Extended CONNECT
        // instead. Through status(), so that the call reports the 501 that goes out
        status(HttpStatusCode.NotImplemented)
        headersBuilder.remove(HttpHeaders.ContentLength) // the application's, of content that does not follow
        start().finish()
    }

    override fun setStatus(statusCode: HttpStatusCode) {
        this.statusCode = statusCode
    }
}

/**
 * The host of an RFC 3986 authority as kuicksilver-http3 admits it (`[ userinfo "@" ] host [ ":" port ]`, RFC 9114 section
 * 4.3.1): an IP literal keeps its brackets, and userinfo (allowed for schemes other than http and https) is not part of it.
 */
internal fun authorityHost(authority: String): String {
    val a = authority.substringAfterLast('@')
    return if (a.startsWith("[")) a.substringBefore("]") + "]" else a.substringBefore(':')
}

/** An authority (see [authorityHost]) as a Host field value, `uri-host [ ":" port ]` (RFC 9110 section 7.2): without userinfo. */
internal fun hostField(authority: String): String = authority.substringAfterLast('@')

/** The port of an authority (see [authorityHost]), or null when it has none. */
internal fun authorityPort(authority: String): Int? {
    val a = authority.substringAfterLast('@')
    val hostEnd = if (a.startsWith("[")) a.indexOf(']') + 1 else a.indexOf(':').let { if (it < 0) a.length else it }
    return a.substring(hostEnd).removePrefix(":").toIntOrNull()
}

/**
 * The default port of [scheme] (RFC 9110 sections 4.2.1, 4.2.2): 80 for `http` in any case (RFC 3986 section 3.1), else
 * 443 (`https`, or none for a classic CONNECT).
 */
internal fun defaultPort(scheme: String?): Int = if (scheme.equals("http", ignoreCase = true)) 80 else 443

/** The response of a WebTransport call: the route's [WebTransportUpgrade] accepts the session and runs its handler. */
internal class H3WebTransportResponse(
    call: PipelineCall,
    h3: Http3ServerRequest,
    private val beforeUpgradeForTest: (() -> Unit)? = null,
    private val afterFailureClosedForTest: (suspend () -> Unit)? = null,
) : H3Response(call, h3) {
    override suspend fun respondUpgrade(upgrade: OutgoingContent.ProtocolUpgrade) {
        if (upgrade !is WebTransportUpgrade) return super.respondUpgrade(upgrade)
        beforeUpgradeForTest?.invoke()
        // answered once acceptWebTransport has answered (the session's 200, or its own 400): an exception before that
        // leaves the stream to the engine's reset. The call keeps reporting the upgrade's 101 for an accepted session (Ktor's
        // model of it, which RFC 9220 carries as a 2xx) and reports a 400 that went out instead
        upgrade.acceptAndRun(
            h3,
            Http3Headers(h3Headers().fields.filter { it.first != "content-length" }),
            onCreditStall = {
                call.application.environment.log
                    .warn(it)
            },
            afterFailureClosedForTest = afterFailureClosedForTest,
        ) { sent ->
            if (sent != 200) status(HttpStatusCode.fromValue(sent))
            answered = true
        }
    }

    /**
     * A 2xx that does not come from a `webTransport` route (another route on the path answered the CONNECT) would tell
     * the client a session exists that nobody accepted: it is answered 501 instead. Errors pass as they are. Mapped in
     * status(), not setStatus(), so that `call.response.status()` reports the 501 that goes out.
     */
    override fun status(value: HttpStatusCode) {
        super.status(if (value.value in 200..299) HttpStatusCode.NotImplemented else value)
    }
}

/** The response of a CONNECT-UDP call: the route's [ConnectUdpUpgrade] hands the request to its proxy. */
internal class H3ConnectUdpResponse(
    call: PipelineCall,
    h3: Http3ServerRequest,
) : H3Response(call, h3) {
    override suspend fun respondUpgrade(upgrade: OutgoingContent.ProtocolUpgrade) {
        if (upgrade !is ConnectUdpUpgrade) return super.respondUpgrade(upgrade)
        // answered once the proxy answered (the tunnel's 200, or its refusal): an exception before that leaves the stream to
        // the engine's reset. The call reports the upgrade's 101 for an open tunnel (Ktor's model of it, carried as a 2xx)
        // and the refusal's status otherwise
        upgrade.serve(h3) { sent ->
            if (sent != 200) status(HttpStatusCode.fromValue(sent))
            answered = true
        }
    }

    /**
     * A 2xx that does not come from a `connectUdp` route would tell the client a tunnel exists that nobody opened: it is
     * answered 501 instead (RFC 9220 section 3). Errors pass as they are; mapped in status(), as for WebTransport.
     */
    override fun status(value: HttpStatusCode) {
        super.status(if (value.value in 200..299) HttpStatusCode.NotImplemented else value)
    }
}
