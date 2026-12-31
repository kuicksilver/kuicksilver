// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.http.HttpProtocolVersion
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.ApplicationCall
import io.ktor.server.engine.handleFailure
import io.ktor.util.logging.Logger
import io.ktor.util.pipeline.execute
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.runtime.H2ServerConnection
import io.kuicksilver.http2.runtime.H2ServerStream
import io.kuicksilver.ktor.network.abort
import io.kuicksilver.ktor.network.bytesSent
import io.kuicksilver.ktor.network.guardWriteChannel
import io.kuicksilver.ktor.network.openDeliveringReadChannel
import io.kuicksilver.ktor.server.h1.failureAfterPipeline
import io.kuicksilver.ktor.server.h1.httpDateNow
import io.kuicksilver.ktor.server.h1.keptCallFailure
import io.kuicksilver.ktor.server.h2.H2AltSvc
import io.kuicksilver.ktor.server.h2.H2Call
import io.kuicksilver.ktor.server.h2.WebSocketOverH2
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.completedWithin
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/** How long a connection that ended in an error may go without sending anything while it closes, at most. */
internal val ERROR_CLOSE_STALL: Duration = 3.seconds

/** The engine's live HTTP/2 connections (for [KuicksilverServerProbe] and tests). */
internal class H2LiveSet {
    private val lock = Mutex()
    private val set = HashSet<H2ServerConnection>()

    /** How many there are (tests wait on it: a connection is added only after its runtime started). */
    val count = kotlinx.coroutines.flow.MutableStateFlow(0)

    suspend fun add(c: H2ServerConnection) =
        lock.withLock {
            set += c
            count.value = set.size
        }

    suspend fun remove(c: H2ServerConnection) =
        lock.withLock {
            set -= c
            count.value = set.size
        }

    suspend fun live(): List<H2ServerConnection> = lock.withLock { set.toList() }
}

/** [settings] with its field-block deadline bounded by the engine's request-head deadline [headerTimeout]. */
internal fun h2SettingsWithin(
    settings: Http2Settings,
    headerTimeout: Duration,
): Http2Settings {
    if (settings.maxHeaderBlockTime <= headerTimeout) return settings
    return settings.toBuilder().apply { maxHeaderBlockTime = headerTimeout }.build()
}

/**
 * Serves one TLS connection that negotiated ALPN `h2` (RFC 9113 section 3.2), or one cleartext connection of a plain
 * connector with h2c (section 3.3; [input] is then the socket's read channel, opened for the preface check or for a PROXY
 * protocol header, and [scheme] `http`), until it is over, then closes [sock] within
 * [sendTimeout] of no progress. Deadlines on the client: its connection preface by [prefaceWithin] (what is left of the
 * request-head deadline after the TLS handshake), each field block by `requestHeaderTimeout` (the core's
 * `maxHeaderBlockTime`), each wait for request content by [idle], each wait for window by [sendTimeout]; a connection
 * without requests for [idle] gets GOAWAY and closes. When the server stops ([draining]) the connection gets the two-step
 * GOAWAY (section 6.8): the requests it took finish, new ones are refused.
 */
internal suspend fun KuicksilverApplicationEngine.serveH2(
    sock: Socket,
    remote: InetSocketAddress?,
    proxy: ProxyHeader?,
    peer: List<Certificate>,
    authorityCheck: AuthorityCheck,
    altSvc: () -> String?,
    prefaceWithin: Duration,
    idle: Duration,
    headerTimeout: Duration,
    sendTimeout: Duration,
    draining: Job,
    input: io.ktor.utils.io.ByteReadChannel? = null,
    scheme: String = "https",
) {
    val local = sock.localAddress as? InetSocketAddress
    // RFC 7838 sections 3, 4: the field on every response, a frame per origin and value, sent again after half the `ma`
    val connAltSvc = H2AltSvc(altSvc, refreshMillis = configuration.http3.altSvcMaxAge.inWholeMilliseconds / 2)
    var conn: H2ServerConnection? = null
    try {
        coroutineScope {
            val reader = input ?: sock.openDeliveringReadChannel()
            // the whole client preface already in the input as the connection begins (one the h2c check looked at, or one
            // that came right behind the TLS handshake): it is the preface whatever the stop does, read by the core within
            // the request-head deadline (awaitPreface also takes the client's SETTINGS, which may still be on its way)
            val prefaceIn = reader.h2PrefaceAtOnce()
            val c =
                H2ServerConnection.start(
                    reader,
                    sock.openWriteChannel(),
                    h2SettingsWithin(h2Settings, headerTimeout),
                    this,
                    closeTransport = { sock.close() },
                    clock =
                        configuration.h2ClockForTest
                            ?: time
                                .markNow()
                                .let { m -> { m.elapsedNow().inWholeNanoseconds } },
                    ownResponseFields = { listOf("date" to httpDateNow()) }, // RFC 9110 section 6.6.1, on the 431
                    enableConnectProtocol = configuration.webSockets.overHttp2, // RFC 8441 section 3
                    // RFC 9113 section 9.2.1: "An endpoint MUST treat a TLS renegotiation as a connection error (Section 5.4.1) of
                    // type PROTOCOL_ERROR"; on a TLS 1.2 connection (versions = Tls12And13) the TLS layer refuses a client's
                    // renegotiation ClientHello and ends the input of an h2 connection at it
                    connectionErrorOf = {
                        if ((sock as? io.kuicksilver.ktor.network.TlsSocket)?.tls?.renegotiationAttempted == true) {
                            Http2ErrorCode.PROTOCOL_ERROR
                        } else {
                            null
                        }
                    },
                    sendBound = sendTimeout,
                )
            conn = c
            // the socket's close ends the output it carries only once the frame writer has ended: the writer closes the
            // transport itself (H2Runtime), and a close that came out of that order ends the output without the move
            sock.guardWriteChannel({ c.writer })
            h2Live.add(c)
            events.emit("connectionOpened") { connectionOpened(HttpProtocolVersion.HTTP_2_0, remote) }

            // each request the core takes is a call: a request's failure is its own (handleH2 catches it; the supervisor is
            // the second line); the loop ends with the connection
            fun serveRequests() =
                launch {
                    supervisorScope {
                        for (r in c.requests) {
                            launch { handleH2(r, local, remote, proxy, peer, authorityCheck, connAltSvc, idle, sendTimeout, scheme) }
                        }
                    }
                }
            // RFC 9113 section 3.4: the client preface, within the request-head deadline (as the first request head on HTTP/1.1)
            // a preface read as the deadline fires is the preface (withTimeoutOrNull drops what the wait returned when its
            // timeout lands after it, and the connection was ended with GOAWAY). A stopping server waits for no preface: one
            // still arriving when it starts draining is not waited for, else one slow or silent client held the stop for the
            // whole deadline; one the core has read, or one in the input when the connection began, is the preface
            val preface =
                completedWithin(prefaceWithin) {
                    configuration.h2BeforePrefaceRaceForTest?.invoke(c, draining)
                    coroutineScope {
                        val arrived =
                            async {
                                configuration.h2PrefaceAwaitForTest?.invoke()
                                runCatching { c.awaitPreface() }.isSuccess
                            }
                        try {
                            select {
                                arrived.onAwait { it }
                                draining.onJoin {
                                    // the stop won: a preface the core has read, or one that was in the input when the
                                    // connection began, is the preface all the same; its connection is served under the
                                    // graceful two-step GOAWAY (section 6.8) with the streams that came with it. Only a
                                    // connection without one ends below, with GOAWAY naming what the core took
                                    arrived.cancelAndJoin()
                                    (prefaceIn && runCatching { c.awaitPreface() }.isSuccess) || c.prefaceReadAtOnce()
                                }
                            }
                        } finally {
                            arrived.cancel()
                        }
                    }.also { configuration.h2PrefaceForTest?.invoke() }
                }
            if (preface != true) {
                // section 9.1: GOAWAY before the close, its last stream the last one the core took. The core reads on its
                // own, so a preface and requests that arrived as the stop won the wait (or as the deadline fired) may have
                // been taken: section 6.8, those up to the last stream named "might have been processed" and the client
                // will not repeat them, so they are served to their end; with nothing taken the last stream is 0 and the
                // client may repeat everything. Then the close: a client that does not even read the GOAWAY is cut off
                // after the send-stall deadline
                c.goAway(Http2ErrorCode.NO_ERROR)
                serveRequests()
                c.awaitEnded()
                if (withTimeoutOrNull(sendTimeout) { c.awaitClosed() } == null) {
                    c.abort(
                        IOException(
                            "no HTTP/2 connection preface within the request header timeout ($headerTimeout), or the server stopped",
                        ),
                    )
                    sock.abort()
                }
                return@coroutineScope
            }
            val watchers =
                listOf(
                    launch {
                        draining.join()
                        c.shutdown() // the server stops: two-step GOAWAY, the requests taken finish
                    },
                    launch {
                        // the TLS 1.2 session's keys near their last record (RFC 9325 section 4.4): the same GOAWAY (RFC 9113
                        // section 6.8), and the client goes on with a connection that has new keys
                        val tls = (sock as? io.kuicksilver.ktor.network.TlsSocket)?.tls ?: return@launch
                        tls.recordLimitNear.join()
                        c.shutdown()
                    },
                    launch { closeWhenIdle(c, sock, idle, sendTimeout) },
                    launch {
                        // the protocol is over (a flood limit, any connection error, the last stream after GOAWAY): what is
                        // left to write goes out for as long as the client takes it, and once it takes nothing for the
                        // send-stall deadline the socket is aborted, so a client that floods without reading our answers
                        // does not hold the connection until the idle timeout
                        c.awaitEnded()
                        if (!drainsWhileMoving(c, sock, sendTimeout)) {
                            c.abort(IOException("the client took none of the connection's last frames for $sendTimeout"))
                            sock.abort()
                        }
                    },
                )
            serveRequests()
            c.awaitClosed()
            watchers.forEach { it.cancel() }
        }
    } finally {
        conn?.let { c ->
            h2BytesRead.update { it + c.bytesReceived }
            // behind a PROXY protocol header the client it names is struck, not the proxy all its clients share
            if (c.endedByFloodDefence) strikeOffender(remote, proxy)
        }
        // closeWithin handles a cancelled caller itself (it aborts); the probe's set is left last and without cancellation,
        // so a forced stop neither skips the close nor leaves the entry behind
        // a connection that ended in an error (a flood limit, a protocol error) has only its GOAWAY left to deliver: a short
        // stall bound, since a client that keeps sending after it (a flood that does not stop) fills the buffers in front of
        // the socket, which then cannot finish closing by itself and would hold the descriptor for the whole send-stall time
        val stall =
            when {
                conn?.isClosed != true -> Duration.ZERO
                conn.endedInError -> minOf(sendTimeout, ERROR_CLOSE_STALL)
                else -> sendTimeout
            }
        closeWithin(sock, { sock.abort() }, stall)
        if (conn != null) events.emit("connectionClosed") { connectionClosed(HttpProtocolVersion.HTTP_2_0, remote) }
        conn?.let { withContext(NonCancellable) { h2Live.remove(it) } }
    }
}

/**
 * Waits until [c] wrote what it had left and closed; false once the socket took no byte for [stall] (the bytes the kernel
 * took, `bytesSent`, looked at every second, as [closeWithin] does; where they are not known, [stall] bounds the whole
 * wait).
 */
private suspend fun drainsWhileMoving(
    c: H2ServerConnection,
    sock: Socket,
    stall: Duration,
): Boolean {
    val poll = minOf(1.seconds, stall)
    var last = sock.bytesSent
    var quiet = Duration.ZERO
    while (withTimeoutOrNull(poll) { c.awaitClosed() } == null) {
        val now = sock.bytesSent
        if (now == null || now == last) {
            quiet += poll
            if (quiet >= stall) return false
        } else {
            last = now
            quiet = Duration.ZERO
        }
    }
    return true
}

/**
 * The address an HTTP/2 flood of a connection strikes: on a PROXY protocol connector ([proxy] not null) the client its header
 * names, and nobody when it names none (LOCAL, UNKNOWN, UNSPEC, AF_UNIX): the TCP peer there is the proxy, and a penalty on
 * it would refuse every client it carries. Elsewhere the TCP peer [peer].
 */
internal fun offenderToStrike(
    peer: ByteArray?,
    proxy: ProxyHeader?,
): ByteArray? = if (proxy != null) proxy.sourceIp else peer

/**
 * A connection from [remote] ended in a flood defence (we sent GOAWAY ENHANCE_YOUR_CALM for a flood limit): with
 * `http2 { repeatOffenderPenalty }`, one strike for its address ([offenderToStrike]: behind a PROXY protocol header the client it
 * names, or nobody). The
 * strike that starts a penalty is logged at debug level (many addresses may start one at once); the refusals that follow
 * are the warning, rate-limited per connector ([refusalLine], [io.kuicksilver.ktor.network.RateLimitedLog]).
 */
private suspend fun KuicksilverApplicationEngine.strikeOffender(
    remote: InetSocketAddress?,
    proxy: ProxyHeader?,
) {
    // counted after the strike is recorded: a test that waits for the count then sees the strike's effect at accept
    try {
        val offenders = h2Offenders ?: return // http2 { repeatOffenderPenalty } off (the default)
        // inside the try: whatever the address conversion throws, the flood end is still counted
        val client = offenderToStrike(remote?.let { peerAddressBytes(it) }, proxy)
        val struck = withContext(NonCancellable) { offenders.strike(client) }
        if (struck) {
            val who = client?.let { RepeatOffenders.describe(it) } ?: "an unknown address"
            log.debug(
                "HTTP/2: connections from $who keep ending in ENHANCE_YOUR_CALM (flood limits); " +
                    "refusing its connections for a while",
            )
        }
    } finally {
        h2FloodEnds.update { it + 1 }
    }
}

/**
 * GOAWAY for a connection without requests for [idle] (`tcp { idleTimeout }`); a request that arrives meanwhile
 * restarts the count. A connection that then cannot even write its GOAWAY within [sendTimeout] once its last request is
 * done (the client reads nothing) is aborted.
 */
private suspend fun closeWhenIdle(
    c: H2ServerConnection,
    sock: Socket,
    idle: Duration,
    sendTimeout: Duration,
) {
    while (true) {
        c.openRequests.first { it == 0 }
        // a monotonic count: a request that starts and ends within the wait restarts it too (openRequests alone would
        // conflate 0, 1, 0 into no change)
        val seen = c.requestsTaken.value
        if (withTimeoutOrNull(idle) { c.requestsTaken.first { it != seen } } == null && c.openRequests.value == 0) break
    }
    c.shutdown()
    // a request that crossed the first GOAWAY runs to its end on its own deadlines; then the close is bounded
    c.openRequests.first { it == 0 }
    if (withTimeoutOrNull(sendTimeout) { c.awaitClosed() } == null) sock.abort()
}

/**
 * One request stream as a Ktor call, after HTTP/3's handleHttp3: an Extended CONNECT for `websocket` (RFC 8441, with
 * `webSockets { overHttp2 }`) is a WebSocket upgrade for Ktor's routes, any other CONNECT is answered 501 (the engine has no
 * tunnels), a request a gateway forwarded from early data and not replayable 425 (RFC 8470 section 5.1). The handler is cancelled
 * when the stream fails under it (the client's RST_STREAM, the connection), and then nothing is sent on the stream (RFC
 * 9113 section 5.4.2: no RST_STREAM in answer to one). A call that ends without a response on a live stream resets it
 * (INTERNAL_ERROR; CANCEL for a call that was cancelled, the server's stop among them), never leaving it unanswered, and
 * only then do Ktor's plugins hear of its end ([endForPlugins]). Whatever the call throws ends this stream only (section
 * 5.4.2: a stream error affects the stream alone): it is logged, never passed to the connection. The stream is released at
 * the end, once the plugins are done.
 */
private suspend fun KuicksilverApplicationEngine.handleH2(
    r: H2ServerStream,
    local: InetSocketAddress?,
    remote: InetSocketAddress?,
    proxy: ProxyHeader?,
    peer: List<Certificate>,
    authorityCheck: AuthorityCheck,
    altSvc: H2AltSvc,
    bodyIdle: Duration,
    sendTimeout: Duration,
    scheme: String,
) {
    configuration.h2BeforeRequestForTest?.invoke(r)
    val job = currentCoroutineContext().job
    val beforeCancel = configuration.h2BeforeFailureCancelsForTest
    r.invokeOnFailure {
        beforeCancel?.invoke(r)
        job.cancel(CancellationException("HTTP/2 stream ${r.id} ended: ${it.message}", it))
    }
    var answered = false
    var cancelled: CancellationException? = null
    try {
        // RFC 9113 section 10.5.1, RFC 9110 section 5.4: a header section with more fields than the server processes gets
        // 431 before anything looks at it, as an HTTP/1.1 head over `http1 { maxFieldLines }` does; the stream ends, the
        // connection serves the client's other requests
        if (fieldLineCount(r.fields) > configuration.http2.maxFieldLines) {
            log.debug("HTTP/2 stream ${r.id}: ${fieldLineCount(r.fields)} fields, above http2 { maxFieldLines }: 431")
            answered =
                runCatching { r.respond(REQUEST_HEADER_FIELDS_TOO_LARGE, listOf("date" to httpDateNow()), endStream = true) }.isSuccess
            return
        }
        // RFC 8441 section 5: `:protocol = websocket` (an upgrade token, matched in any case, RFC 9110 section 7.8); the
        // connection only takes `:protocol` when it advertised SETTINGS_ENABLE_CONNECT_PROTOCOL (webSockets { overHttp2 })
        val webSocket = r.method == "CONNECT" && r.protocol.equals(WEBSOCKET_PROTOCOL, ignoreCase = true)
        if (r.method == "CONNECT" && !webSocket) {
            // a classic CONNECT (no tunnels here), or another protocol: RFC 9220 section 3's answer to an Extended CONNECT
            // for a protocol the server does not support
            answered = runCatching { r.respond(501, listOf("date" to httpDateNow()), endStream = true) }.isSuccess
            return
        }
        // RFC 9110 section 7.4 (RFC 9113 section 9.1.1): a request for a host this connection's certificate does not name
        // gets 421 and never reaches the application; the stream ends, the connection serves the client's other requests
        authorityCheck.rejection(r.scheme, r.authority)?.let { why ->
            log.debug(why)
            answered = runCatching { r.respond(MISDIRECTED_REQUEST, listOf("date" to httpDateNow()), endStream = true) }.isSuccess
            return
        }
        if (r.fields.any { it.first == EARLY_DATA_FIELD.lowercase() } &&
            !declaredReplayable(r.method, r.scheme, r.authority, r.path, r.fields, r.protocol) { clientAddress(remote, proxy) }
        ) {
            answered = runCatching { r.respond(425, listOf("date" to httpDateNow()), endStream = true) }.isSuccess
            return
        }
        withContext(userDispatcher) requestContext@{
            val call =
                H2Call(
                    applicationProvider(),
                    r,
                    local,
                    remote,
                    peer,
                    this@requestContext.coroutineContext,
                    bodyIdle,
                    sendTimeout.inWholeMilliseconds,
                    altSvc,
                    webSocket,
                    engineDispatcher,
                    userDispatcher,
                    configuration.webSockets.maxMessageSize,
                    scheme,
                    this@handleH2.stopping,
                )
            if (!webSocket) call.answerExpectation()
            call.response.allowNonAsciiFieldValues = configuration.allowNonAsciiFieldValues
            call.handledBy(job)
            call.applyProxyHeader(proxy)
            events.emit("requestStarted") { requestStarted(HttpProtocolVersion.HTTP_2_0, call) }
            var failure: Throwable? = null
            try {
                pipeline.execute(call)
                // what the call phase ended quietly under the call's cancellation is still the call's failure, and so is the
                // cancellation of a call its handler left unanswered
                call.failureAfterPipeline()?.let { throw it }
            } catch (error: Throwable) {
                failure = error
                // a stream that failed (reset by the client, the connection gone) takes no answer: Ktor's error response
                // would only fail in turn; nor does a call cancelled under its handler (the call phase logged it)
                if (!r.failed && error !== call.keptCallFailure()) {
                    try {
                        handleFailure(call, error)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Throwable) {
                        log.debug("HTTP/2 stream ${r.id}: the error response failed too: $e")
                    }
                }
            } finally {
                runCatching { call.finish() }
                answered = call.response.answered
                val gone = callIsGone(call, failure)
                // the reset of a call without an answer comes first, as over HTTP/3: neither a plugin nor what the
                // application launched in the call (which the reset cancels) holds it up
                if (!answered && !r.failed) runCatching { r.reset(unansweredCode(call)) }
                call.endForPlugins(gone, pluginEndWait)
                events.emit("requestEnded") { requestEnded(HttpProtocolVersion.HTTP_2_0, call, failure) }
            }
        }
    } catch (e: CancellationException) {
        cancelled = e
        throw e
    } catch (e: Throwable) {
        // the call's set-up (the application provider, the call itself) or its error handling failed: this stream only
        log.debug("HTTP/2 stream ${r.id} failed: $e")
    } finally {
        // a call that failed after its response was committed cannot get the 500 any more: the stream is reset, above, or here
        // when the call never ran, unless it already ended (section 5.4.2); the code as in [unansweredCode]
        if (!answered && !r.failed) {
            runCatching { r.reset(if (cancelled != null) Http2ErrorCode.CANCEL else Http2ErrorCode.INTERNAL_ERROR) }
        }
        // only once the plugins are done: a stream counts toward the client's limit for as long as the server works for its
        // call, also one the client reset (RFC 9113 section 10.5), as HTTP/3 counts it (holdStreamUntilHandled)
        val release = configuration.h2ReleaseForTest
        releaseH2Stream(r.id, log, cancelled) { if (release == null) r.release() else release(r, cancelled) }
    }
}

/**
 * The code that resets the stream of [call], which ends without an answer, asked in its coroutine: INTERNAL_ERROR for a
 * failure, also one that cancelled the call from the inside ([ownFailure]); CANCEL for a call that was cancelled (the server
 * stopping past its grace period, the application without a failure to name): the request is abandoned on purpose, "the stream is no longer
 * needed" (RFC 9113 section 7), as HTTP/3 resets such a request with H3_REQUEST_CANCELLED, which CANCEL maps to (RFC 9114
 * appendix A.4.1).
 */
private suspend fun unansweredCode(call: ApplicationCall): Http2ErrorCode =
    if (currentCoroutineContext().isActive || call.ownFailure() != null) Http2ErrorCode.INTERNAL_ERROR else Http2ErrorCode.CANCEL

/**
 * A request stream's release at the end of its handling. A release that throws (an engine callback's exception in its
 * dispatch) gave the stream back all the same, so its failure is this stream's only (RFC 9113 section 5.4.2) and never
 * leaves the handler (the supervisor's last-resort handler would report it as the connection's): it is suppressed under
 * [inFlight] (the handler's cancellation), never thrown in its place, and then logged at warn (an internal failure, as an
 * event listener's).
 */
internal inline fun releaseH2Stream(
    id: Int,
    log: Logger,
    inFlight: Throwable?,
    release: () -> Unit,
) {
    try {
        release()
    } catch (e: Throwable) {
        if (inFlight != null && inFlight !== e) inFlight.addSuppressed(e)
        runCatching { log.warn("HTTP/2 stream $id: its release failed; the stream was given back", e) }
    }
}

/** Whether the core has read the client preface already, without waiting for it. */
private suspend fun H2ServerConnection.prefaceReadAtOnce(): Boolean =
    coroutineScope {
        val read = async(start = CoroutineStart.UNDISPATCHED) { runCatching { awaitPreface() }.isSuccess }
        if (read.isCompleted) {
            read.await()
        } else {
            read.cancel()
            false
        }
    }
