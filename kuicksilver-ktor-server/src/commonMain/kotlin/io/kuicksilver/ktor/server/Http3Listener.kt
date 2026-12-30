// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.http.HttpProtocolVersion
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.engine.handleFailure
import io.ktor.util.pipeline.execute
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3ServerHost
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.http3.Http3Settings
import io.kuicksilver.http3.awaitAbandoned
import io.kuicksilver.http3.cancelOnAbandonment
import io.kuicksilver.http3.handlerEnded
import io.kuicksilver.http3.holdStreamUntilHandled
import io.kuicksilver.http3.resetIfUnanswered
import io.kuicksilver.ktor.server.h1.failureAfterPipeline
import io.kuicksilver.ktor.server.h1.httpDateNow
import io.kuicksilver.ktor.server.h1.keptCallFailure
import io.kuicksilver.ktor.server.h1.sendStallTimeout
import io.kuicksilver.ktor.server.h3.H3Call
import io.kuicksilver.ktor.server.h3.WebSocketOverH3
import io.kuicksilver.quic.AdmissionDecision
import io.kuicksilver.quic.ConnectionAdmission
import io.kuicksilver.quic.ConnectionInfo
import io.kuicksilver.quic.ConnectionListener
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.PathEvent
import io.kuicksilver.quic.PathInfo
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.RefusalReason
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.ZeroRttOutcome
import io.kuicksilver.quic.activePath
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.sniSelectedFor
import io.kuicksilver.quic.specificIpOrNull
import io.kuicksilver.tls.Certificate
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/** One HTTP/3 port: its accept loop, the supervisor of its connection handlers and the connections themselves (for GOAWAY at stop). */
internal class H3Listener(
    val endpoint: Http3Endpoint,
    val acceptJob: Job,
    val connections: CompletableJob,
) {
    private val lock = Mutex()
    private val set = HashSet<Http3Connection>()

    /**
     * The engine is stopping: accepting goes on (handshakes in flight when the stop began still complete, and the QUIC
     * endpoint's graceful shutdown waits for them), but every connection accepted from now on gets GOAWAY at once.
     */
    @kotlin.concurrent.Volatile
    var stopping = false

    suspend fun add(c: Http3Connection) = lock.withLock { set += c }

    suspend fun remove(c: Http3Connection) = lock.withLock { set -= c }

    suspend fun live(): List<Http3Connection> = lock.withLock { set.toList() }

    suspend fun size(): Int = lock.withLock { set.size }
}

/**
 * How a TLS connector binds its HTTP/3 endpoint on a given port, or null when it serves no HTTP/3 (turned off). [bindTcpAndUdp]
 * calls it with the port of the TCP socket it just bound, or, on its UDP-first attempts with `port = 0`, with 0 (the OS
 * picks the UDP port and TCP follows). The endpoint's configuration is made here, one connector after another, not in the
 * bind: the connectors bind at the same time, and a configuration QUIC refuses fails the start before anything is bound.
 */
internal fun KuicksilverApplicationEngine.http3Binder(tls: KuicksilverTlsConnector): (suspend (Int) -> Http3Endpoint)? {
    if (!configuration.http3.enabled) return null
    val config = http3EndpointConfig(tls)
    return { port -> configuration.http3Bind(InetSocketAddress(tls.host, port), config, h3Settings) }
}

/**
 * [settings] with its field-section deadline bounded by the engine's request-head deadline [headerTimeout]: a request
 * head over HTTP/3 has no more time than one over HTTP/1.1 or HTTP/2 ([h2SettingsWithin]).
 */
internal fun h3SettingsWithin(
    settings: Http3Settings,
    headerTimeout: kotlin.time.Duration,
): Http3Settings =
    if (settings.maxHeaderBlockTime <=
        headerTimeout
    ) {
        settings
    } else {
        settings.toBuilder().apply { maxHeaderBlockTime = headerTimeout }.build()
    }

@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
private fun KuicksilverApplicationEngine.http3EndpointConfig(tls: KuicksilverTlsConnector): QuicEndpointConfig {
    val quic = h3Quic
    return configuration
        .endpointBase()
        .apply {
            // a connector's 0.0.0.0 is every IPv4 address, over UDP as over TCP (bindTcp); no host, or ::, is both families
            @OptIn(InternalKuicksilverApi::class)
            wildcardIpv4Only = true
            server =
                QuicServerConfig
                    .Builder(tls.tlsConfig(listOf(Http3Endpoint.H3), null, quic = true))
                    .apply {
                        this.quic = quic
                        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                        acceptEarlyData = configuration.http3.earlyData.enabled
                    }.build()
            // the HTTP/3 switch first: under Drain every new client is refused with CONNECTION_REFUSED, statelessly, whatever the
            // policy (RFC 9000 section 5.2.2: a server that refuses a new connection SHOULD send an Initial CONNECTION_CLOSE with
            // CONNECTION_REFUSED; sections 10.2.3 and 20.1)
            val policy = configuration.http3.endpoint.admission
            admission =
                ConnectionAdmission { attempt ->
                    if (advertising == Http3Advertising.Drain) REFUSED else policy.admit(attempt)
                }
            observability {
                logger = quicLogger
                connectionListener = refusalsToEvents(configuration.observability.connectionListener)
                qlog = configuration.observability.qlog
            }
        }.build()
}

/**
 * The QUIC endpoint's listener: [user]'s, and the endpoint's refusals as [KuicksilverServerEventListener.connectionRefused]
 * with `HTTP_3_0`, as a TCP connector reports its own. [user] alone without an event listener (null with neither), so a
 * server with no listener keeps the endpoint from recording refusals at all.
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal fun KuicksilverApplicationEngine.refusalsToEvents(user: ConnectionListener?): ConnectionListener? {
    if (events.listener == null) return user
    val events = events
    return object : ConnectionListener {
        override fun onOpened(connection: ConnectionInfo) {
            user?.onOpened(connection)
        }

        override fun onHandshakeCompleted(connection: ConnectionInfo) {
            user?.onHandshakeCompleted(connection)
        }

        override fun onZeroRtt(
            connection: ConnectionInfo,
            outcome: ZeroRttOutcome,
        ) {
            user?.onZeroRtt(connection, outcome)
        }

        override fun onPathChanged(
            connection: ConnectionInfo,
            change: PathEvent.Changed,
        ) {
            user?.onPathChanged(connection, change)
        }

        override fun onPathsUpdated(
            connection: ConnectionInfo,
            paths: List<PathInfo>,
        ) {
            user?.onPathsUpdated(connection, paths)
        }

        override fun onClosed(
            connection: ConnectionInfo,
            reason: QuicException.ConnectionLost,
        ) {
            user?.onClosed(connection, reason)
        }

        override fun onRefused(
            remote: InetSocketAddress,
            reason: RefusalReason,
        ) {
            try {
                user?.onRefused(remote, reason)
            } finally {
                // the engine's event even when the user's listener throws (the endpoint counts that failure)
                events.emit("connectionRefused") { connectionRefused(HttpProtocolVersion.HTTP_3_0, remote, reason.eventReason) }
            }
        }
    }
}

/** [RefusalReason] as a [KuicksilverServerEventListener.connectionRefused] reason, worded as the TCP connector's. */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal val RefusalReason.eventReason: String
    get() =
        when (this) {
            RefusalReason.InvalidToken -> "QUIC invalid token"
            RefusalReason.ShuttingDown -> "shutting down"
            RefusalReason.ConnectionLimit -> "connection limit"
            RefusalReason.PerIpLimit -> REFUSED_PER_IP
            RefusalReason.AcceptQueueFull -> "accept queue full"
            RefusalReason.AdmissionPolicy -> "admission policy"
        }

/** The admission answer to every new client while [Http3Advertising.Drain] is set. */
private val REFUSED = AdmissionDecision.Close(TransportError.CONNECTION_REFUSED)

/**
 * What the engine settles for its HTTP/3 connections: a response the client takes nothing of ends after the same time as
 * over HTTP/1.1 and HTTP/2 ([sendStallTimeout]); every final response has a `date` (RFC 9110 section 6.6.1), one that
 * kuicksilver-http3 answers itself too.
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
private fun KuicksilverApplicationEngine.http3ServerHost(): Http3ServerHost =
    Http3ServerHost(
        sendStallTimeout = configuration.sendStallTimeoutForTest ?: sendStallTimeout(configuration.http3.idleTimeout ?: Duration.ZERO),
        ownResponseFields = { listOf("date" to httpDateNow()) },
    )

/** Serves HTTP/3 on [endpoint], already bound on [port] next to the TCP socket of [tls]. */
internal suspend fun KuicksilverApplicationEngine.startHttp3(
    scope: CoroutineScope,
    tls: KuicksilverTlsConnector,
    endpoint: Http3Endpoint,
    port: Int,
): H3Listener {
    with(scope) {
        // before the accept loop below takes the first connection
        endpoint.serverHost = http3ServerHost()
        h3Endpoints += endpoint
        h3Ports += port
        // a UDP port closed by a firewall leaves clients that learned the alternative to their race and fallback: say so once
        if (configuration.http3.altSvc) {
            // the advertised port is what clients dial: behind a port mapping it is not the bound one (http3 { altSvcPort })
            @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
            val advertised = configuration.http3.altSvcPort
            log.info(
                "HTTP/3 advertised for udp/${advertised ?: port} (Alt-Svc ma=${configuration.http3.altSvcMaxAge.inWholeSeconds}); " +
                    "make sure the port is open" + if (advertised != null && advertised != port) " and mapped to udp/$port here" else "",
            )
        }
        val noDf = endpoint.noDontFragmentFamily
        if (noDf != null) {
            h3NoDfFamily[port] = noDf
            log.warn("HTTP/3 on port $port is not served for ${noDf.label}: its UDP socket cannot set Don't Fragment for it")
        }
        h3StatusList =
            h3StatusList +
            Http3Status(
                port,
                served = true,
                notServedFamily = noDf,
                reason =
                    noDf?.let {
                        io.kuicksilver.quic.QuicException
                            .DontFragmentUnavailable(it, "the UDP socket cannot set Don't Fragment for it")
                    },
            )
        val local = InetSocketAddress(tls.host, port)
        // the handlers outlive the accept loop: at the grace deadline a stop closes the endpoint, which ends accepting
        val connections = SupervisorJob(coroutineContext[Job])
        lateinit var listener: H3Listener
        val acceptJob =
            // started below: the port is bound already, so a client may be waiting, and the loop hands it to [listener]
            launch(CoroutineName("http3-$port"), start = CoroutineStart.LAZY) {
                while (true) {
                    val conn =
                        try {
                            endpoint.accept()
                        } catch (
                            e: CancellationException,
                        ) {
                            throw e
                        } catch (e: Throwable) {
                            log.debug("HTTP/3 accept on port $port ended: $e")
                            break
                        }
                    afterH3AcceptForTest?.invoke()
                    h3ConnectionForTest?.invoke(conn)
                    listener.add(conn)
                    // after add(): a stop or a switch to Drain that began meanwhile either saw this connection in live() or is seen
                    // here (RFC 9114 5.2)
                    if (listener.stopping) {
                        launch { runCatching { stopGoAway(conn) } }
                    } else if (advertising == Http3Advertising.Drain) {
                        launch { runCatching { conn.goAway() } }
                    }
                    // the peer's address now (a NAT rebinding right after the handshake moves it to another path)
                    val remote = (conn.quic.activePath ?: conn.quic.paths.firstOrNull())?.remoteAddress
                    events.emit("connectionOpened") { connectionOpened(HttpProtocolVersion.HTTP_3_0, remote) }
                    // the last resort: a failure that still reaches this coroutine is logged, not left uncaught (Native aborts on those)
                    val served =
                        launch(
                            connections +
                                CoroutineExceptionHandler { _, e -> log.debug("HTTP/3 connection on port $port failed: $e") },
                        ) {
                            val peer = conn.quic.peerCertificates

                            // the identity and policy an sniSelector chose hold for its name only (RFC 9110 section 7.4), as on TCP
                            @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                            val authorityCheck =
                                AuthorityCheck(
                                    conn.quic.localCertificates,
                                    tls.allowMisdirectedHosts,
                                    if (tls.sniSelector != null) SniChoice(conn.quic.sniSelectedFor) else null,
                                )
                            // the requests the engine took from this connection, and those whose handler has not ended:
                            // what the idle close counts ([closeHttp3WhenIdle])
                            val taken = MutableStateFlow(0L)
                            val open = MutableStateFlow(0)

                            @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                            val idle = configuration.http3.idleTimeout
                            val idleClose = idle?.let { launch { runCatching { closeHttp3WhenIdle({ conn.goAway() }, it, taken, open) } } }
                            try {
                                while (true) {
                                    val req =
                                        try {
                                            conn.acceptRequest()
                                        } catch (
                                            e: CancellationException,
                                        ) {
                                            throw e
                                        } catch (e: Throwable) {
                                            break
                                        }
                                    // the request's stream counts toward the client's stream limit until its handler returned,
                                    // also when the client reset it meanwhile (Rapid Reset, CVE-2023-44487; RFC 9114 section 10.5)
                                    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                                    req.holdStreamUntilHandled()
                                    open.update { it + 1 }
                                    taken.update { it + 1 }
                                    launch {
                                        val handler =
                                            launch {
                                                val job = currentCoroutineContext().job
                                                @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                                                req.cancelOnAbandonment { job.cancel(clientAbandoned(it)) }
                                                // a request's failure (e.g. a WebSocket reader seeing the peer's reset) ends that request only
                                                try {
                                                    beforeH3HandlerForTest?.invoke()
                                                    // the address the client sent to, where the socket reports it (the
                                                    // active path's, an IPv4 one of a dual-stack socket unmapped): the same
                                                    // on the JVM and Native; else the socket's own when it is specific, else
                                                    // the connector's
                                                    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                                                    val here =
                                                        conn.quic.info
                                                            ?.paths
                                                            ?.firstOrNull { it.active }
                                                            ?.localAddress
                                                            ?.specificIpOrNull()
                                                            ?: conn.quic.activePath
                                                                ?.localAddress
                                                                ?.specificIpOrNull() ?: local
                                                    handleHttp3(req, here, peer, authorityCheck)
                                                } catch (e: CancellationException) {
                                                    throw e
                                                } catch (e: Throwable) {
                                                    log.debug("HTTP/3 request on port $port failed: $e")
                                                }
                                            }
                                        // a client that abandons the request (STOP_SENDING, or a reset) cancels its handler, which gives
                                        // the stream back at once; a handler that ignores the cancellation keeps holding it, so the
                                        // client still never has more handlers than streams (as Go's CVE-2023-44487 fix)
                                        val watch =
                                            launch {
                                                @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                                                val left = req.awaitAbandoned()
                                                beforeH3AbandonmentCancelsForTest?.invoke()
                                                handler.cancel(clientAbandoned(left))
                                            }
                                        try {
                                            handler.join()
                                        } finally {
                                            watch.cancel()
                                            // a request whose handler never got to answer or reset it (cancelled by the watch
                                            // before its work began) still ends: STOP_SENDING and a reset, H3_REQUEST_CANCELLED
                                            // (RFC 9114 section 4.1.1); left open, it kept its receive half and held the GOAWAY
                                            // idle close for the connection's life
                                            @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                                            req.resetIfUnanswered(Http3ErrorCode.REQUEST_CANCELLED)
                                            @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                                            req.handlerEnded()
                                            open.update { it - 1 }
                                        }
                                    }
                                }
                            } finally {
                                // a child of this connection's job: left running, the connection would never count as ended
                                idleClose?.cancel()
                                afterH3RequestsAcceptedForTest?.invoke()
                                listener.remove(conn)
                                conn.close()
                            }
                        }
                    // the engine is done with the connection once the requests it accepted (this job's children) ended too:
                    // a client that closes as soon as it has its answer must not see connectionClosed before requestEnded
                    served.invokeOnCompletion {
                        events.emit("connectionClosed") { connectionClosed(HttpProtocolVersion.HTTP_3_0, remote) }
                    }
                }
            }
        listener = H3Listener(endpoint, acceptJob, connections)
        h3ListenersForProbe += listener
        acceptJob.start()
        return listener
    }
}

/**
 * What a request's handler is cancelled with once its client left or its connection ended, [left] saying how. A QPACK failure
 * does not say who found it.
 */
private fun clientAbandoned(left: Throwable): CancellationException {
    val closedBy =
        when (left) {
            is Http3Exception.Protocol -> left.initiator.takeIf { left.streamId == null }
            is QuicException.ConnectionLost.TransportClosed -> left.initiator
            else -> null
        }
    val how =
        when {
            closedBy == Initiator.Local -> "the server closed the request's connection"
            left is Http3Exception.Qpack -> "the request's connection failed"
            else -> "the client abandoned the request"
        }
    return CancellationException(how, left)
}

/**
 * GOAWAY for an HTTP/3 connection without a request for [idle] (`http3 { idleTimeout }`), as `closeWhenIdle` sends it on
 * HTTP/2. [taken] counts the requests the engine accepted and [open] those whose handler has not ended, a WebSocket, a
 * WebTransport session and a CONNECT-UDP tunnel among them: a request that arrives restarts the count, and one that is
 * open, however old, is not idleness. QUIC's own idle timeout does not do this: every packet restarts it, a PING too, so
 * a client that only keeps its connection alive held a place among the listener's connections for good.
 *
 * After the GOAWAY the session closes an idle connection itself (the client closes it, or the server does three seconds
 * after the final GOAWAY, `Http3Connection.goAway`); a request that crossed the first GOAWAY runs to its end. [goAway]
 * sends it (the connection's `goAway`; a test's counter).
 */
internal suspend fun closeHttp3WhenIdle(
    goAway: suspend () -> Unit,
    idle: kotlin.time.Duration,
    taken: StateFlow<Long>,
    open: StateFlow<Int>,
) {
    while (true) {
        open.first { it == 0 }
        // a monotonic count: a request that starts and ends within the wait restarts it too. The count is read again
        // after the wait, not taken from its result: a request that arrived as the deadline fired is a request
        val seen = taken.value
        withTimeoutOrNull(idle) { taken.first { it != seen } }
        if (taken.value == seen && open.value == 0) break
    }
    goAway()
}

/**
 * The engine's `Alt-Svc` on HTTP/3 responses: nothing under [Http3Advertising.On] (the client already uses the alternative),
 * `clear` otherwise (RFC 7838 sections 2.2 and 3), so a client on HTTP/3 also drops the alternative; none with `altSvc = false`.
 */
private val KuicksilverApplicationEngine.h3AltSvc: () -> String?
    get() =
        if (!configuration.http3.altSvc) {
            { null }
        } else {
            { if (advertising == Http3Advertising.On) null else "clear" }
        }

private suspend fun KuicksilverApplicationEngine.handleHttp3(
    req: Http3ServerRequest,
    local: InetSocketAddress,
    peer: List<Certificate>,
    authorityCheck: AuthorityCheck,
) {
    // RFC 9114 section 4.2.2, RFC 9110 section 5.4: a header section with more fields than the server processes gets 431
    // before anything looks at it, as an HTTP/1.1 head over `http1 { maxFieldLines }` does; the stream ends, the connection
    // serves the client's other requests
    val fieldLines = fieldLineCount(req.headers.fields)
    if (fieldLines > configuration.http3.maxFieldLines) {
        log.debug("HTTP/3 stream ${req.streamId}: $fieldLines fields, above http3 { maxFieldLines }: 431")
        runCatching {
            req
                .respond(
                    REQUEST_HEADER_FIELDS_TOO_LARGE,
                    io.kuicksilver.http3.Http3Headers(listOf("date" to httpDateNow())),
                ).finish()
        }
        return
    }
    // Extended CONNECT (RFC 9220): WebSockets (when webSockets { overHttp3 } is on, also with Extended CONNECT advertised for
    // WebTransport), WebTransport and, with connectUdp, CONNECT-UDP (RFC 9298) go through Ktor's pipeline; other protocols
    // are not served here and get 501 (section 3).
    // Upgrade tokens match in any case (RFC 9110 section 7.8)
    val webSocket =
        configuration.webSockets.overHttp3 && req.method == "CONNECT" && req.protocol.equals(WEBSOCKET_PROTOCOL, ignoreCase = true)

    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    val webTransport = configuration.http3.webTransport.enabled && req.isWebTransport

    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    val connectUdp =
        configuration.http3.connectUdp &&
            io.kuicksilver.http3.ConnectUdp
                .isConnectUdp(req)
    if (req.method == "CONNECT" && !webSocket && !webTransport && !connectUdp) {
        runCatching { req.respond(501, io.kuicksilver.http3.Http3Headers(listOf("date" to httpDateNow()))).finish() }
        return
    }
    // RFC 9110 section 7.4 (RFC 9114 section 3.3): a request for a host this connection's certificate does not name gets 421
    // and never reaches the application; the stream ends, the connection serves the client's other requests
    authorityCheck.rejection(req.scheme, req.authority)?.let { why ->
        log.debug(why)
        runCatching { req.respond(MISDIRECTED_REQUEST, io.kuicksilver.http3.Http3Headers(listOf("date" to httpDateNow()))).finish() }
        return
    }
    // forwarded from early data by a gateway (RFC 8470 section 5.1): what the early-data policy does not declare replayable
    // cannot be made safe by waiting for this hop's handshake, so it gets 425 Too Early and never reaches the application
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    if (req.headers[EARLY_DATA_FIELD.lowercase()] != null && !h3Settings.earlyData.replayable(req)) {
        // RFC 9110 section 6.6.1: Date on every 2xx to 4xx
        runCatching { req.respond(425, io.kuicksilver.http3.Http3Headers(listOf("date" to httpDateNow()))).finish() }
        return
    }
    val handler = currentCoroutineContext().job
    withContext(userDispatcher) requestContext@{
        val call =
            H3Call(
                applicationProvider(),
                req,
                local,
                peer,
                this@requestContext.coroutineContext,
                engineDispatcher,
                userDispatcher,
                webSocket,
                webTransport,
                beforeH3UpgradeForTest,
                h3AltSvc,
                configuration.webSockets.maxMessageSize,
                connectUdp,
                this@handleHttp3.stopping,
                @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                configuration.http3.idleTimeout,
                afterWebTransportFailureClosedForTest,
            )
        call.response.allowNonAsciiFieldValues = configuration.allowNonAsciiFieldValues
        call.handledBy(handler)
        events.emit("requestStarted") { requestStarted(HttpProtocolVersion.HTTP_3_0, call) }
        // RFC 9110 section 10.1.1: `Expect: 100-continue` with content to follow gets an immediate 100 (Continue) as the call
        // starts, as on HTTP/1.1 and HTTP/2 (the head-determined final statuses, 425 and 501, went out above). Before, it
        // was never sent over HTTP/3, and the client held its content back until its own wait ended
        if (req.headers["expect"]?.lowercase() == "100-continue" && req.headers["content-length"] != "0" && !req.body.isClosedForRead) {
            runCatching { req.sendInformational(100) } // a stream that failed meanwhile fails the read that follows
        }
        var failure: Throwable? = null
        try {
            pipeline.execute(call)
            // what the call phase ended quietly under the call's cancellation (the client abandoned the request, its
            // connection is gone, the engine is stopping) is still the call's failure, and so is the cancellation of a call
            // its handler left unanswered (h1/H1CallPhase.kt), as on HTTP/1.1 and HTTP/2
            call.failureAfterPipeline()?.let { throw it }
        } catch (error: Throwable) {
            failure = error
            // a call cancelled under its handler takes no answer, and the call phase logged it: Ktor's error response
            // would only fail in turn, and its last-resort handler would log the cancellation as an unhandled server error
            if (error !== call.keptCallFailure()) {
                try {
                    handleFailure(call, error)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Throwable) {
                    log.debug("HTTP/3 request: the error response failed too: $e")
                }
            }
        } finally {
            val gone = callIsGone(call, failure)
            // a call that failed after Ktor committed its response (an upgrade that failed before its answer went out)
            // cannot get the 500 any more: the response is abandoned after partial processing, so the stream is reset with
            // H3_REQUEST_CANCELLED (RFC 9114 section 4.1.1), never left waiting for an answer
            if (!call.response.answered) runCatching { req.reset(Http3ErrorCode.REQUEST_CANCELLED) }
            call.endForPlugins(gone, pluginEndWait)
            events.emit("requestEnded") { requestEnded(HttpProtocolVersion.HTTP_3_0, call, failure) }
        }
    }
}
