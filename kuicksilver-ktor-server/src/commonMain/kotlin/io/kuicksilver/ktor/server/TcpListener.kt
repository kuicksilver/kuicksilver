// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.http.HttpHeaders
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.HttpStatusCode
import io.ktor.http.cio.Request
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.ServerSocket
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.SocketAddress
import io.ktor.network.sockets.isClosed
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.engine.handleFailure
import io.ktor.server.request.ApplicationReceivePipeline
import io.ktor.server.response.respond
import io.ktor.util.flattenEntries
import io.ktor.util.pipeline.PipelinePhase
import io.ktor.util.pipeline.execute
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.ktor.network.RateLimitedLog
import io.kuicksilver.ktor.network.abort
import io.kuicksilver.ktor.network.bindTcp
import io.kuicksilver.ktor.network.bytesSent
import io.kuicksilver.ktor.network.closeAndJoin
import io.kuicksilver.ktor.network.engineSelector
import io.kuicksilver.ktor.network.guardWriteChannel
import io.kuicksilver.ktor.network.openDeliveringReadChannel
import io.kuicksilver.ktor.network.setCloseTimeout
import io.kuicksilver.ktor.network.stopAwaitingPeerCloseOn
import io.kuicksilver.ktor.network.stopWriterBeforeClose
import io.kuicksilver.ktor.network.tlsServer
import io.kuicksilver.ktor.server.h1.H1Address
import io.kuicksilver.ktor.server.h1.H1Call
import io.kuicksilver.ktor.server.h1.H1Connection
import io.kuicksilver.ktor.server.h1.H1RequestScope
import io.kuicksilver.ktor.server.h1.NEW_CONNECTION_FIRST_BYTE
import io.kuicksilver.ktor.server.h1.endedByItself
import io.kuicksilver.ktor.server.h1.failureAfterPipeline
import io.kuicksilver.ktor.server.h1.h1Target
import io.kuicksilver.ktor.server.h1.httpDateNow
import io.kuicksilver.ktor.server.h1.keptCallFailure
import io.kuicksilver.ktor.server.h1.requestEndsConnection
import io.kuicksilver.ktor.server.h1.sendStallTimeout
import io.kuicksilver.ktor.server.h1.startH1Pipeline
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.ipLiteral
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.TlsException
import io.kuicksilver.tls.completedWithin
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeMark

internal class TcpServer(
    val rootJob: Job,
    val acceptJob: Job,
    val socket: CompletableDeferred<ServerSocket>,
    /** The HTTP/3 endpoint bound on the same port as [socket], completed before it; null without HTTP/3. */
    val h3Endpoint: CompletableDeferred<Http3Endpoint?>,
    /** Completed when the server stops: its HTTP/1.1 connections read no further request ([startH1Pipeline]). */
    val draining: CompletableJob,
    /** The parent of its HTTP/1.1 connections, listed for the probe ([KuicksilverApplicationEngine.tcpConnectionsForProbe]). */
    val connections: Job,
    /** Its `tcp { maxConnections }` and `tcp { maxConnectionsPerIp }`, listed for the probe ([KuicksilverApplicationEngine.tcpLimitsForProbe]). */
    val limits: TcpLimits,
    /** Its ktor-network selector, listed for tests ([KuicksilverApplicationEngine.tcpSelectorsForTest]). */
    val selector: SelectorManager,
)

/** `port = 0`: TCP + UDP pairs tried before HTTP/3 is given up for the connector. */
internal const val EPHEMERAL_PAIR_ATTEMPTS = 16

/**
 * `port = 0`: the numbers the server chooses from when it picks a pair's itself. The dynamic ports of RFC 6335 section 6:
 * no service is registered there, and Windows and macOS hand out theirs from the same range (Linux from 32768 to 60999 by
 * default). 16384 numbers: a block of them the system keeps back (Windows reserves blocks of 100 or so) refuses few.
 */
internal val PAIR_PORTS: IntRange = 49_152..65_535

/**
 * Binds the TCP socket of [l] and, with [h3], its HTTP/3 endpoint on the same port number. With `port = 0` the pair is
 * retried up to [EPHEMERAL_PAIR_ATTEMPTS] times when a side fails to bind ([mayBeTaken]; a refused configuration fails
 * the start at once), then HTTP/3 is skipped with a warning and HTTP/1.1 and HTTP/2 are served alone; with
 * `http3 { required }` every such skip fails the start instead ([http3RequiredFailure]). The attempts take turns at who
 * picks the number: the OS a TCP port, whose UDP twin may be taken; the OS a free UDP port, whose TCP twin may be taken; the
 * server itself, at random from [PAIR_PORTS]; and so on. What the OS picks is not enough where it hands out ports one
 * after the other (Windows does, both kinds): every retry then lands on the next number, and a run of taken twins, or a
 * block of ports reserved for one kind, refuses them all. A fixed port whose UDP side cannot be bound fails the start,
 * as before. A platform without a QUIC server (UnsupportedOperationException) skips HTTP/3 at once.
 */
private suspend fun KuicksilverApplicationEngine.bindTcpAndUdp(
    selector: SelectorManager,
    l: KuicksilverApplicationEngine.Listener,
    h3: (suspend (Int) -> Http3Endpoint)?,
): Pair<ServerSocket, Http3Endpoint?> {
    val ephemeral = l.config.port == 0
    if (h3 == null) return bindTcp(selector, l.config.host, l.config.port) to null
    val refusals = PairRefusals()
    repeat(if (ephemeral) EPHEMERAL_PAIR_ATTEMPTS else 1) { attempt ->
        if (ephemeral && attempt % 3 == 1) {
            // the UDP side first: the OS picks a UDP port that is free, then TCP takes the same number
            val endpoint =
                try {
                    h3(0)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: UnsupportedOperationException) {
                    http3RequiredFailure(null, e)?.let { throw it }
                    log.warn("HTTP/3 is not served: ${e.message}")
                    return configuration.tcpBind(selector, l.config.host, l.config.port).also { recordH3NotServed(it, l, e) } to null
                } catch (e: QuicException.DontFragmentUnavailable) {
                    // no DF, no QUIC (RFC 9000 section 14): HTTP/1.1 and HTTP/2 only, as without a QUIC server
                    http3RequiredFailure(null, e)?.let { throw it }
                    log.warn("HTTP/3 is not served: ${e.message}")
                    return configuration.tcpBind(selector, l.config.host, l.config.port).also { recordH3NotServed(it, l, e) } to null
                } catch (e: Throwable) {
                    if (!mayBeTaken(e)) throw e
                    log.debug("no free UDP port ($e); trying another TCP + UDP pair")
                    refusals.add("UDP", 0, e)
                    return@repeat
                }
            val port = endpoint.localAddress.port
            try {
                return configuration.tcpBind(selector, l.config.host, port) to endpoint
            } catch (e: CancellationException) {
                releaseUnserved(endpoint)
                throw e
            } catch (e: Throwable) {
                // released before the next attempt and before the start returns: its UDP port is free again then
                releaseUnserved(endpoint)
                if (!mayBeTaken(e)) throw e
                log.debug("TCP port $port is taken ($e); trying another TCP + UDP pair")
                refusals.add("TCP", port, e)
                return@repeat
            }
        }
        val chosen = if (ephemeral && attempt % 3 == 2) configuration.pairPort() else null
        val server =
            try {
                configuration.tcpBind(selector, l.config.host, chosen ?: l.config.port)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                if (chosen == null || !mayBeTaken(e)) throw e
                log.debug("TCP port $chosen is taken ($e); trying another TCP + UDP pair")
                refusals.add("TCP", chosen, e)
                return@repeat
            }
        val port = (server.localAddress as? InetSocketAddress)?.port ?: l.config.port
        try {
            return server to h3(port)
        } catch (e: CancellationException) {
            releaseUnserved(server)
            throw e
        } catch (e: UnsupportedOperationException) {
            http3RequiredFailure(port, e)?.let {
                releaseUnserved(server)
                throw it
            }
            log.warn("HTTP/3 is not served on port $port: ${e.message}")
            recordH3NotServed(server, l, e)
            return server to null
        } catch (e: QuicException.DontFragmentUnavailable) {
            // no DF, no QUIC (RFC 9000 section 14): HTTP/1.1 and HTTP/2 only, as without a QUIC server
            http3RequiredFailure(port, e)?.let {
                releaseUnserved(server)
                throw it
            }
            log.warn("HTTP/3 is not served on port $port: ${e.message}")
            recordH3NotServed(server, l, e)
            return server to null
        } catch (e: Throwable) {
            if (!ephemeral || !mayBeTaken(e)) {
                releaseUnserved(server)
                throw e
            }
            log.debug("UDP port $port is taken ($e); trying another TCP + UDP pair")
            releaseUnserved(server)
            refusals.add("UDP", port, e)
        }
    }
    val why = "HTTP/3 is not served: no TCP + UDP pair free on one port number after $EPHEMERAL_PAIR_ATTEMPTS attempts ($refusals)"
    http3RequiredFailure(null, IllegalStateException(why.substringAfter(": "), refusals.last))?.let { throw it }
    log.warn(why)
    return configuration.tcpBind(selector, l.config.host, l.config.port) to null
}

/** The binds that refused a pair's numbers, for the message when the attempts are used up: the numbers by side and error. */
private class PairRefusals {
    private val numbers = LinkedHashMap<String, LinkedHashMap<String, MutableList<Int>>>()
    var last: Throwable? = null
        private set

    /** [side] of [port] (0: a port of the system's choice) was refused with [e]. */
    fun add(
        side: String,
        port: Int,
        e: Throwable,
    ) {
        numbers.getOrPut(side) { LinkedHashMap() }.getOrPut(e.toString()) { ArrayList() } += port
        last = e
    }

    override fun toString(): String =
        numbers.entries.joinToString("; ") { (side, byError) ->
            byError.entries.joinToString("; ") { (error, ports) -> "$side ${ports.joinToString()}: $error" }
        }
}

/**
 * Closes the HTTP/3 [endpoint] of a pair, or of a start, that failed and waits until its UDP socket is released, also when
 * cancelled, for at most [RELEASE_WAIT]: a release that hangs must not hold the start; it is logged and the start goes on.
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
private suspend fun KuicksilverApplicationEngine.releaseUnserved(endpoint: Http3Endpoint) =
    withContext(NonCancellable) {
        withTimeoutOrNull(RELEASE_WAIT) { endpoint.closeAndJoin() }
            ?: logGuarded { log.warn("the HTTP/3 endpoint on UDP ${endpoint.localAddress.port} was not released within $RELEASE_WAIT") }
    }

/**
 * Closes the listening socket [server] and waits until its port is free, also when cancelled, for at most [RELEASE_WAIT], as
 * for an HTTP/3 endpoint: a start that failed, or a stop, has given its port back when it returns.
 */
private suspend fun KuicksilverApplicationEngine.releaseUnserved(server: ServerSocket) =
    withContext(NonCancellable) {
        withTimeoutOrNull(RELEASE_WAIT) { server.closeAndJoin() }
            ?: logGuarded { log.warn("the TCP listener on ${server.localAddress} was not released within $RELEASE_WAIT") }
    }

/** How long a start waits for sockets it gives up to be released: those of a failed pair, or of its connectors when it fails. */
internal val RELEASE_WAIT: Duration = 5.seconds

/** How long a stop whose time is up still waits for its listeners to be closed ([KuicksilverApplicationEngine.stopSuspend]). */
internal val STOP_RELEASE_WAIT: Duration = 1.seconds

/**
 * Whether [e], from binding one side of an ephemeral TCP + UDP pair, may come from a port that is in use, so that
 * another pair may succeed: anything but a refused configuration (an argument or state the endpoint rejects, a TLS
 * identity it cannot use, a failure of the native layer: loading, ABI, OpenSSL internals), which fails every attempt
 * alike and so fails the start at once, as with a fixed port (review 2026-10-28 last3 R2). A port the system keeps from
 * us (Windows' WSAEACCES for a reserved block or a socket bound exclusively) counts as one in use. The address-in-use
 * failure itself has no common type (`java.net.BindException` on the JVM, ktor's `PosixException` on Kotlin/Native, an
 * `IOException` from ksl), so the refusals are what is named.
 */
private fun mayBeTaken(e: Throwable): Boolean =
    e !is IllegalArgumentException && e !is IllegalStateException && e !is TlsException && e !is io.kuicksilver.native.KslException

/** The accept loop of one TCP connector, after Ktor CIO's `httpServer`, with a TLS handshake per connection. */
@OptIn(InternalAPI::class)
internal fun KuicksilverApplicationEngine.startTcp(
    scope: CoroutineScope,
    l: KuicksilverApplicationEngine.Listener,
    h3Ready: Job,
): TcpServer {
    // before anything is registered or launched: a TLS configuration that TLS or QUIC refuses fails the start with nothing to undo
    val tlsConfig = l.tls?.let { tcpTlsConfig(it) }
    val h3 = l.tls?.let { http3Binder(it) }
    val h3Endpoint = CompletableDeferred<Http3Endpoint?>()
    with(scope) {
        val socket = CompletableDeferred<ServerSocket>()
        val latch: CompletableJob = Job()
        val rootJob = launch(CoroutineName("kuicksilver-server-${l.config}"), start = CoroutineStart.UNDISPATCHED) { latch.join() }
        // a socket closed on it is released at once (EngineSelector.kt); a death of its selection loop is the connector's
        // end: the listener closes (KslNioServerSocket), its connections fail, and nothing recovers it
        val selector =
            configuration.tcpSelectorForTest(
                engineSelector(coroutineContext) { e ->
                    logGuarded { log.error("${l.config}: the TCP selector died, the connector accepts no more connections: $e", e) }
                },
            )
        tcpSelectorsForTest += selector
        val timeout = configuration.tcp.idleTimeout

        val headerTimeout = configuration.requestHeaderTimeout
        val sendTimeout = configuration.sendStallTimeoutForTest ?: sendStallTimeout(timeout)
        val connections = SupervisorJob(rootJob)
        // completed when accepting ends (the engine stops): connections read no further request, idle ones close at once
        val draining: CompletableJob = Job()
        tcpConnectionsForProbe += connections

        val limits = TcpLimits(configuration.tcp.maxConnections, configuration.tcp.maxConnectionsPerIp)
        tcpLimitsForProbe += limits
        // RFC 9113 section 3.2: `h2` over TLS only where it was offered; section 3.3: h2c on a plain connector only with its opt-in
        val h2Offered = tlsConfig != null && H2_ALPN in tlsConfig.alpn

        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        val h2c = if (tlsConfig == null) l.h2c else H2cMode.Off
        val scheme = if (l.tls != null) "https" else "http"
        val acceptJob =
            launch(rootJob + CoroutineName("accept-${l.config}")) {
                val (server, endpoint) =
                    try {
                        bindTcpAndUdp(selector, l, h3)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Throwable) {
                        // a start that cannot bind fails the start ([socket]), not this coroutine: a failure thrown out of it
                        // reached no handler, which aborts the process on Kotlin/Native
                        socket.completeExceptionally(e)
                        h3Endpoint.completeExceptionally(e)
                        return@launch
                    }
                h3Endpoint.complete(endpoint)
                try {
                    socket.complete(server)
                    try {
                        h3Ready.join()
                    } finally {
                        // until every connector is up the endpoint is this job's: a start that failed or was stopped meanwhile
                        // (also while the bind ran, which does not notice a cancellation) leaves its UDP port bound otherwise
                        if (endpoint != null && !h3Ready.isCompleted) releaseUnserved(endpoint)
                    }
                    val port = (server.localAddress as? InetSocketAddress)?.port ?: l.config.port
                    // the last resort, as for HTTP/3 connections: a failure that still reaches a connection's coroutine
                    // is logged, not left to the thread's uncaught exception handler (a crash on Android, an abort on Native)
                    val connectionScope =
                        CoroutineScope(
                            coroutineContext + connections + CoroutineName("connection") +
                                CoroutineExceptionHandler {
                                    _,
                                    e,
                                    ->
                                    // an I/O failure is the network's or the client's; anything else is a bug of the engine
                                    logGuarded {
                                        if (e is IOException) {
                                            log.debug("TCP connection (HTTP/1.1 or HTTP/2) on port $port failed: $e")
                                        } else {
                                            log.warn("TCP connection (HTTP/1.1 or HTTP/2) on port $port failed: $e", e)
                                        }
                                    }
                                },
                        )
                    val acceptFailures = RateLimitedLog(ACCEPT_FAILURE_LOG_INTERVAL)
                    val refusals = RateLimitedLog(ACCEPT_FAILURE_LOG_INTERVAL)
                    val perIpRefusals = RateLimitedLog(ACCEPT_FAILURE_LOG_INTERVAL)
                    val untrustedRefusals = RateLimitedLog(ACCEPT_FAILURE_LOG_INTERVAL)
                    val proxyProtocol = l.proxyProtocol
                    var fatal = false
                    try {
                        // the checks cheapest first: a slot of tcp { maxConnections } before accept (none free: the backlog
                        // holds the client), tcp { maxConnectionsPerIp } right after it (no lock, no suspension), then the HTTP/2
                        // repeat offenders (a lock while the table is not empty), and only then the TLS handshake
                        acceptLoop(
                            accept = { server.accept() },
                            isClosed = { server.isClosed },
                            onError = {
                                e,
                                pause,
                                ->
                                acceptFailures.take()?.let { log.warn("${l.config}: ${acceptFailureLine(e, pause, it)}") }
                            },
                            limits = limits,
                            ipKeyOf = { peerIpKey(it.remoteAddress as? InetSocketAddress) },
                            refuse = { client ->
                                // the address before the abort: on the JVM and Android it is read from the channel, which
                                // throws once closed (the listener then got a null address for a known client)
                                val from = runCatching { client.remoteAddress as? InetSocketAddress }.getOrNull()
                                client.abort()
                                perIpRefusals.take()?.let {
                                    val who = from?.let { a -> peerAddressBytes(a) }?.let { b -> describeIp(b) } ?: "an unknown address"
                                    log.warn(
                                        "${l.config}: ${refusalLine(
                                            who,
                                            "it holds ${limits.maxPerIp} connections already (tcp { maxConnectionsPerIp })",
                                            it,
                                        )}",
                                    )
                                }
                                events.emit("connectionRefused") { connectionRefused(HttpProtocolVersion.HTTP_1_1, from, REFUSED_PER_IP) }
                                refusedPerIp.update { it + 1 } // after the event: a test that sees the count sees the event
                            },
                        ) { client, lease ->
                            // the lease (the slot and the address count) is held until the descriptor is released, for a client
                            // refused below; aborted sockets release it at once. For one that is served, until its connection's
                            // coroutine is over too: every handler of the connection runs in it, HTTP/1.1 or HTTP/2, one that has
                            // answered and outlives the socket included, so a client that takes its answer, goes away and comes
                            // back has no more handlers running than the limits allow it connections
                            openTcpSockets.update { it + 1 }
                            client.socketContext.invokeOnCompletion { openTcpSockets.update { it - 1 } }
                            val from = runCatching { client.remoteAddress as? InetSocketAddress }.getOrNull()
                            // the PROXY protocol: "only trusted proxies are allowed to use this protocol" (threat model 3.27); any
                            // other peer is closed before a byte is read, so no client that reaches the port can name its own address
                            if (proxyProtocol != null &&
                                !proxyProtocol.trusts(from?.let { runCatching { peerAddressBytes(it) }.getOrNull() })
                            ) {
                                client.abort()
                                lease.releaseAfter(client.socketContext)
                                untrustedRefusals.take()?.let {
                                    val who = from?.let { a -> peerAddressBytes(a) }?.let { b -> describeIp(b) } ?: "an unknown address"
                                    log.warn("${l.config}: ${refusalLine(who, "it is not a trusted source of the PROXY protocol", it)}")
                                }
                                events.emit("connectionRefused") {
                                    connectionRefused(HttpProtocolVersion.HTTP_1_1, from, REFUSED_PROXY_UNTRUSTED)
                                }
                                return@acceptLoop
                            }
                            // with http2 { repeatOffenderPenalty }, a client whose HTTP/2 connections keep earning ENHANCE_YOUR_CALM
                            // waits out its penalty: closed here, before the TLS handshake costs anything (threat model 3.23)
                            val refused =
                                try {
                                    // on a PROXY protocol connector the peer is the proxy: only the client its header names is refused
                                    proxyProtocol == null && h2Offenders?.refuses(from) == true
                                } catch (e: CancellationException) {
                                    client.abort() // the loop stops while the table's lock is awaited: the accepted socket goes too
                                    throw e
                                }
                            if (refused) {
                                client.abort()
                                lease.releaseAfter(client.socketContext)
                                refusals.take()?.let {
                                    log.warn(
                                        "${l.config}: ${refusalLine(
                                            RepeatOffenders.describe(from),
                                            "its HTTP/2 connections kept ending in ENHANCE_YOUR_CALM",
                                            it,
                                        )}",
                                    )
                                }
                                events.emit("connectionRefused") {
                                    connectionRefused(HttpProtocolVersion.HTTP_1_1, from, REFUSED_REPEAT_OFFENDER)
                                }
                                refusedOffenders.update { it + 1 } // after the event: a test that sees the count sees the event
                                return@acceptLoop
                            }
                            // the request-head deadline of the first request counts from here, the TLS handshake included
                            val accepted = time.markNow()
                            client.setCloseTimeout(null) // the engine bounds the close (closeWithin), on progress
                            // a stop between accept() and here leaves the scope cancelled: the coroutine still starts and
                            // aborts the socket, which releases its slot (a plain launch never ran, nor its finally)
                            connectionScope.launchOrElse({ client.abort() }, { lease.releaseAfter(client.socketContext, it) }) {
                                val sock: Socket
                                val peer: List<Certificate>
                                val own: List<Certificate>
                                var sni: SniChoice? = null
                                var h3ForName = true // the sniSelector's answer for this connection's name allows HTTP/3
                                val remote = client.remoteAddress as? InetSocketAddress
                                // the PROXY protocol header comes first, before TLS; the input it was read from goes on to TLS or
                                // HTTP/1.1 with what followed it in the same segment
                                var input: ByteReadChannel? = null
                                var proxy: ProxyHeader? = null
                                if (proxyProtocol != null) {
                                    val opened =
                                        try {
                                            client.openDeliveringReadChannel()
                                        } catch (e: Throwable) {
                                            client.abort() // a socket already gone: released, never left open
                                            if (e is CancellationException) throw e
                                            return@launchOrElse
                                        }
                                    input = opened
                                    proxy = readProxyHeaderOrClose(client, opened, proxyProtocol, headerTimeout, accepted, remote)
                                        ?: return@launchOrElse
                                    // the HTTP/2 penalty belongs to the client the header names, not to the proxy all clients share
                                    val penalised =
                                        try {
                                            proxy.namesClient && h2Offenders?.refuses(proxy.sourceIp) == true
                                        } catch (e: CancellationException) {
                                            client.abort() // a stop while the table's lock is awaited
                                            throw e
                                        }
                                    if (penalised) {
                                        client.abort()
                                        val named = proxy.sourceIp?.let { describeIp(it) }
                                        log.debug(
                                            "Refused a connection from $named (PROXY protocol): HTTP/2 penalty",
                                        )
                                        events.emit("connectionRefused") {
                                            connectionRefused(HttpProtocolVersion.HTTP_1_1, remote, REFUSED_REPEAT_OFFENDER)
                                        }
                                        refusedOffenders.update { it + 1 }
                                        return@launchOrElse
                                    }
                                }
                                if (tlsConfig != null) {
                                    val t =
                                        try {
                                            // a handshake that completes as the deadline fires (or a stop comes) is
                                            // dropped by the timeout: its TLS session is aborted, not leaked. The deadline counts
                                            // from accept, a PROXY protocol header included
                                            val within = (headerTimeout - accepted.elapsedNow()).coerceAtLeast(Duration.ZERO)
                                            val afterHeader = input // the PROXY protocol header's input, if any
                                            withTimeoutOrRelease(within, { it.abort() }) {
                                                if (afterHeader != null) {
                                                    client.tlsServer(tlsConfig, afterHeader)
                                                } else {
                                                    client.tlsServer(tlsConfig)
                                                }
                                            }
                                                ?: throw IOException("No TLS handshake within the request header timeout ($headerTimeout)")
                                        } catch (e: Throwable) {
                                            // never a close without a bound (the socket has none of its own): it would keep
                                            // the connection's tcp { maxConnections } slot while the client takes nothing. A FIN
                                            // (and an alert, if one is pending) for as long as the close moves, then an abort;
                                            // a stop aborts at once
                                            if (e is CancellationException) {
                                                client.abort()
                                            } else {
                                                closeWithin(client, { client.abort() }, sendTimeout)
                                            }
                                            if (e !is CancellationException) {
                                                // Debug only (a client may fail handshakes at will): enough to see a server-side
                                                // TLS problem, an http:// request to this port among them, without a listener
                                                logGuarded {
                                                    log.debug(
                                                        "TLS handshake with ${peerForLog(remote, proxy)} on port $port failed: " +
                                                            (e.message ?: e::class.simpleName),
                                                    )
                                                }
                                                events.emit(
                                                    "tlsHandshakeFailed",
                                                ) { tlsHandshakeFailed(remote, e) }
                                            }
                                            return@launchOrElse
                                        } // a failed handshake ends only this connection
                                    t.setCloseTimeout(configuration.tlsCloseTimeoutForTest)
                                    // a stopping server sends its close_notify and closes without waiting up to 3 s for each
                                    // client's (RFC 8446 section 6.1): a pooled idle HTTP/1.1 client never answers
                                    t.stopAwaitingPeerCloseOn(draining)
                                    sock = t
                                    peer = t.peerCertificates
                                    own = t.localCertificates
                                    if (l.tls.sniSelector != null) {
                                        sni = SniChoice(t.sniSelectedFor)
                                        h3ForName = t.sniSelectedAlpn?.let { "h3" in it } ?: true
                                    }
                                } else {
                                    sock = client
                                    peer = emptyList()
                                    own = emptyList()
                                }
                                // RFC 9110 section 7.4: an https request for a host this connection's certificate does not name, or over a plain
                                // connection, gets 421
                                val authorityCheck = AuthorityCheck(own, l.trustedGateway, sni)
                                // RFC 7838 section 2.1: an alternative must serve the origin; a name whose answer lists ALPN without
                                // h3 is refused over HTTP/3, so its connections advertise none (requests are for that name, 421 else)
                                // no Alt-Svc for a client of the family whose HTTP/3 is not served (no DF for it: RFC 9000 section
                                // 14): the family the client used, which behind a PROXY protocol header is not the peer's
                                val familyServed = h3NoDfFamily[port]?.let { it != peerFamily(clientAddress(remote, proxy)) } ?: true
                                val altSvc =
                                    if (l.tls != null && configuration.http3.altSvc && h3ForName &&
                                        familyServed
                                    ) {
                                        http3AltSvc(port)
                                    } else {
                                        NO_ALT_SVC
                                    }
                                if (h2Offered && (sock as? io.kuicksilver.ktor.network.TlsSocket)?.negotiatedAlpn == H2_ALPN) {
                                    return@launchOrElse serveH2(
                                        sock,
                                        remote,
                                        proxy,
                                        peer,
                                        authorityCheck,
                                        altSvc,
                                        (headerTimeout - accepted.elapsedNow()).coerceAtLeast(Duration.ZERO),
                                        timeout,
                                        headerTimeout,
                                        sendTimeout,
                                        draining,
                                    )
                                }
                                // RFC 9113 section 3.3: HTTP/2 with prior knowledge on a plain connector that serves it. The
                                // input is opened here, once (or is the one a PROXY protocol header was read from), so the
                                // HTTP/1.1 parser gets the octets the preface check looked at (it consumes none)
                                @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                                if (h2c != H2cMode.Off) {
                                    val isH2 =
                                        try {
                                            // h2c is on plain connectors only: an input here is never one TLS took
                                            val i = input ?: sock.openDeliveringReadChannel()
                                            input = i
                                            // section 3.4: the preface, within the first request head's deadline; a client
                                            // still sending it then goes to HTTP/1.1, whose own deadline has passed too; when
                                            // the server stops, one that sent nothing goes there too and is closed as idle,
                                            // one that started is waited for as a head that started
                                            h2c == H2cMode.Only ||
                                                withTimeoutOrNull((headerTimeout - accepted.elapsedNow()).coerceAtLeast(Duration.ZERO)) {
                                                    i.startsWithH2PrefaceUnless(
                                                        draining,
                                                        accepted + NEW_CONNECTION_FIRST_BYTE,
                                                        configuration.h2cPrefaceCheckForTest,
                                                    )
                                                } == true
                                        } catch (e: Throwable) {
                                            if (e is CancellationException) {
                                                sock.abort()
                                            } else {
                                                closeWithin(
                                                    sock,
                                                    { sock.abort() },
                                                    sendTimeout,
                                                )
                                            }
                                            if (e is CancellationException) throw e
                                            return@launchOrElse
                                        }
                                    if (isH2) {
                                        return@launchOrElse serveH2(
                                            sock,
                                            remote,
                                            proxy,
                                            peer,
                                            authorityCheck,
                                            altSvc,
                                            (headerTimeout - accepted.elapsedNow()).coerceAtLeast(Duration.ZERO),
                                            timeout,
                                            headerTimeout,
                                            sendTimeout,
                                            draining,
                                            input = input,
                                            scheme = scheme,
                                        )
                                    }
                                }
                                events.emit("connectionOpened") { connectionOpened(HttpProtocolVersion.HTTP_1_1, remote) }
                                var connection: H1Connection? = null
                                var pipeline: Job? = null
                                try {
                                    // inside the try: a socket whose channels cannot be opened is still closed below
                                    connection =
                                        H1Connection(
                                            if (tlsConfig == null && input != null) input else sock.openDeliveringReadChannel(),
                                            sock.openWriteChannel(),
                                            sock.remoteAddress.toH1Address(),
                                            sock.localAddress.toH1Address(),
                                            windingDown = {
                                                (sock as? io.kuicksilver.ktor.network.TlsSocket)?.tls?.recordLimitNear?.isCompleted == true
                                            },
                                            closesInStages = sock is io.kuicksilver.ktor.network.TlsSocket,
                                        )
                                    // the socket's close ends the output only once the pipeline's writer has ended (stopH1Writer
                                    // below), and a close out of that order fails it without the move (a cut response)
                                    val h1 = connection
                                    sock.guardWriteChannel({ h1.writer }, IOException("the connection is closing: the response was cut"))
                                    pipeline =
                                        startH1Pipeline(
                                            connection,
                                            timeout,
                                            headerTimeout,
                                            (headerTimeout - accepted.elapsedNow()).coerceAtLeast(Duration.ZERO),
                                            draining = draining,
                                            sendTimeout = sendTimeout,
                                            newConnectionUntil = accepted + NEW_CONNECTION_FIRST_BYTE,
                                            allowBareLf = @OptIn(
                                                io.kuicksilver.annotations.DelicateKuicksilverApi::class,
                                            ) configuration.http1.allowBareLf,
                                            maxHeadBytes = configuration.http1.maxRequestHeadSize,
                                            maxLineBytes = configuration.http1.maxRequestLineSize,
                                            maxFieldLines = configuration.http1.maxFieldLines,
                                        ) { request -> handleRequest(this, request, scheme, peer, authorityCheck, altSvc, proxy) }
                                    connection.served.join()
                                } finally {
                                    // a client cut for not reading has had the stall deadline already: no second one for the close
                                    val stall = if (connection?.clientStoppedReading == true) Duration.ZERO else sendTimeout
                                    connection?.let { stopH1Writer(it, sendTimeout) }
                                    closeWithin(sock, { sock.abort() }, stall)
                                    // a handler that answered in full may outlive the socket (a client that went away): the
                                    // connection is over, and gives its place in the limits back, once it has ended
                                    try {
                                        pipeline?.join()
                                    } finally {
                                        events.emit("connectionClosed") { connectionClosed(HttpProtocolVersion.HTTP_1_1, remote) }
                                    }
                                }
                            }
                        }
                    } catch (e: IOException) {
                        // the listening socket closed under the loop, not by the stop (which cancels this coroutine first):
                        // its selector closed (KslNioServerSocket, NativeTcpServerSocket). Nothing reopens it: an error
                        if (isActive) logGuarded { log.error("${l.config}: accepting ended, the listener is closed: $e", e) }
                        coroutineContext.cancel()
                    } catch (e: CancellationException) {
                        // the stop's cancellation ends the loop quietly; one that is not this coroutine's own (a wait ended
                        // by something else's cancellation) would end accepting with nothing said
                        if (!isActive) throw e
                        logGuarded {
                            log.error(
                                "${l.config}: accepting ended by a cancellation not the server's, the listener is closed: $e",
                                e,
                            )
                        }
                        coroutineContext.cancel()
                    } catch (e: Throwable) {
                        // a virtual machine error (out of memory, stack overflow) is not hidden, nor held up: the connections
                        // are cancelled and not waited for (a join in a cancelled coroutine would replace it with a cancellation)
                        if (e.isVirtualMachineError()) {
                            fatal = true
                            coroutineContext.cancel()
                            throw e
                        }
                        // the last resort, as for the connections: a failure thrown out of this coroutine reaches no handler
                        // (the server job is a root), which crashes the process on Android and aborts it on Kotlin/Native
                        logGuarded { log.error("${l.config}: accepting failed, the listener is closed: $e", e) }
                        coroutineContext.cancel()
                    } finally {
                        server.close()
                        draining.complete()
                        connections.complete()
                        if (!fatal) connections.join()
                    }
                } finally {
                    releaseUnserved(server)
                }
            }
        acceptJob.invokeOnCompletion { cause ->
            cause?.let { socket.completeExceptionally(it) }
            latch.complete()
        }
        rootJob.invokeOnCompletion { selector.close() }
        return TcpServer(rootJob, acceptJob, socket, h3Endpoint, draining, connections, limits, selector)
    }
}

/**
 * Runs [line], a log line of the accept loop's last resort: what the application's logger throws is dropped (a virtual
 * machine error excepted), so a failing logger cannot carry the failure being reported out of the loop after all.
 */
internal inline fun logGuarded(line: () -> Unit) {
    try {
        line()
    } catch (e: Throwable) {
        if (e.isVirtualMachineError()) throw e
    }
}

/** The ALPN protocol ID of HTTP/2 over TLS (RFC 9113 section 3.2). */
internal const val H2_ALPN = "h2"

/** The ALPN protocol ID of HTTP/1.1 (RFC 7301 section 6), what a TLS client without ALPN speaks. */
internal const val HTTP11_ALPN = "http/1.1"

/**
 * The TLS configuration of a TCP connector: ALPN `h2` before `http/1.1` when `http2 { enabled }`
 * is set (the server picks by its own order, so a client that offers both gets HTTP/2, RFC 7301 section 3.2), else
 * `http/1.1` alone. A connector with `versions = TlsVersions.Tls12And13` offers `h2` over TLS 1.2 too: RFC 9113 section 9.2,
 * "Implementations of HTTP/2 MUST use TLS version 1.2 \[TLS12\] or higher", and the TLS 1.2 profile meets sections 9.2.1 and
 * 9.2.2 (compression and renegotiation off, a renegotiation attempt a connection error of type PROTOCOL_ERROR in [serveH2];
 * only ECDHE suites with an AEAD, none of them on the Appendix A list; groups of 255 bits and more, no finite-field DHE; and
 * TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 with P-256 for an RSA certificate). The handshake has no deadline of its own (`TlsConfig`'s
 * 10 s): it is part of the first request's head, which [KuicksilverApplicationEngine.Configuration.requestHeaderTimeout]
 * bounds from the accepted connection on. With the 10 s of its own a client on a slow, lossy path (200 ms, 5 % loss)
 * whose Finished needed retransmissions was cut at 10 s after it had sent its request, well inside the documented 30 s.
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal fun KuicksilverApplicationEngine.tcpTlsConfig(tls: KuicksilverTlsConnector): io.kuicksilver.tls.TlsConfig =
    tls.tlsConfig(if (configuration.http2.enabled) listOf(H2_ALPN, HTTP11_ALPN) else listOf(HTTP11_ALPN), Duration.INFINITE, quic = false)

/**
 * HTTP/3 is announced only where it is served (turned on together with the UDP listener), and as `http3Advertising` says at
 * the moment each response head goes out: `h3` under [Http3Advertising.On], `clear` (RFC 7838 section 3) otherwise.
 */
private fun KuicksilverApplicationEngine.http3AltSvc(port: Int): () -> String? {
    if (port !in h3Ports) return NO_ALT_SVC
    val h3 = http3AltSvcValue(port)
    return { if (advertising == Http3Advertising.On) h3 else ALT_SVC_CLEAR }
}

/**
 * The engine's `Alt-Svc` value for the connector on [port] (RFC 7838 section 3): `h3` on `http3 { altSvcPort }`, or on the
 * connector's own port, for `http3 { altSvcMaxAge }`.
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal fun KuicksilverApplicationEngine.http3AltSvcValue(port: Int): String =
    "h3=\":${configuration.http3.altSvcPort ?: port}\"; ma=${configuration.http3.altSvcMaxAge.inWholeSeconds}"

/**
 * With `http3 { required }`: the failure of a start whose connector (on [port], when it is known) cannot serve HTTP/3 for
 * [reason], thrown in place of the warning and the start without HTTP/3; null without the option.
 */
private fun KuicksilverApplicationEngine.http3RequiredFailure(
    port: Int?,
    reason: Throwable?,
): IllegalStateException? {
    if (!configuration.http3.required) return null
    val where = if (port != null && port != 0) " on port $port" else ""
    return IllegalStateException("http3 { required } is set, and HTTP/3 cannot be served$where: ${reason?.message}", reason)
}

/** [KuicksilverApplicationEngine.http3Status]: HTTP/3 is not served on [server]'s port, for [reason]. */
private fun KuicksilverApplicationEngine.recordH3NotServed(
    server: io.ktor.network.sockets.ServerSocket,
    l: KuicksilverApplicationEngine.Listener,
    reason: Throwable,
) {
    val port = (server.localAddress as? InetSocketAddress)?.port ?: l.config.port
    h3StatusList = h3StatusList + Http3Status(port, served = false, notServedFamily = null, reason = reason)
}

/**
 * The address family of a TCP peer (an IPv4-mapped IPv6 address, as a dual-stack listener reports IPv4 peers, counts as
 * IPv4); null when not known.
 */
internal fun peerFamily(remote: InetSocketAddress?): io.kuicksilver.quic.IpFamily? {
    val b = remote?.let { peerAddressBytes(it) } ?: return null
    if (b.size == 4) return io.kuicksilver.quic.IpFamily.V4
    for (i in 0 until 10) if (b[i].toInt() != 0) return io.kuicksilver.quic.IpFamily.V6
    return if (b[10].toInt() == -1 && b[11].toInt() == -1) io.kuicksilver.quic.IpFamily.V4 else io.kuicksilver.quic.IpFamily.V6
}

/** No `Alt-Svc` from the engine: plain HTTP, `altSvc = false`, or a port without HTTP/3. */
private val NO_ALT_SVC: () -> String? = { null }

/** RFC 7838 section 3: every alternative cached for the origin is invalidated. */
private const val ALT_SVC_CLEAR = "clear"

private suspend fun KuicksilverApplicationEngine.handleRequest(
    scope: H1RequestScope,
    request: Request,
    scheme: String,
    peer: List<Certificate>,
    authorityCheck: AuthorityCheck,
    altSvc: () -> String?,
    proxy: ProxyHeader?,
) {
    with(scope) {
        // final statuses the head alone determines, answered by the engine as over HTTP/2 and HTTP/3: no call is made, so
        // neither the application's routing nor its send pipeline (StatusPages, logging, compression) runs, and no 100 goes
        // out before them (RFC 9110 section 10.1.1)
        // RFC 9110 section 7.4: the target URI is the absolute-form, else the connection's scheme and Host (RFC 9112 section
        // 3.3); CONNECT's authority-form names a tunnel's destination, not an origin
        val target = h1Target(request.method.value, request.uri.toString(), fields[HttpHeaders.Host])
        val targetScheme = target.scheme ?: scheme
        val misdirected =
            when {
                target.withoutHost -> "421 Misdirected Request: the target URI of scheme $targetScheme names no host"
                request.method.value == "CONNECT" -> authorityCheck.connectRejection(target.authority)
                else -> authorityCheck.rejection(targetScheme, target.authority)
            }
        if (misdirected != null) {
            log.debug(misdirected)
            return respondFromEngine(scope, request, MisdirectedRequestStatus)
        }
        // forwarded from early data by a gateway and not replayable: 425, it cannot be made safe by waiting (RFC 8470 section 5.1)
        if (request.headers[EARLY_DATA_FIELD] != null &&
            !declaredReplayable(
                method = request.method.value,
                scheme = targetScheme,
                authority = target.authority,
                path = target.uri,
                fields = fields.flattenEntries(),
                remote = { clientAddress(remoteAddress?.let { InetSocketAddress(it.host, it.port) }, proxy) },
            )
        ) {
            return respondFromEngine(scope, request, HttpStatusCode.TooEarly)
        }
        configuration.h1BeforeApplicationForTest?.invoke()
        val handler = currentCoroutineContext().job
        withContext(userDispatcher) requestContext@{
            val call =
                H1Call(
                    applicationProvider(),
                    request,
                    input,
                    output,
                    engineDispatcher,
                    userDispatcher,
                    upgraded,
                    remoteAddress,
                    localAddress,
                    this@requestContext.coroutineContext,
                    scheme,
                    peer,
                    altSvc,
                    closing,
                    endsConnection,
                    fields,
                    configuration.webSockets.maxMessageSize,
                    upgradeInput,
                    stopping,
                )
            call.response.allowNonAsciiFieldValues = configuration.allowNonAsciiFieldValues
            call.handledBy(handler)
            clientClosed.tell = { call.tellClientClosed() }
            call.applyProxyHeader(proxy)
            events.emit("requestStarted") { requestStarted(HttpProtocolVersion.HTTP_1_1, call) }
            var failure: Throwable? = null
            try {
                addHandlerForExpectedHeader(call)
                run {
                    // RFC 9110 section 10.1.1: an HTTP/1.1 request with content and `Expect: 100-continue` gets "an immediate
                    // 100 (Continue) response" unless its head alone determines a final status (those went out before the
                    // application was asked: 400, 413, 431, 421, 425 above). Before, it went out only when the application first
                    // read the content, so a handler that waited before it decided held the client's content back
                    if (continueSent != null) {
                        // an interim response: not counted as the handler's (CountedOutput), so a final 400 may still
                        // follow it should the content prove malformed (RFC 9110 section 15.2)
                        val interim = "HTTP/1.1 100 Continue\r\n\r\n".encodeToByteArray()
                        io.kuicksilver.ktor.server.h1.continueInterimForTest
                            ?.invoke()
                        (output as? io.kuicksilver.ktor.server.h1.CountedOutput)?.writeInterim(interim) ?: run {
                            output.writeFully(interim)
                            output.flush()
                        }
                        continueSent.complete() // the body deadline starts now: the client sends the content after this
                    }
                    pipeline.execute(call)
                    // what the call phase ended quietly under the call's cancellation is still the call's failure, and so is the
                    // cancellation of a call its handler left unanswered
                    call.failureAfterPipeline()?.let { throw it }
                }
            } catch (error: Throwable) {
                failure = error
                // a call cancelled under its handler takes no answer (the call phase logged its failure)
                if (error !== call.keptCallFailure()) handleFailure(call, error)
            } finally {
                call.endForPlugins(!call.endedByItself(failure) && callIsGone(call, failure), pluginEndWait)
                events.emit("requestEnded") { requestEnded(HttpProtocolVersion.HTTP_1_1, call, failure) }
                call.release()
            }
        }
    }
}

/**
 * Runs the hook Ktor's `HttpRequestLifecycle` plugin leaves in a call for the client's close (`cancelCallOnClose`: it cancels
 * the call); whether there was one. The attributes are read while the call may still set some, as Ktor's own engines do: a
 * read that misses the hook, or fails, is made again ([io.kuicksilver.ktor.server.h1.ClientClosed]).
 */
@OptIn(io.ktor.utils.io.InternalAPI::class)
private fun io.ktor.server.application.ApplicationCall.tellClientClosed(): Boolean =
    runCatching { attributes.getOrNull(io.ktor.server.http.HttpRequestCloseHandlerKey)?.invoke() != null }.getOrDefault(false)

/**
 * Answers [request] with [status] and no content from the engine itself, the way the HTTP/2 and HTTP/3 paths answer it:
 * `Date` (RFC 9110 section 6.6.1), `Content-Length: 0`, and `Connection: close` when the connection ends after it (the
 * server stopping, or the request's own close, RFC 9112 section 9.6), which [H1RequestScope.endsConnection] reports to the
 * pipeline. Content the request carries is drained by the pipeline as for any response that left it unread.
 */
private suspend fun respondFromEngine(
    scope: H1RequestScope,
    request: Request,
    status: HttpStatusCode,
) {
    try {
        val close =
            scope.closing() || request.method.value == "CONNECT" || // RFC 9931 section 8: a refused CONNECT ends it
                requestEndsConnection(HttpProtocolVersion.parse(request.version), scope.fields.getAll(HttpHeaders.Connection).orEmpty())
        val head =
            "HTTP/1.1 ${status.value} ${status.description}\r\nDate: ${httpDateNow()}\r\nContent-Length: 0\r\n" +
                (if (close) "Connection: close\r\n" else "") + "\r\n"
        scope.output.writeStringUtf8(head)
        scope.output.flush()
        scope.endsConnection?.complete(close)
    } finally {
        scope.output.flushAndClose()
        request.release()
    }
}

// From Ktor CIO: an expectation other than 100-continue is answered 417 when the application reads the content (RFC 9110
// section 10.1.1, a MAY); `100 Continue` itself goes out at dispatch (handleRequest)
private fun addHandlerForExpectedHeader(call: H1Call) {
    val expectedHeaderPhase = PipelinePhase("ExpectedHeaderPhase")
    call.request.pipeline.insertPhaseBefore(ApplicationReceivePipeline.Before, expectedHeaderPhase)
    call.request.pipeline.intercept(expectedHeaderPhase) {
        val request = call.request
        val version = HttpProtocolVersion.parse(request.local.version)
        val expectHeader = request.headers[HttpHeaders.Expect]?.lowercase()
        val contentLength = request.headers[HttpHeaders.ContentLength]?.toLongOrNull()
        val hasBody = request.headers[HttpHeaders.TransferEncoding] != null || (contentLength != null && contentLength > 0)
        if (expectHeader == null || version == HttpProtocolVersion.HTTP_1_0 || !hasBody) return@intercept
        if (expectHeader != "100-continue") call.respond(message = HttpStatusCode.ExpectationFailed)
    }
}

// the IP literal, as over HTTP/2 and HTTP/3: `hostname` is a reverse DNS lookup on the JVM and Android (per connection, on
// the accept path); Ktor's Netty and CIO engines report the literal as remoteAddress too. Not a NetworkAddress ([H1Address])
@OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
private fun SocketAddress.toH1Address(): H1Address? =
    (this as? InetSocketAddress)?.let {
        H1Address(it.ipLiteral(), it.port)
    }

/** The pause after the first of consecutive failed accepts; it doubles per failure up to [ACCEPT_BACKOFF_MAX]. */
internal val ACCEPT_BACKOFF_MIN: Duration = 5.milliseconds

/** The longest pause between failed accepts. */
internal val ACCEPT_BACKOFF_MAX: Duration = 1.seconds

/**
 * Accepts connections and hands each to [serve] until cancelled. A failed [accept] (EMFILE or ENFILE with the
 * descriptor table full, ENOBUFS, ENOMEM) is reported to [onError] with the pause that follows it: 5 ms, doubling per
 * consecutive failure up to 1 s, and back to 5 ms after the next successful accept, as Go's `net/http` `Server.Serve`
 * does for temporary accept errors. Retrying at once spins at full CPU for as long as the condition lasts. A failure
 * while [isClosed] (the listening socket was closed) is rethrown at once; cancellation ends the loop during a pause too.
 *
 * [limits] bound what is accepted, cheapest check first: a slot of `tcp { maxConnections }` is taken before [accept] (none free:
 * the loop waits and the OS backlog holds new clients), then right after it the client's address ([ipKeyOf]) is counted
 * against `tcp { maxConnectionsPerIp }`; a client over it goes to [refuse], which closes it, and is never served. A client
 * handed to [serve] comes with its [TcpLease], which [serve] sees released once the client's socket is released and its
 * connection is over ([TcpLease.releaseAfter]); a failed or cancelled accept, a refusal, and a [serve] that throws give the slot back here.
 */
internal suspend fun <S : Any> acceptLoop(
    accept: suspend () -> S,
    isClosed: () -> Boolean,
    onError: (IOException, Duration) -> Unit,
    limits: TcpLimits = TcpLimits(Int.MAX_VALUE, null),
    ipKeyOf: (S) -> String? = { null },
    refuse: (S) -> Unit = {},
    serve: suspend (S, TcpLease) -> Unit,
): Nothing {
    var pause = Duration.ZERO
    while (true) {
        limits.awaitSlot()
        val client =
            try {
                accept()
            } catch (e: IOException) {
                limits.cancelSlot()
                if (isClosed()) throw e
                pause = if (pause == Duration.ZERO) ACCEPT_BACKOFF_MIN else (pause * 2).coerceAtMost(ACCEPT_BACKOFF_MAX)
                onError(e, pause)
                delay(pause)
                continue
            } catch (e: Throwable) {
                limits.cancelSlot()
                throw e
            }
        pause = Duration.ZERO
        val lease = limits.lease()
        // an address that cannot be read (the peer is gone already) is not counted per address
        val key =
            try {
                ipKeyOf(client)
            } catch (_: Exception) {
                null
            }
        if (!limits.admit(lease, key)) {
            try {
                refuse(client)
            } finally {
                lease.release()
            }
            continue
        }
        try {
            serve(client, lease)
        } catch (e: Throwable) {
            lease.release()
            throw e
        }
    }
}

/**
 * [withTimeoutOrNull] that loses nothing [block] made: kotlinx's drops the block's result when the deadline fires while
 * the block finishes its last non-suspending steps, or when the caller is cancelled as it resumes (its KDoc: "the timeout
 * event is asynchronous with respect to the code running in the block"). Such a result goes to [release]; null after the
 * deadline, and the caller's cancellation is rethrown.
 */
internal suspend fun <T : Any> withTimeoutOrRelease(
    timeout: Duration,
    release: (T) -> Unit,
    block: suspend () -> T,
): T? {
    var made: T? = null
    val result =
        try {
            withTimeoutOrNull(timeout) { block().also { made = it } }
        } catch (e: Throwable) {
            made?.let(release)
            throw e
        }
    if (result == null) made?.let(release)
    return result
}

/**
 * Launches [block] even when this scope is already cancelled ([CoroutineStart.ATOMIC]), and then runs [onCancelled]
 * instead of it: what the caller handed over (an accepted socket) is released either way. A plain `launch` on a cancelled
 * scope never runs its body, nor a `finally` in it. [onLaunched] gets the coroutine's job right after the launch, which may
 * be over by then.
 */
internal fun CoroutineScope.launchOrElse(
    onCancelled: () -> Unit,
    onLaunched: (Job) -> Unit = {},
    block: suspend CoroutineScope.() -> Unit,
): Job =
    @OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class)
    launch(start = CoroutineStart.ATOMIC) {
        if (!isActive) {
            onCancelled()
            return@launch
        }
        block()
    }.also(onLaunched)

/**
 * Closes [sock] gracefully (what was written is still sent, then TLS `close_notify` and FIN) for as long as the drain
 * makes progress, and aborts it with [abort] once nothing has moved for [stall]: a slow reader's last response is never
 * cut short, a client that reads nothing cannot hold the descriptor. The engine owns this bound (its sockets have none of
 * their own, `setCloseTimeout(null)` at accept): progress is [progress] (the bytes the kernel has taken, `bytesSent`),
 * looked at every [poll]; where it is not known, [stall] bounds the whole close. A cancelled caller (the engine's hard
 * stop) aborts at once. Returns once the socket's job has completed, which is when its descriptor is released, or after
 * at most [ABORT_WAIT] more, so the engine reports a connection closed only when it is.
 */
internal suspend fun closeWithin(
    sock: Socket,
    abort: () -> Unit,
    stall: Duration,
    progress: () -> Long? = { sock.bytesSent },
    poll: Duration = minOf(CLOSE_POLL, stall),
) {
    sock.close()
    val closed =
        try {
            drainedWhileMoving(sock, stall, progress, poll)
        } catch (_: CancellationException) {
            false
        }
    if (closed) return
    abort()
    val released = withContext(NonCancellable) { withTimeoutOrNull(ABORT_WAIT) { sock.socketContext.join() } } != null
    if (!released) sock.socketContext.cancel() // the last resort; the descriptor may then wait for the loops to notice
}

/** Waits for [sock] to close; false once [progress] has not moved for [stall] (counted in steps of [poll]). */
private suspend fun drainedWhileMoving(
    sock: Socket,
    stall: Duration,
    progress: () -> Long?,
    poll: Duration,
): Boolean {
    var last = progress()
    var quiet = Duration.ZERO
    while (true) {
        if (withTimeoutOrNull(poll) { sock.socketContext.join() } != null) return true
        val now = progress()
        if (now == null || now == last) {
            quiet += poll
            if (quiet >= stall) return false
        } else {
            last = now
            quiet = Duration.ZERO
        }
    }
}

/**
 * Stops [connection]'s response writer before its socket closes. The pipeline ends before the writer only when it was
 * cancelled (the server's hard stop, the engine's own bound): the writer may then still be inside a write of the
 * response it streams, and the socket's close ends the write channel with ktor-io's close(), which moves the channel's
 * write buffer to the socket's writer unsynchronized against that write. The two change one kotlinx-io Buffer at once, and
 * a segment of kotlinx-io's pool (the process's, on the JVM and Android) can be recycled while the write still fills it:
 * another connection's buffer may then take it. The writer is cancelled and awaited (it ends at its next flush, each
 * bounded by [bound], the send-stall deadline), and what it ends the output with is its own: a cancelled writer fails the
 * output, and the cut response ends with a reset, over TLS with an alert or, where there is none to send, close_notify (RFC
 * 9846 section 6.1), never with its last chunk or byte (RFC 9112 section 8). A writer still running past [bound] is cut off the same way, with a failure and without the move.
 */
internal suspend fun stopH1Writer(
    connection: H1Connection,
    bound: Duration,
) {
    val writer = connection.writer ?: return
    stopWriterBeforeClose(writer, connection.output, bound, IOException("the connection is closing: the response was cut"))
}

/** How often [closeWithin] looks at a closing socket's progress. */
private val CLOSE_POLL: Duration = 1.seconds

/** How long [closeWithin] waits for an aborted socket to release its descriptor. */
private val ABORT_WAIT: Duration = 3.seconds

/** [KuicksilverServerEventListener.connectionRefused] reason: the client's address holds `tcp { maxConnectionsPerIp }` connections. */
internal const val REFUSED_PER_IP = "per-IP limit"

/** [KuicksilverServerEventListener.connectionRefused] reason: the client's address serves an `http2 { repeatOffenderPenalty }`. */
internal const val REFUSED_REPEAT_OFFENDER = "HTTP/2 repeat offender"

/** [KuicksilverServerEventListener.connectionRefused] reason: a peer outside a PROXY protocol connector's trusted sources. */
internal const val REFUSED_PROXY_UNTRUSTED = "PROXY protocol untrusted source"

/** [KuicksilverServerEventListener.connectionRefused] reason: no valid PROXY protocol header within its limits. */
internal const val REFUSED_PROXY_HEADER = "PROXY protocol header"

/**
 * Reads the PROXY protocol header of [client] from [input] within [ProxyProtocolConfig.headerWait]: [config]'s
 * `headerTimeout`, cut to what is left of the request-head deadline [headerTimeout] counted from [accepted] (at least 3 s at
 * accept: the engine starts a PROXY connector only with such a deadline); null after closing the connection when it has no valid header in time (section 2.1: "Any sequence which does not
 * exactly match the protocol must be discarded and cause the receiver to abort the connection."). The abort resets the connection: a proxy sees the refusal at once, and nothing
 * the peer sent is answered.
 */
private suspend fun KuicksilverApplicationEngine.readProxyHeaderOrClose(
    client: Socket,
    input: ByteReadChannel,
    config: ProxyProtocolConfig,
    headerTimeout: Duration,
    accepted: TimeMark,
    remote: InetSocketAddress?,
): ProxyHeader? {
    val within = config.headerWait(headerTimeout - accepted.elapsedNow())
    val failure =
        try {
            // a header read as the deadline fires is the header (completedWithin keeps a result that withTimeoutOrNull drops)
            completedWithin(within) { input.readProxyHeader(config.maxHeaderSize) }?.let { return it }
            ProxyProtocolException("no complete PROXY protocol header within $within")
        } catch (e: CancellationException) {
            client.abort()
            throw e
        } catch (e: Exception) {
            e
        }
    client.abort()
    log.debug("Closed a connection from ${peerForLog(remote, null)}: ${failure.message}")
    events.emit("connectionRefused") { connectionRefused(HttpProtocolVersion.HTTP_1_1, remote, REFUSED_PROXY_HEADER) }
    return null
}

/**
 * The warning for the connections closed at accept for one reason (an address under an HTTP/2 penalty, [RepeatOffenders];
 * an address at `tcp { maxConnectionsPerIp }`, [TcpLimits]; an untrusted PROXY protocol source), rate-limited by a
 * [RateLimitedLog] per reason: a flooding client reconnects as fast as it can, and a line per refusal would flood the log
 * in its place. [leftOut] is what the log left out since its last line.
 */
internal fun refusalLine(
    who: String,
    why: String,
    leftOut: Int,
): String = "Refused a connection from $who: $why" + if (leftOut > 0) " ($leftOut more since the last report)" else ""

/** At most one accept-failure warning, and one per reason of [refusalLine], per this interval. */
internal val ACCEPT_FAILURE_LOG_INTERVAL: Duration = 10.seconds

/**
 * The warning for an accept failure, rate-limited by a [RateLimitedLog]: with the descriptor table full they come every
 * second (the longest pause of [acceptLoop]) for as long as it lasts, and a line each would flood the log.
 */
internal fun acceptFailureLine(
    e: IOException,
    pause: Duration,
    leftOut: Int,
): String = "Accept failed: $e; retrying in $pause" + if (leftOut > 0) " ($leftOut more failures since the last report)" else ""
