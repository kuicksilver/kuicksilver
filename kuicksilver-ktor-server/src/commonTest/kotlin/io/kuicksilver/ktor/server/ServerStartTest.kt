// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.http.HttpProtocolVersion
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.application.ApplicationStopPreparing
import io.ktor.server.application.ServerReady
import io.ktor.server.application.serverConfig
import io.ktor.server.engine.applicationEnvironment
import io.ktor.server.engine.embeddedServer
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.util.logging.KtorSimpleLogger
import io.ktor.util.logging.Logger
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.http3Request
import io.kuicksilver.ktor.network.bindTcp
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.tls.ClientAuth
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.coroutines.CoroutineContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** What a start owns: each connector's own TLS on both its ports, nothing left bound by a failed start, a stop that keeps its grace period. */
class ServerStartTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun KuicksilverApplicationEngine.Configuration.connector(auth: ClientAuth) =
        tlsConnector {
            host = "127.0.0.1"
            port = 0
            tls {
                identity = ServerFixtures.identity()
                clientAuth = auth
                if (auth != ClientAuth.None) clientTrust = TrustConfig.AnchoredCa(listOf(ServerFixtures.testCa))
            }
        }

    private fun causes(e: Throwable) = generateSequence(e) { it.cause }.toList()

    /** Whether [this] was closed and its sockets released already: joining it then returns without suspending. Closes it otherwise. */
    private suspend fun Http3Endpoint.wasReleased(): Boolean =
        coroutineScope {
            val join = launch(start = CoroutineStart.UNDISPATCHED) { closeAndJoin() }
            join.isCompleted
        }

    /** Client certificates asked for on one port only: the HTTP/3 side of each port has its own connector's policy. */
    @Test fun everyConnectorsHttp3PortHasItsOwnTls() =
        h3ServerTest {
            val policies = MutableStateFlow(emptyMap<Int, ClientAuth>())
            val order = listOf(ClientAuth.None, ClientAuth.Required, ClientAuth.Optional)
            val server =
                kuicksilverServer(null, configure = {
                    order.forEach { connector(it) }
                    http3Bind = { a, c, s ->
                        Http3Endpoint.bind(a, c, s).also { e ->
                            policies.update { it + (e.localAddress.port to c.server!!.tls.clientAuth) }
                        }
                    }
                }) {}
            server.startSuspend(false)
            try {
                assertEquals(order, server.engine.resolvedConnectors().map { policies.value[it.port] })
            } finally {
                server.stopSuspend(0, 5_000)
            }
        }

    /**
     * A TLS configuration the QUIC side refuses (here 0-RTT next to client certificates) fails the start before the
     * connector binds anything: the reason is the configuration, although the TCP port is taken too.
     */
    @Test fun negative_aTlsConfigurationQuicRefusesFailsTheStartBeforeItsPortIsBound() =
        h3ServerTest {
            val selector = SelectorManager(Dispatchers.IO)
            val held = bindTcp(selector, "127.0.0.1", 0)
            try {
                val server =
                    kuicksilverServer(CapturedLog(), configure = {
                        tlsConnector {
                            host = "127.0.0.1"
                            port = (held.localAddress as InetSocketAddress).port
                            tls {
                                identity = ServerFixtures.identity()
                                clientAuth = ClientAuth.Required
                                clientTrust = TrustConfig.AnchoredCa(listOf(ServerFixtures.testCa))
                            }
                        }
                        http3 { earlyData { enabled = true } }
                    }) {}
                val e = assertFails { server.startSuspend(false) }
                assertTrue(causes(e).any { it is IllegalArgumentException && "acceptEarlyData" in it.message.orEmpty() }, "$e")
            } finally {
                held.close()
                selector.close()
            }
        }

    /**
     * Two connectors, the first of which fails the start while the second is where [second] puts it. Whatever that is, the
     * start has released the second's HTTP/3 endpoint when it throws, so that a corrected start can bind the port again.
     * [failing]: the place of the failing connector in the list, since the engine waits for its connectors in that order.
     */
    private suspend fun failedStart(
        failing: Int,
        second: suspend (reached: CompletableDeferred<Unit>, bind: suspend () -> Http3Endpoint) -> Http3Endpoint,
    ) {
        val reached = CompletableDeferred<Unit>()
        val bound = CompletableDeferred<Http3Endpoint>()
        val log = CapturedLog()
        val server =
            kuicksilverServer(log, configure = {
                val order = listOf(ClientAuth.Optional)
                (order.take(failing) + ClientAuth.None + order.drop(failing)).forEach { connector(it) }
                http3Bind = { a, c, s ->
                    if (c.server!!.tls.clientAuth == ClientAuth.None) {
                        reached.await()
                        throw IllegalStateException("this connector cannot bind")
                    }
                    second(reached) { Http3Endpoint.bind(a, c, s) }.also { bound.complete(it) }
                }
            }) {}
        val e = assertFails { server.startSuspend(false) }
        assertTrue(causes(e).any { it.message == "this connector cannot bind" }, "$e")
        assertTrue(bound.await().wasReleased(), "the endpoint was still open when the start threw")
        // and the TCP socket of the pair: its port binds again
        val selector = SelectorManager(Dispatchers.IO)
        try {
            bindTcp(selector, "127.0.0.1", bound.await().localAddress.port).close()
        } finally {
            selector.close()
        }
        assertTrue(log.lines.none { "was not released" in it.message }, "${log.lines}")
    }

    /** A bind does not notice that its connector was cancelled meanwhile: it returns an endpoint that serves. */
    @Test fun negative_aFailedStartReleasesTheEndpointOfAConnectorThatIsStillBinding() =
        h3ServerTest {
            failedStart(failing = 0) { reached, bind ->
                reached.complete(Unit)
                try {
                    awaitCancellation()
                } catch (_: CancellationException) {
                    withContext(NonCancellable) { bind() }
                }
            }
        }

    /** The endpoint of a connector that waits for the others, or that serves already (listed first). */
    @Test fun negative_aFailedStartReleasesTheEndpointOfAConnectorThatIsBound() =
        h3ServerTest {
            for (failing in 0..1) failedStart(failing) { reached, bind -> bind().also { reached.complete(Unit) } }
        }

    /** A stop whose grace period ran out before the start was done releases what the start still bound. */
    @Test fun negative_aStopDuringTheStartReleasesTheEndpointThatWasBeingBound() =
        h3ServerTest {
            val reached = CompletableDeferred<Unit>()
            val bound = CompletableDeferred<Http3Endpoint>()
            val server =
                kuicksilverServer(CapturedLog(), configure = {
                    connector(ClientAuth.None)
                    http3Bind = { a, c, s ->
                        reached.complete(Unit)
                        try {
                            awaitCancellation()
                        } catch (_: CancellationException) {
                            withContext(NonCancellable) { Http3Endpoint.bind(a, c, s) }.also { bound.complete(it) }
                        }
                    }
                }) {}
            coroutineScope {
                val start = async { runCatching { server.startSuspend(false) } }
                reached.await()
                server.engine.stopSuspend(0, 20_000)
                assertTrue(start.await().isFailure)
            }
            assertTrue(bound.await().wasReleased(), "the endpoint was still open when the stop returned")
        }

    /** The server's job is cancelled once its last connector is up, and nothing the start does from there on suspends. */
    @Test fun negative_aStartCancelledAfterItsLastConnectorFails() =
        h3ServerTest {
            val parent = Job()
            val bound = CompletableDeferred<Http3Endpoint>()
            val log =
                object : Logger by CapturedLog() {
                    override fun info(message: String) {
                        if ("HTTP/3 advertised" in message) parent.cancel()
                    }
                }
            val server =
                embeddedServer(
                    Kuicksilver,
                    serverConfig(applicationEnvironment { this.log = log }) { parentCoroutineContext = parent },
                    configure = {
                        connector(ClientAuth.None)
                        http3Bind = { a, c, s -> Http3Endpoint.bind(a, c, s).also { bound.complete(it) } }
                    },
                )
            val e = assertFails { server.startSuspend(false) }
            assertTrue(parent.isCancelled && e is CancellationException, "$e")
            server.stopSuspend(0, 5_000)
            assertTrue(bound.await().wasReleased(), "the endpoint was still open when the stop returned")
        }

    /** Hands every block to the default dispatcher, after [onDispatch]. */
    private class Watched(
        private val onDispatch: () -> Unit,
    ) : CoroutineDispatcher() {
        override fun dispatch(
            context: CoroutineContext,
            block: Runnable,
        ) {
            onDispatch()
            Dispatchers.Default.dispatch(context, block)
        }
    }

    /**
     * The accept loop begins once its listener is there to take connections: clients may complete their handshake as soon
     * as the port is bound, and the first of them is waiting when the loop starts.
     */
    @Test fun theHttp3ListenerIsRegisteredBeforeItsAcceptLoopRuns() =
        h3ServerTest {
            val opened = CompletableDeferred<Unit>()
            val engine =
                kuicksilverServer(null, configure = {
                    observability {
                        eventListener =
                            object : KuicksilverServerEventListener() {
                                override fun connectionOpened(
                                    protocol: HttpProtocolVersion,
                                    remote: InetSocketAddress?,
                                ) {
                                    opened.complete(Unit)
                                }
                            }
                    }
                }) {}.engine
            val connector =
                testConnector {
                    host = "127.0.0.1"
                    tls { identity = ServerFixtures.identity() }
                }
            val config = QuicEndpointConfig.Builder().apply { server = QuicServerConfig.Builder(connector.tlsConfig(listOf("h3"))).build() }
            val endpoint = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0), config.build())
            val client = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
            val registered = MutableStateFlow(emptyList<Int>())
            val scope = CoroutineScope(Job() + Watched { registered.update { it + engine.h3ListenersForProbe.size } })
            try {
                val port = endpoint.localAddress.port
                client.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                val listener = engine.startHttp3(scope, connector, endpoint, port)
                opened.await()
                assertEquals(1, registered.value.first(), "listeners registered when the accept loop was first dispatched")
                assertEquals(1, listener.size(), "the client that was waiting")
            } finally {
                client.close()
                endpoint.closeAndJoin()
                scope.cancel()
            }
        }

    /**
     * What a subscriber of the application throws is logged (and what the logger throws then is dropped): the start still
     * returns, and the stop still gives the calls in flight their grace period, on every protocol.
     */
    @Test fun negative_aSubscriberThatThrowsKeepsTheGracePeriodOfCallsInFlight() =
        h3ServerTest {
            val captured = CapturedLog()
            val failing =
                object : Logger by KtorSimpleLogger("io.kuicksilver.test") {
                    override fun error(
                        message: String,
                        cause: Throwable,
                    ): Unit = throw IllegalStateException("logger down")
                }
            for (log in listOf(captured, failing)) {
                val uncaught = MutableStateFlow(emptyList<Throwable>())
                val inHandler = List(2) { CompletableDeferred<Unit>() }
                val raised = CompletableDeferred<Unit>()
                val finish = CompletableDeferred<Unit>()
                val properties =
                    serverConfig(applicationEnvironment { this.log = log }) {
                        parentCoroutineContext = CoroutineExceptionHandler { _, e -> uncaught.update { it + e } }
                        module {
                            monitor.subscribe(ServerReady) { throw IllegalStateException("registry down at the start") }
                            monitor.subscribe(ApplicationStopPreparing) {
                                raised.complete(Unit)
                                throw IllegalStateException("registry down at the stop")
                            }
                            routing {
                                get("/{n}") {
                                    inHandler[call.parameters["n"]!!.toInt()].complete(Unit)
                                    finish.await()
                                    call.respondText("ok")
                                }
                            }
                        }
                    }
                val server = embeddedServer(Kuicksilver, properties) { connector(ClientAuth.None) }
                server.startSuspend(false)
                val port =
                    server.engine
                        .resolvedConnectors()
                        .single()
                        .port
                val client = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                try {
                    coroutineScope {
                        val h1 = async { rawHttp(port, "GET /0 HTTP/1.1\r\nHost: server.test\r\n\r\n") }
                        val c = client.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                        val h3 = async { c.request(http3Request("GET", "server.test", "/1")).status }
                        inHandler.forEach { it.await() }
                        val stop = async { server.engine.stopSuspend(20_000, 30_000) }
                        raised.await()
                        finish.complete(Unit)
                        assertTrue(h1.await().endsWith("ok"))
                        assertEquals(200, h3.await())
                        c.close()
                        stop.await()
                    }
                } finally {
                    client.close()
                }
                assertFalse(server.engine.stopWasForcedForTest, "the stop ended by itself")
                assertEquals(emptyList(), uncaught.value)
            }
            val logged = captured.lines.filter { it.level == "ERROR" }.map { it.cause?.message }
            assertEquals(listOf<String?>("registry down at the start", "registry down at the stop"), logged)
        }
}
