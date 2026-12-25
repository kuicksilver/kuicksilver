// Copyright 2014-2025 JetBrains s.r.o and contributors. Use of this source code is governed by the Apache 2.0 license.
// Modifications Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
// Adapted from Ktor 3.6.0 ktor-server/ktor-server-test-base (BaseTest, EngineTestBase, EngineTestBaseJvm): the server under test
// is embeddedServer(Kuicksilver) with a cleartext and a TLS connector (HTTP/1.1, HTTP/2 and HTTP/3 on the TLS port); the client is
// HttpClient(Kuicksilver) with the test CA, over HTTP/1.1 (cleartext and TLS), HTTP/2 or HTTP/3 depending on [protocol]. Common code, so
// the suites run on every target; the JVM reads Ktor's @Http1Only/@Http2Only markers by reflection (testMarkers).
package io.kuicksilver.ktor.server.contract

import io.ktor.client.HttpClient
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.prepareRequest
import io.ktor.client.statement.HttpResponse
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.takeFrom
import io.ktor.server.application.Application
import io.ktor.server.application.install
import io.ktor.server.application.serverConfig
import io.ktor.server.engine.ApplicationEngine
import io.ktor.server.engine.ApplicationEngineFactory
import io.ktor.server.engine.EmbeddedServer
import io.ktor.server.engine.applicationEnvironment
import io.ktor.server.engine.connector
import io.ktor.server.engine.embeddedServer
import io.ktor.server.routing.Route
import io.ktor.server.routing.RoutingRoot
import io.ktor.util.logging.KtorSimpleLogger
import io.ktor.util.logging.Logger
import io.kuicksilver.ktor.client.Http3Discovery
import io.kuicksilver.ktor.server.KuicksilverApplicationEngine
import io.kuicksilver.ktor.server.TestCerts
import io.kuicksilver.ktor.server.quicServerExpected
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.TlsIdentity
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.update
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import io.kuicksilver.ktor.client.Kuicksilver as KuicksilverClient

/** The `@Http1Only`/`@Http2Only` markers of the running test method: read by reflection on the JVM, none elsewhere. */
internal expect fun EngineTestBase<*, *>.testMarkers(): Set<String>

/** Skips the running test: a JUnit assumption on the JVM (reported as skipped); elsewhere the test passes without running. */
internal expect fun skipTest(reason: String)

/** How the suite talks to the server. */
enum class ContractProtocol { H1, H2, H3 }

/** Thrown on purpose by a test route; not reported as an unhandled failure (Ktor's `ExpectedTestException`). */
class ExpectedTestException(
    message: String,
) : Throwable(message)

val DEFAULT_TEST_TIMEOUT: Duration = 1.seconds * 60
const val DEFAULT_RETRIES: Int = 1

@OptIn(ExperimentalAtomicApi::class)
abstract class EngineTestBase<TEngine : ApplicationEngine, TConfiguration : ApplicationEngine.Configuration>(
    val applicationEngineFactory: ApplicationEngineFactory<TEngine, TConfiguration>,
) : CoroutineScope {
    /** The protocol of [withUrl]; the HTTP/2 and HTTP/3 suites override it. */
    protected open val protocol: ContractProtocol = ContractProtocol.H1

    private var testJob = Job()
    override val coroutineContext: CoroutineContext get() = testJob + Dispatchers.IO.limitedParallelism(32)

    @Target(AnnotationTarget.FUNCTION)
    @Retention
    annotation class Http2Only

    @Target(AnnotationTarget.FUNCTION)
    @Retention
    annotation class Http1Only

    protected var port: Int = 0
    protected var sslPort: Int = 0
    protected var server: EmbeddedServer<TEngine, TConfiguration>? = null
    protected var enableHttp2: Boolean = false
    protected var enableSsl: Boolean = true
    protected var enableCertVerify: Boolean = false
    val testLog: Logger = KtorSimpleLogger("io.kuicksilver.test.EngineTestBase")
    open val timeout: Duration = DEFAULT_TEST_TIMEOUT

    private val unhandled = AtomicReference(emptyList<Throwable>())

    fun collectUnhandledException(error: Throwable) {
        unhandled.update { it + error }
    }

    /**
     * Resets everything a test may have changed on this instance. JUnit builds a fresh instance per test, but the
     * Kotlin/Native runner keeps one instance per test case and reuses it under `--ktest_repeat`: a test that set
     * [enableSsl] to false would otherwise start its next run without the TLS connector while [sslPort] still names the
     * closed one, and the HTTP/3 client would dial a dead port until its handshake timeout.
     */
    @BeforeTest open fun beforeTest() {
        testJob = Job()
        server = null
        port = 0
        sslPort = 0
        enableHttp2 = false
        enableSsl = true
        enableCertVerify = false
    }

    @AfterTest open fun afterTest() {
        try {
            server?.stop(0, 500)
        } finally {
            testJob.cancel()
        }
    }

    /**
     * Ktor's `runTest`: real time, a timeout, retries. Skips `@Http2Only` tests ([http2Only] in common code: the one there
     * is, in Ktor's suites, tests server push, which the engine does not offer on any protocol), `@Http1Only` ones
     * ([http1Only]) over HTTP/2 and HTTP/3, and the HTTP/3 suites where no QUIC server can run (Native without the
     * accelerated UDP transport, ADR-0006).
     */
    fun runTest(
        timeout: Duration = this.timeout,
        retries: Int = DEFAULT_RETRIES,
        http1Only: Boolean = false,
        http2Only: Boolean = false,
        block: suspend CoroutineScope.() -> Unit,
    ) {
        val markers = testMarkers()
        if (http2Only || "Http2Only" in markers) return skipTest("HTTP/2 server push is not supported by Kuicksilver")
        if ((http1Only || "Http1Only" in markers) && protocol != ContractProtocol.H1) return skipTest("HTTP/1.1-only test")
        if (protocol == ContractProtocol.H3 && !quicServerExpected) return skipTest("no QUIC server here")
        var last: Throwable? = null
        for (attempt in 0..retries) {
            unhandled.store(emptyList())
            last = runCatching { runBlocking { withTimeout(timeout) { withContext(Dispatchers.IO) { block() } } } }.exceptionOrNull()
                ?: unhandled.load().firstOrNull()?.let { AssertionError("unhandled server exception", it) }
            if (last == null) return
            server?.stop(0, 500)
            server = null
        }
        throw last!!
    }

    protected open fun createServer(
        log: Logger? = null,
        parent: CoroutineContext = EmptyCoroutineContext,
        module: Application.() -> Unit,
    ): EmbeddedServer<TEngine, TConfiguration> {
        val environment =
            applicationEnvironment {
                val delegate = KtorSimpleLogger("io.kuicksilver.test")
                this.log = log ?: object : Logger by delegate {
                    override fun error(
                        message: String,
                        cause: Throwable,
                    ) {
                        if (cause is ExpectedTestException) return
                        collectUnhandledException(cause)
                        delegate.error(message, cause)
                    }
                }
            }
        val properties =
            serverConfig(environment) {
                parentCoroutineContext = parent
                module(module)
            }
        return embeddedServer(applicationEngineFactory, properties) {
            shutdownGracePeriod = 1000
            shutdownTimeout = 1000
            connector {
                host = "127.0.0.1"
                port = 0
            }
            if (enableSsl) {
                (this as KuicksilverApplicationEngine.Configuration).tlsConnector {
                    tls { identity = TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf()) }
                    host = "127.0.0.1"
                    port = 0
                }
                // the H1 suites drive HTTP/1.1 over TLS too: with HTTP/2 on (the default since 0.3.0) the client's ALPN
                // would pick it there. The H2 suites (ContractProtocol.H2) test it, on the TLS port
                if (protocol == ContractProtocol.H1) (this as KuicksilverApplicationEngine.Configuration).http2 { enabled = false }
            }
            configure(this)
        }
    }

    protected open fun configure(configuration: TConfiguration) {}

    protected open fun plugins(
        application: Application,
        routingConfig: Route.() -> Unit,
    ) {
        application.install(RoutingRoot, routingConfig)
    }

    protected suspend fun createAndStartServer(
        log: Logger? = null,
        parent: CoroutineContext = EmptyCoroutineContext,
        routingConfigurer: Route.() -> Unit,
    ): EmbeddedServer<TEngine, TConfiguration> {
        val server = createServer(log, parent) { plugins(this, routingConfigurer) }
        val failures = startServer(server)
        if (failures.isNotEmpty()) {
            server.stop(1, 1)
            throw AssertionError("server failed to start", failures.first())
        }
        return server
    }

    protected suspend fun startServer(server: EmbeddedServer<TEngine, TConfiguration>): List<Throwable> {
        this.server = server
        return try {
            server.startSuspend(wait = false)
            val connectors = server.engine.resolvedConnectors()
            port = connectors[0].port
            if (connectors.size > 1) sslPort = connectors[1].port
            emptyList()
        } catch (t: Throwable) {
            listOf(t)
        }
    }

    private fun client(discovery: Http3Discovery?): HttpClient =
        HttpClient(KuicksilverClient) {
            followRedirects = false
            expectSuccess = false
            install(HttpTimeout) { requestTimeoutMillis = 30_000 }
            engine {
                tls { trust = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa))) }
                http3 { discovery?.let { this.discovery = it } ?: run { enabled = false } }
            }
        }

    /**
     * Over HTTP/1.1: cleartext, then TLS (as Ktor does with `enableSsl`); over HTTP/2 and HTTP/3: the TLS port only. A suite
     * checks that its answers came over its protocol: a client that fell back to HTTP/1.1 would run the HTTP/1.1 suite a
     * second time under its name.
     */
    protected suspend fun withUrl(
        path: String,
        builder: suspend HttpRequestBuilder.() -> Unit = {},
        block: suspend HttpResponse.(Int) -> Unit,
    ) {
        withClient { url, port ->
            prepareRequest {
                this.url.takeFrom(url + path)
                builder()
            }.execute {
                it.assertProtocol()
                block(it, port)
            }
        }
    }

    /**
     * Runs [block] for each connector [withUrl] asks, with a client for all of its requests, the connector's URL without a
     * path and its port: requests at the same time share one HTTP/2 or HTTP/3 connection.
     */
    protected suspend fun withClient(block: suspend HttpClient.(url: String, port: Int) -> Unit) {
        val cleartext = protocol == ContractProtocol.H1
        val discovery = if (protocol == ContractProtocol.H3) Http3Discovery.H3Only else null
        if (cleartext) client(discovery).use { it.block("http://127.0.0.1:$port", port) }
        if (!cleartext || enableSsl) client(discovery).use { it.block("https://127.0.0.1:$sslPort", sslPort) }
    }

    /** This answer came over the suite's [protocol]. */
    protected fun HttpResponse.assertProtocol() {
        val expected =
            when (protocol) {
                ContractProtocol.H1 -> HttpProtocolVersion.HTTP_1_1
                ContractProtocol.H2 -> HttpProtocolVersion.HTTP_2_0
                ContractProtocol.H3 -> HttpProtocolVersion.HTTP_3_0
            }
        kotlin.test.assertEquals(expected, version, "an answer in the suite of $protocol")
    }
}
