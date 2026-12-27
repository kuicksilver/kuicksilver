// Copyright 2014-2025 JetBrains s.r.o and contributors. Use of this source code is governed by the Apache 2.0 license.
// Modifications Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
// The parts of Ktor 3.6.0 ktor-client-test-base (ClientLoader, CommonClientTestUtils) and ktor-test-server (ClientTestServer)
// the vendored tests use, re-implemented over the Kuicksilver engine: every test runs once over HTTP/1.1 and once over HTTP/3.
package io.kuicksilver.ktor.client.contract

import io.ktor.client.HttpClient
import io.ktor.client.HttpClientConfig
import io.ktor.client.engine.HttpClientEngineConfig
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.install
import io.ktor.server.application.serverConfig
import io.ktor.server.engine.applicationEnvironment
import io.ktor.server.engine.connector
import io.ktor.server.engine.embeddedServer
import io.ktor.server.request.header
import io.ktor.server.request.receiveText
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondText
import io.ktor.server.routing.delete
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.server.websocket.WebSockets
import io.kuicksilver.ktor.client.CapturedLog
import io.kuicksilver.ktor.client.Http3Discovery
import io.kuicksilver.ktor.client.Kuicksilver
import io.kuicksilver.ktor.client.KuicksilverEngineConfig
import io.kuicksilver.ktor.client.TestCerts
import io.kuicksilver.ktor.client.quicServerExpected
import io.kuicksilver.testing.sentinel.LeakSentinel
import io.kuicksilver.testkit.SteppedClock
import io.kuicksilver.testkit.SteppedTestScope
import io.kuicksilver.testkit.steppedTest
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.TlsIdentity
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.Volatile
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import io.kuicksilver.ktor.server.Kuicksilver as KuicksilverServer

/** The platform part of Ktor's engine selection patterns (`"jvm:CIO"`, `"native:*"`). */
internal expect val contractPlatform: String

/** True on Windows, whose default timer tick (15.6 ms; ~60 ms for Kotlin/Native's delay) turns a test's own `delay(1.milliseconds)` into a tick. */
internal expect val contractOnWindows: Boolean

/** One way of running the contract: the protocol and the URLs the tests see. */
internal enum class ContractMode(
    val engineName: String,
    val discovery: Http3Discovery?,
) {
    H1("Kuicksilver-h1", null),
    H3("Kuicksilver-h3", Http3Discovery.H3Only),
}

/** The shared test server: the vendored routes of ktor-test-server on the Kuicksilver server engine, cleartext and TLS (+ HTTP/3). */
internal object ContractServer {
    /**
     * The server's log. A client that ends an HTTP/3 WebSocket session resets its CONNECT stream (RFC 9114 section 4.1.1), which
     * Ktor logs as an error of the session's handler; these peer resets are taken here, every other line prints.
     */
    val log =
        CapturedLog(captures = { message, cause ->
            message.startsWith("Websocket handler failed") && cause.toString().contains("Http3Exception")
        })

    // started by whichever test needs it first and kept for the test process: the leak sentinel does not count it as that test's
    val ports: Pair<Int, Int> by lazy { LeakSentinel.shared { start() } }

    private fun start(): Pair<Int, Int> {
        val server =
            embeddedServer(
                KuicksilverServer,
                serverConfig(applicationEnvironment { log = ContractServer.log }) { module(Application::contractTests) },
            ) {
                connector {
                    host = "127.0.0.1"
                    port = 0
                }
                tlsConnector {
                    tls { identity = TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf()) }
                    host = "127.0.0.1"
                    port = 0
                }
            }
        return runBlocking {
            server.startSuspend(false)
            val c = server.engine.resolvedConnectors()
            c[0].port to c[1].port
        }
    }

    @Volatile var mode: ContractMode = ContractMode.H1
}

val TEST_SERVER: String get() =
    if (ContractServer.mode ==
        ContractMode.H3
    ) {
        "https://127.0.0.1:${ContractServer.ports.second}"
    } else {
        "http://127.0.0.1:${ContractServer.ports.first}"
    }
val TEST_SERVER_TLS: String get() = "https://127.0.0.1:${ContractServer.ports.second}"
val TEST_WEBSOCKET_SERVER: String get() =
    if (ContractServer.mode ==
        ContractMode.H3
    ) {
        "wss://127.0.0.1:${ContractServer.ports.second}"
    } else {
        "ws://127.0.0.1:${ContractServer.ports.first}"
    }

/** From ktor-test-server ClientTestServer.kt: the routes the vendored client tests call (WebSocket deflate and StatusPages left out: no new dependencies). */
internal fun Application.contractTests() {
    install(WebSockets) { maxFrameSize = 4 * 1024L }
    echoTest()
    contentTestServer()
    redirectTest()
    webSockets()
    headersTestServer()
    timeoutTest()
    downloadTest()
    uploadTest()
    routing {
        get("/") { call.respondText("Hello, world!") }
        post("/echo") { call.respond(call.receiveText()) }
        get("/echo_query") {
            call.respondText(
                call.request.queryParameters
                    .entries()
                    .joinToString { "${it.key}=${it.value}" },
            )
        }
        post("/echo-with-content-type") {
            val r = call.receiveText()
            call.respondBytes(r.encodeToByteArray(), call.request.header(HttpHeaders.ContentType)?.let { ContentType.parse(it) })
        }
        get("/bytes") { call.respondBytes(makeArray(call.request.queryParameters["size"]!!.toInt())) }
        post("/content-type") { call.respondText(call.request.header(HttpHeaders.ContentType) ?: "") }
        delete("/delete") { call.respondText("OK ${call.receiveText()}") }
    }
}

internal suspend fun ApplicationCall.fail(text: String): Nothing {
    respondText(text, status = HttpStatusCode(400, text))
    error(text)
}

fun interface EngineSelectionRule {
    fun shouldRun(engineName: String): Boolean
}

private val platformName = contractPlatform

private fun matches(
    pattern: String,
    engineName: String,
): Boolean {
    val parts = pattern.lowercase().split(":").map { it.takeIf { p -> p != "*" } }
    val (platform, engine) = if (parts.size == 1) null to parts[0] else parts[0] to parts[1]
    // our engine runs as "Kuicksilver-h1"/"Kuicksilver-h3"; a rule naming "Kuicksilver" covers both
    val engineOk = engine == null || engineName.lowercase() == engine || engineName.lowercase().substringBefore('-') == engine
    return engineOk && (platform == null || platformName.startsWith(platform))
}

/** Ktor's ClientLoader, reduced: the engines to test are the two modes of Kuicksilver. */
abstract class ClientLoader(
    private val rule: EngineSelectionRule = EngineSelectionRule { true },
    private val timeout: Duration = 1.minutes,
) {
    fun clientTests(
        rule: EngineSelectionRule = EngineSelectionRule { true },
        retries: Int = 0,
        timeout: Duration = this.timeout,
        // Kuicksilver: the client's time is the test's, which moves it with [passing] and [stalling]
        stepped: Boolean = false,
        block: suspend TestClientBuilder<HttpClientEngineConfig>.() -> Unit,
    ) {
        val failures = ArrayList<Pair<ContractMode, Throwable>>()
        for (mode in ContractMode.entries) {
            if (!this.rule.shouldRun(mode.engineName) || !rule.shouldRun(mode.engineName)) continue
            if (mode == ContractMode.H3 && !quicServerExpected) continue // no QUIC server on this platform (ADR-0006)
            ContractServer.ports
            ContractServer.mode = mode
            var last: Throwable? = null
            for (attempt in 0..retries) {
                last =
                    runCatching {
                        if (stepped) {
                            steppedTest(timeout) { performTest(mode, block, this) }
                        } else {
                            runBlocking {
                                withTimeout(timeout) { withContext(Dispatchers.Default.limitedParallelism(1)) { performTest(mode, block) } }
                            }
                        }
                    }.exceptionOrNull()
                if (last == null) break
            }
            last?.let { failures += mode to it }
        }
        if (failures.isNotEmpty()) {
            throw AssertionError(
                failures.joinToString(
                    "\n",
                ) { (m, e) -> "Test failed for engine '${m.engineName}' with:\n${e.stackTraceToString().prependIndent("  ")}" },
                failures.first().second,
            )
        }
    }

    @Suppress("UNCHECKED_CAST")
    private suspend fun performTest(
        mode: ContractMode,
        block: suspend TestClientBuilder<HttpClientEngineConfig>.() -> Unit,
        stepped: SteppedTestScope? = null,
    ) {
        val builder = TestClientBuilder<HttpClientEngineConfig>().apply { block() }
        builder.stepped = stepped
        repeat(builder.repeatCount) {
            val client =
                HttpClient(Kuicksilver) {
                    engine {
                        seamsForTest = stepped?.seams
                        tls { trust = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa))) }
                        http3 { mode.discovery?.let { discovery = it } ?: run { enabled = false } }
                    }
                    (builder.config as HttpClientConfig<KuicksilverEngineConfig>.() -> Unit)(this)
                }
            try {
                client.use { c -> coroutineScope { builder.test(this, c) } }
            } finally {
                builder.after(client)
            }
        }
    }
}

fun only(vararg engines: String): EngineSelectionRule = EngineSelectionRule { e -> engines.any { matches(it, e) } }

fun only(engineList: List<String>): EngineSelectionRule = only(*engineList.toTypedArray())

fun except(vararg engines: String): EngineSelectionRule = EngineSelectionRule { e -> engines.none { matches(it, e) } }

fun except(
    engineList: List<String>,
    vararg engines: String,
): EngineSelectionRule = except(*(engineList + engines.asList()).toTypedArray())

class TestClientBuilder<out T : HttpClientEngineConfig>(
    var config: HttpClientConfig<@UnsafeVariance T>.() -> Unit = {},
    var test: suspend CoroutineScope.(client: HttpClient) -> Unit = {},
    var after: suspend (client: HttpClient) -> Unit = {},
    var repeatCount: Int = 1,
    var dumpAfterDelay: Long = -1,
    var concurrency: Int = 1,
) {
    /** Kuicksilver: the clock of a `stepped` test. */
    internal var stepped: SteppedTestScope? = null
}

/**
 * Kuicksilver, in a `stepped` test: [block] with [millis] going by once the client waits with exactly that left; the clock stands
 * still from then on. With [asks] the block makes a request to the `/timeout` routes, and the time passes once it is there.
 */
internal suspend fun <T> TestClientBuilder<*>.passing(
    millis: Long,
    asks: Boolean = true,
    block: suspend () -> T,
): T =
    onItsClock(asks, block) {
        awaitTimer(millis.milliseconds)
        advanceOverSeveral(millis.milliseconds)
    }

/**
 * Kuicksilver, in a `stepped` test: [block], whose request comes to a stall. The clock goes on by what a timer of at most
 * [millis] has left, until the block ends: what still moved starts the socket timeout over.
 */
internal suspend fun <T> TestClientBuilder<*>.stalling(
    millis: Long,
    block: suspend () -> T,
): T = onItsClock(true, block) { while (true) advanceOverSeveral(awaitTimerWithin(millis.milliseconds)) }

private suspend fun <T> TestClientBuilder<*>.onItsClock(
    asks: Boolean,
    block: suspend () -> T,
    moves: suspend SteppedClock.() -> Unit,
): T {
    val on = checkNotNull(stepped) { "not a stepped test" }
    val there = Channel<Unit>(Channel.UNLIMITED)
    timeoutRequests = there
    return supervisorScope {
        val running = async(on.seams.dispatcher) { block() }
        if (asks) there.receive()
        val mover = launch { on.clock.moves() }
        try {
            running.await()
        } finally {
            mover.cancel()
            timeoutRequests = null
        }
    }
}

fun <T : HttpClientEngineConfig> TestClientBuilder<T>.config(block: HttpClientConfig<T>.() -> Unit) {
    config = block
}

fun TestClientBuilder<*>.test(block: suspend CoroutineScope.(client: HttpClient) -> Unit) {
    test = block
}

fun TestClientBuilder<*>.after(block: suspend (client: HttpClient) -> Unit) {
    after = block
}
