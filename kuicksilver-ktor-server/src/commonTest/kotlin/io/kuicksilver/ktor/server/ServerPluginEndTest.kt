// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.ktor.utils.io.InternalAPI::class)

package io.kuicksilver.ktor.server

import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.http.headersOf
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.ApplicationCallPipeline
import io.ktor.server.application.call
import io.ktor.server.application.createApplicationPlugin
import io.ktor.server.application.createRouteScopedPlugin
import io.ktor.server.application.hooks.CallFailed
import io.ktor.server.application.hooks.Metrics
import io.ktor.server.application.hooks.ResponseSent
import io.ktor.server.application.install
import io.ktor.server.engine.connector
import io.ktor.server.http.HttpRequestLifecycle
import io.ktor.server.plugins.statuspages.StatusPages
import io.ktor.server.request.receiveText
import io.ktor.server.response.ApplicationSendPipeline
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.server.websocket.WebSockets
import io.ktor.server.websocket.webSocketRaw
import io.ktor.util.AttributeKey
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.discard
import io.ktor.utils.io.readByte
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.UdpProxy
import io.kuicksilver.http3.UdpProxyConfig
import io.kuicksilver.http3.UdpProxyTemplate
import io.kuicksilver.http3.UdpTargetFilter
import io.kuicksilver.http3.connectUdp
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.webTransport
import io.kuicksilver.ktor.network.abort
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.ktor.network.engineSelector
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.QuicException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlin.coroutines.CoroutineContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Ktor's plugins learn of a call's end from its send pipeline (`ResponseSent`: MicrometerMetrics lowers its gauge of active
 * requests there, CallLogging writes its line): every call that entered the application ends once for them, over HTTP/1.1,
 * HTTP/2 and HTTP/3, also one that ends without a response or with one that was cut. Nothing of that reaches the client,
 * and no interceptor that works on a response (StatusPages, a transformation) runs for it.
 */
class ServerPluginEndTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private enum class Protocol { H1, H2, H3 }

    /** What the plugins of [install] heard, and what [KuicksilverServerEventListener.requestEnded] reported. */
    private class Heard {
        val active = MutableStateFlow(0)
        val measured = MutableStateFlow(emptyList<String>())
        val logged = MutableStateFlow(emptyList<Int?>())
        val routeEnded = MutableStateFlow(0)
        val wrapped = MutableStateFlow(0)
        val transformed = MutableStateFlow(0)
        val statusPages = MutableStateFlow(0)
        val started = MutableStateFlow(0)
        val ended = MutableStateFlow(emptyList<Int?>())
        val causes = MutableStateFlow(emptyList<Throwable?>())
        val listener =
            object : KuicksilverServerEventListener() {
                override fun requestEnded(
                    protocol: HttpProtocolVersion,
                    call: ApplicationCall,
                    cause: Throwable?,
                ) {
                    causes.update { it + cause }
                    ended.update { it + call.response.status()?.value }
                }
            }

        suspend fun awaitEnded(count: Int) = withTimeout(20.seconds) { ended.first { it.size >= count } }

        suspend fun awaitStarted(count: Int) = withTimeout(20.seconds) { started.first { it >= count } }

        /** The plugins as Ktor's own are written, each around the hooks it uses. */
        fun install(app: Application) {
            val throwableKey = AttributeKey<Throwable>("measured.throwable")
            val measureKey = AttributeKey<Unit>("measured")
            // as MicrometerMetrics (and DropwizardMetrics): a gauge raised in Monitoring, lowered in ResponseSent
            app.install(
                createApplicationPlugin("Measured") {
                    on(Metrics) { call ->
                        active.update { it + 1 }
                        call.attributes.put(measureKey, Unit)
                    }
                    on(ResponseSent) { call ->
                        if (call.attributes.getOrNull(measureKey) == null) return@on
                        active.update { it - 1 }
                        val failed = call.attributes.getOrNull(throwableKey) != null
                        measured.update { it + "${call.response.status()?.value} failed=$failed" }
                    }
                    on(CallFailed) { call, cause ->
                        call.attributes.put(throwableKey, cause)
                        throw cause
                    }
                },
            )
            // as CallLogging: its own interceptor in the engine's phase, once per call by a marker it leaves before it proceeds
            val marker = AttributeKey<Unit>("logged")
            app.sendPipeline.intercept(ApplicationSendPipeline.Engine) {
                if (call.attributes.contains(marker)) return@intercept
                call.attributes.put(marker, Unit)
                proceed()
                logged.update { it + call.response.status()?.value }
            }
            // an application's own interceptor around the engine's send, which counts also a send that failed
            app.sendPipeline.intercept(ApplicationSendPipeline.Engine) {
                try {
                    proceed()
                } finally {
                    wrapped.update { it + 1 }
                }
            }
            // interceptors that work on a response: a call without one is none of theirs
            for (phase in listOf(ApplicationSendPipeline.Before, ApplicationSendPipeline.Transform, ApplicationSendPipeline.After)) {
                app.sendPipeline.intercept(phase) { transformed.update { it + 1 } }
            }
        }
    }

    private class Conn(
        val selector: SelectorManager,
        val socket: io.ktor.network.sockets.Socket,
        val input: ByteReadChannel,
        val output: ByteWriteChannel,
    ) {
        suspend fun readUntil(text: String) {
            val out = StringBuilder()
            val b = ByteArray(4096)
            while (text !in out) {
                val n = input.readOrFail(b)
                assertTrue(n >= 0, "the connection ended before \"$text\": $out")
                out.append(b.decodeToString(0, n))
            }
        }

        suspend fun readToEnd(): String {
            val out = StringBuilder()
            val b = ByteArray(4096)
            while (true) {
                val n = input.readOrFail(b)
                if (n < 0) return out.toString()
                out.append(b.decodeToString(0, n))
            }
        }

        fun close() {
            socket.close()
            selector.close()
        }
    }

    private suspend fun open(port: Int): Conn {
        val selector = engineSelector(Dispatchers.IO)
        val tcp = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
        return Conn(selector, tcp, tcp.openReadChannel(), tcp.openWriteChannel(autoFlush = true))
    }

    /** A server of [protocol] with [heard]'s plugins and [module]; HTTP/1.1 in cleartext, so that a client can reset it. */
    private suspend fun server(
        protocol: Protocol,
        heard: Heard,
        log: CapturedLog? = null,
        configure: KuicksilverApplicationEngine.Configuration.() -> Unit = {},
        module: Application.() -> Unit,
    ): Pair<Server, Int> {
        val all: Application.() -> Unit = {
            heard.install(this)
            module()
        }
        if (protocol != Protocol.H1) {
            return tlsServer({
                observability { eventListener = heard.listener }
                http3 { enabled = protocol == Protocol.H3 }
                configure()
            }, log = log, module = all)
        }
        val server =
            kuicksilverServer(log, configure = {
                observability { eventListener = heard.listener }
                connector {
                    host = "127.0.0.1"
                    port = 0
                }
            }, module = all)
        server.startSuspend(false)
        return server to
            server.engine
                .resolvedConnectors()
                .first()
                .port
    }

    /**
     * [count] requests for [path] whose client leaves once their handlers run ([ready] sees to it, with what the response
     * has sent: its first bytes when [streamed]): a TCP reset, an RST_STREAM CANCEL, a reset request stream.
     */
    private suspend fun clientLeaves(
        protocol: Protocol,
        port: Int,
        heard: Heard,
        path: String,
        count: Int,
        streamed: Boolean = false,
    ) {
        when (protocol) {
            Protocol.H1 -> {
                val conns = List(count) { open(port) }
                for (c in conns) c.output.writeStringUtf8("GET $path HTTP/1.1\r\nHost: server.test\r\n\r\n")
                heard.awaitStarted(count)
                for (c in conns) {
                    if (streamed) withTimeout(10.seconds) { c.readUntil("first") }
                    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                    c.socket.abort()
                    c.selector.close()
                }
                heard.awaitEnded(count)
            }

            Protocol.H2 -> {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    val ids = List(count) { 1 + 2 * it }
                    for (id in ids) raw.headers(id, RawH2Client.get(path))
                    heard.awaitStarted(count)
                    if (streamed) {
                        val left = ids.toMutableSet()
                        while (left.isNotEmpty()) {
                            left -= assertNotNull(raw.await { it.type == RawFrame.DATA && it.payload.isNotEmpty() }).stream
                        }
                    }
                    for (id in ids) raw.rstStream(id, 0x8)
                    heard.awaitEnded(count)
                    // nothing of the calls' ends goes out: the next frame of a request stream is the next request's
                    raw.headers(1 + 2 * count, RawH2Client.get("/ok"))
                    val f = assertNotNull(raw.await { it.stream != 0 && !(streamed && it.type == RawFrame.DATA && it.stream in ids) })
                    assertEquals(1 + 2 * count, f.stream, "$f")
                    if (!f.endStream) assertNotNull(raw.await { it.stream == f.stream && it.endStream })
                    heard.awaitEnded(count + 1)
                }
            }

            Protocol.H3 -> {
                val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                try {
                    val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                    val get = listOf(":method" to "GET", ":scheme" to "https", ":authority" to "server.test", ":path" to path)
                    val streams =
                        List(count) {
                            c.quic.openBidi().also { st ->
                                st.output.writeFully(rawHeadersFrame(rawFieldSection(get)))
                                st.output.flush()
                            }
                        }
                    heard.awaitStarted(count)
                    for (st in streams) {
                        if (streamed) assertTrue(withTimeout(10.seconds) { st.input.readOrFail(ByteArray(1)) } > 0)
                        st.stopSending(Http3ErrorCode.REQUEST_CANCELLED)
                        st.reset(Http3ErrorCode.REQUEST_CANCELLED)
                    }
                    heard.awaitEnded(count)
                    c.close()
                } finally {
                    ep.close()
                }
            }
        }
    }

    private fun eachProtocol(block: suspend (Protocol) -> Unit) =
        serverTest { for (p in Protocol.entries) if (p != Protocol.H3 || quicServerExpected) block(p) }

    private suspend fun Heard.assertEndedOnce(
        what: String,
        count: Int,
        status: Int,
    ) {
        assertEquals(0, active.value, "$what: the gauge of active calls")
        assertEquals(List(count) { "$status failed=true" }, measured.value, "$what: measured once each")
        assertEquals(List(count) { status }, logged.value, "$what: logged once each")
        assertEquals(count, wrapped.value, "$what: an interceptor around the send")
        assertEquals(List<Int?>(count) { status }, ended.value, "$what: requestEnded")
    }

    /** Handlers that wait when their clients leave: each call ends once, as 499, and its answer's interceptors never run. */
    @Test fun negative_callsWhoseClientLeftBeforeTheAnswerEndOnceForThePlugins() =
        eachProtocol { protocol ->
            val heard = Heard()
            val (server, port) =
                server(protocol, heard) {
                    routing {
                        get("/hold") {
                            heard.started.update { it + 1 }
                            awaitCancellation()
                        }
                        get("/ok") { call.respondText("ok") }
                    }
                }
            try {
                clientLeaves(protocol, port, heard, "/hold", count = 10)
            } finally {
                server.stop(100, 500)
            }
            // HTTP/2 made one more request, which was answered
            val answered = if (protocol == Protocol.H2) 1 else 0
            assertEquals(3 * answered, heard.transformed.value, "$protocol: no interceptor of a response ran for a call without one")
            heard.dropAnswered(answered)
            heard.assertEndedOnce("$protocol", 10, 499)
        }

    /** Takes the [count] calls answered with 200 out of what was heard, asserting that they are there. */
    private fun Heard.dropAnswered(count: Int) {
        assertEquals(count, measured.value.count { it == "200 failed=false" })
        measured.update { it - "200 failed=false" }
        logged.update { l -> l.toMutableList().also { m -> repeat(count) { m.remove(200) } } }
        ended.update { l -> l.toMutableList().also { m -> repeat(count) { m.remove(200) } } }
        wrapped.update { it - count }
    }

    /** Streamed responses their clients cut: each call ends once, with the status that went out. */
    @Test fun negative_callsWhoseResponseWasCutEndOnceForThePlugins() =
        eachProtocol { protocol ->
            val heard = Heard()
            val (server, port) =
                server(protocol, heard) {
                    routing {
                        get("/stream") {
                            call.respondBytesWriter(ContentType.Text.Plain, HttpStatusCode.Accepted) {
                                writeStringUtf8("first")
                                flush()
                                heard.started.update { it + 1 }
                                awaitCancellation()
                            }
                        }
                        get("/ok") { call.respondText("ok") }
                    }
                }
            try {
                clientLeaves(protocol, port, heard, "/stream", count = 5, streamed = true)
            } finally {
                server.stop(100, 500)
            }
            heard.dropAnswered(if (protocol == Protocol.H2) 1 else 0)
            heard.assertEndedOnce("$protocol", 5, 202)
        }

    /** A handler that takes its cancellation and returns without an answer is a call without a response all the same. */
    @Test fun negative_aCancelledHandlerThatReturnsEndsOnceForThePlugins() =
        eachProtocol { protocol ->
            val heard = Heard()
            val (server, port) =
                server(protocol, heard) {
                    intercept(ApplicationCallPipeline.Call) {
                        if (call.request.local.uri != "/hold") return@intercept
                        heard.started.update { it + 1 }
                        try {
                            awaitCancellation()
                        } catch (_: CancellationException) {
                            finish()
                        }
                    }
                    routing { get("/ok") { call.respondText("ok") } }
                }
            try {
                clientLeaves(protocol, port, heard, "/hold", count = 2)
            } finally {
                server.stop(100, 500)
            }
            assertEquals(0, heard.active.value, "$protocol")
            assertEquals(2, heard.logged.value.count { it == 499 }, "$protocol: ${heard.logged.value}")
        }

    /**
     * StatusPages with a handler for every exception and one for 499: the first answers the cancelled call (its answer has
     * nobody to go to), the second is not asked. The call ends once: over HTTP/1.1 with that answer's status, which was
     * written to the connection, over HTTP/2 and HTTP/3 as 499, since its stream took none.
     */
    @Test fun negative_statusPagesIsNotAskedForAStatusThatNeverGoesOut() =
        eachProtocol { protocol ->
            val heard = Heard()
            val (server, port) =
                server(protocol, heard) {
                    install(StatusPages) {
                        exception<Throwable> { call, _ -> call.respondText("sorry", status = HttpStatusCode.InternalServerError) }
                        status(HttpStatusCode(499, "")) { _ -> heard.statusPages.update { it + 1 } }
                    }
                    routing {
                        get("/hold") {
                            heard.started.update { it + 1 }
                            awaitCancellation()
                        }
                        get("/ok") { call.respondText("ok") }
                    }
                }
            try {
                clientLeaves(protocol, port, heard, "/hold", count = 3)
            } finally {
                server.stop(100, 500)
            }
            heard.dropAnswered(if (protocol == Protocol.H2) 1 else 0)
            assertEquals(0, heard.statusPages.value, "$protocol: the handler for 499")
            assertEquals(0, heard.active.value, "$protocol: the gauge of active calls")
            val status = if (protocol == Protocol.H1) 500 else 499
            assertEquals(List<Int?>(3) { status }, heard.logged.value, "$protocol: logged once each")
            assertEquals(List<Int?>(3) { status }, heard.ended.value, "$protocol: requestEnded")
            assertEquals(3, heard.wrapped.value, "$protocol: an interceptor around the send")
        }

    /** A plugin of one route hears the end of that route's calls, as it hears of their responses. */
    @Test fun negative_aRouteScopedPluginHearsTheEndOfACancelledCall() =
        eachProtocol { protocol ->
            val heard = Heard()
            val (server, port) =
                server(protocol, heard) {
                    routing {
                        route("/hold") {
                            install(createRouteScopedPlugin("RouteEnds") { on(ResponseSent) { heard.routeEnded.update { it + 1 } } })
                            get {
                                heard.started.update { it + 1 }
                                awaitCancellation()
                            }
                        }
                        get("/ok") { call.respondText("ok") }
                    }
                }
            try {
                clientLeaves(protocol, port, heard, "/hold", count = 2)
            } finally {
                server.stop(100, 500)
            }
            assertEquals(2, heard.routeEnded.value, "$protocol")
        }

    /** The calls a stopping server cancels end for the plugins too, and their streams get a reset, never a response. */
    @Test fun negative_callsTheStopCancelsEndOnceAndGetNoResponse() =
        serverTest {
            val heard = Heard()
            val (server, port) =
                server(Protocol.H2, heard) {
                    routing {
                        get("/hold") {
                            heard.started.update { it + 1 }
                            awaitCancellation()
                        }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    for (id in listOf(1, 3)) raw.headers(id, RawH2Client.get("/hold"))
                    heard.awaitStarted(2)
                    server.stop(100, 5000)
                    heard.awaitEnded(2)
                    val frames = raw.readToEnd().filter { it.stream != 0 }
                    assertTrue(frames.all { it.type == RawFrame.RST_STREAM }, "$frames")
                }
            } finally {
                server.stop(100, 500)
            }
            heard.assertEndedOnce("stop", 2, 499)
        }

    /**
     * The connection of a cancelled call can still be there (HTTP/1.1, a client that closed its side with
     * `HttpRequestLifecycle { cancelCallOnClose }`): it ends without a byte, whatever a plugin tries to send at the call's end.
     */
    @Test fun negative_nothingIsSentAtTheEndOfACallWithoutAResponse() =
        serverTest {
            val heard = Heard()
            val late = MutableStateFlow(0)
            val (server, port) =
                server(Protocol.H1, heard) {
                    install(HttpRequestLifecycle) { cancelCallOnClose = true }
                    sendPipeline.intercept(ApplicationSendPipeline.Engine) {
                        proceed()
                        if (late.value++ > 0) return@intercept
                        call.response.header("X-Late", "1")
                        runCatching { call.respond(HttpStatusCode.OK, "late") }
                    }
                    routing {
                        get("/hold") {
                            heard.started.update { it + 1 }
                            awaitCancellation()
                        }
                    }
                }
            try {
                val c = open(port)
                try {
                    c.output.writeStringUtf8("GET /hold HTTP/1.1\r\nHost: server.test\r\n\r\n")
                    heard.awaitStarted(1)
                    c.output.flushAndClose()
                    heard.awaitEnded(1)
                    assertEquals("", withTimeout(10.seconds) { c.readToEnd() })
                } finally {
                    c.close()
                }
            } finally {
                server.stop(100, 500)
            }
            assertTrue(late.value > 0, "the plugin ran")
        }

    /** A plugin that never returns from the end of a call, or fails there, is logged and holds up neither the call nor the stop. */
    @Test fun negative_aPluginThatHangsOrFailsAtTheEndDoesNotHoldTheCall() =
        serverTest {
            for (fails in listOf(false, true)) {
                val heard = Heard()
                val log = CapturedLog()
                val (server, port) =
                    server(Protocol.H2, heard, log) {
                        sendPipeline.intercept(ApplicationSendPipeline.Engine) {
                            proceed()
                            if (call.request.local.uri == "/ok") return@intercept
                            if (fails) throw IllegalStateException("the plugin's own") else awaitCancellation()
                        }
                        routing {
                            get("/hold") {
                                heard.started.update { it + 1 }
                                awaitCancellation()
                            }
                            get("/ok") { call.respondText("ok") }
                        }
                    }
                server.engine.pluginEndWait = 100.milliseconds
                try {
                    clientLeaves(Protocol.H2, port, heard, "/hold", count = 2)
                } finally {
                    server.stop(100, 500)
                }
                val said = if (fails) "a plugin failed at the end of the call" else "a plugin did not return from the end of the call"
                assertEquals(2, log.callLines.count { it.level == "WARN" && "/hold: $said" in it.message }, "${log.callLines}")
                assertEquals(2, log.callLines.size, "${log.callLines}")
            }
        }

    /**
     * A response whose interceptors fail, the error response's too, is answered by Ktor's last resort past the send pipeline:
     * the call ends for the plugins all the same, with the 500 that went out.
     */
    @Test fun negative_aCallAnsweredPastTheSendPipelineEndsOnceForThePlugins() =
        eachProtocol { protocol ->
            val heard = Heard()
            val log = CapturedLog()
            val (server, port) =
                server(protocol, heard, log) {
                    sendPipeline.intercept(ApplicationSendPipeline.Transform) {
                        if (call.request.local.uri == "/hold") throw IllegalStateException("no transformation works")
                    }
                    routing {
                        get("/hold") {
                            heard.started.update { it + 1 }
                            call.respondText("never")
                        }
                        get("/ok") { call.respondText("ok") }
                    }
                }
            try {
                when (protocol) {
                    Protocol.H1 -> {
                        val answer = rawHttp(port, "GET /hold HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n", tls = null)
                        assertTrue(answer.startsWith("HTTP/1.1 500"), answer)
                        heard.awaitEnded(1)
                    }

                    Protocol.H2 -> {
                        RawH2Client.connect(port).use { raw ->
                            raw.preface()
                            raw.headers(1, RawH2Client.get("/hold"))
                            assertNotNull(raw.await { it.stream == 1 && it.endStream })
                            heard.awaitEnded(1)
                        }
                    }

                    Protocol.H3 -> {
                        val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                        try {
                            val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                            assertEquals(500, withTimeout(10.seconds) { c.request(http3Request("GET", "server.test", "/hold")) }.status)
                            heard.awaitEnded(1)
                            c.close()
                        } finally {
                            ep.close()
                        }
                    }
                }
            } finally {
                server.stop(100, 500)
            }
            assertEquals(0, heard.active.value, "$protocol: ${log.callLines}")
            assertEquals(listOf<Int?>(500), heard.logged.value, "$protocol")
            assertEquals(listOf<Int?>(500), heard.ended.value, "$protocol")
        }

    /**
     * A call that ends without a response over HTTP/2 or HTTP/3 has its stream reset at once, whatever its plugins take to end
     * it: here they wait until the client has read the reset. Until they are done the stream counts as one the server works
     * for. The status is the one the call had when it ended, not of the cancellation the reset itself makes: 499 for the call
     * that was cancelled, 500 for the one its handler left unanswered. Nor does the reset wait for what the application
     * launched in the call: it cancels that. A failure of such a coroutine is a failure of the call, not its cancellation.
     */
    @Test fun negative_theResetOfAnUnansweredCallDoesNotWaitForItsPlugins() =
        eachProtocol { protocol ->
            if (protocol == Protocol.H1) return@eachProtocol // no stream to reset
            val heard = Heard()
            val inEnd = MutableStateFlow(0)
            val resetRead = CompletableDeferred<Unit>()
            val (server, port) =
                server(protocol, heard) {
                    sendPipeline.intercept(ApplicationSendPipeline.Engine) {
                        proceed()
                        inEnd.update { it + 1 }
                        resetRead.await()
                    }
                    intercept(ApplicationCallPipeline.Call) {
                        if (call.request.local.uri == "/cancelled") {
                            call.coroutineContext.cancel(CancellationException("the call is no longer needed"))
                            awaitCancellation()
                        }
                        if (call.request.local.uri == "/launched") call.launch { awaitCancellation() }
                        if (call.request.local.uri == "/childFailed") {
                            call.launch { throw IllegalStateException("a child of the call failed") }
                            awaitCancellation()
                        }
                        finish()
                    }
                }
            server.engine.pluginEndWait = 60.seconds
            try {
                if (protocol == Protocol.H2) {
                    RawH2Client.connect(port).use { raw ->
                        raw.preface()
                        val calls = listOf("/none" to 0x2L, "/cancelled" to 0x8L, "/launched" to 0x2L, "/childFailed" to 0x2L)
                        for ((i, call) in calls.withIndex()) {
                            val (path, code) = call
                            val id = 2 * i + 1
                            raw.headers(id, RawH2Client.get(path))
                            val f = assertNotNull(raw.await { it.stream == id && it.type != RawFrame.WINDOW_UPDATE })
                            assertEquals(RawFrame.RST_STREAM, f.type, "$path: $f")
                            assertEquals(code, f.errorCode, path)
                        }
                        withTimeout(10.seconds) { inEnd.first { it == 4 } }
                        assertEquals(emptyList(), heard.ended.value)
                        val open =
                            server.engine.h2Live
                                .live()
                                .single()
                                .openRequests
                        assertEquals(4, open.value, "the streams count while the plugins run")
                        resetRead.complete(Unit)
                        withTimeout(10.seconds) { open.first { it == 0 } }
                        heard.awaitEnded(4)
                    }
                } else {
                    val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                    try {
                        val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                        for (path in listOf("/none", "/cancelled", "/launched", "/childFailed")) {
                            val get = listOf(":method" to "GET", ":scheme" to "https", ":authority" to "server.test", ":path" to path)
                            val st = c.quic.openBidi()
                            st.output.writeFully(rawHeadersFrame(rawFieldSection(get)))
                            // the server may have reset and stopped the stream before this returns; the read says so below
                            runCatching { st.output.flush() }
                            val e =
                                assertNotNull(
                                    runCatching { withTimeout(10.seconds) { st.input.readOrFail(ByteArray(1)) } }.exceptionOrNull(),
                                    "$path: no response",
                                )
                            val reset =
                                generateSequence(e) { it.cause }.filterIsInstance<QuicException.StreamError.Reset>().firstOrNull()
                            assertEquals(Http3ErrorCode.REQUEST_CANCELLED, assertNotNull(reset, "$path: $e").code, path)
                        }
                        withTimeout(10.seconds) { inEnd.first { it == 4 } }
                        assertEquals(emptyList(), heard.ended.value)
                        resetRead.complete(Unit)
                        heard.awaitEnded(4)
                        c.close()
                    } finally {
                        ep.close()
                    }
                }
            } finally {
                resetRead.complete(Unit)
                server.stop(100, 500)
            }
            assertEquals(0, heard.active.value, "$protocol")
            val statuses = listOf<Int?>(499, 500, 500, 500) // of the four only the cancelled call has nobody to answer
            assertEquals(statuses, heard.logged.value.sortedBy { it }, "$protocol: ${heard.logged.value}")
            assertEquals(statuses, heard.ended.value.sortedBy { it }, "$protocol: ${heard.ended.value}")
            assertEquals(4, heard.wrapped.value, "$protocol: once each")
        }

    /**
     * A coroutine the application launched in the call fails while the client waits: the call fails with that, not as one
     * whose client left. The status is 500, `requestEnded` has the failure, and it is logged once, as an error (an I/O
     * failure at debug, Ktor's level for those): also when the handler takes the cancellation and returns. A call that the
     * application cancels without a failure stays a cancelled one.
     */
    @Test fun negative_aFailureOfACoroutineOfTheCallIsTheCallsFailure() =
        eachProtocol { protocol ->
            for (path in listOf("/state", "/caught", "/io", "/cancelled")) {
                val heard = Heard()
                val log = CapturedLog()
                val (server, port) =
                    server(protocol, heard, log) {
                        intercept(ApplicationCallPipeline.Call) {
                            when (path) {
                                "/cancelled" -> call.coroutineContext.cancel(CancellationException("no longer needed"))
                                "/io" -> call.launch { throw IOException("a coroutine of the call failed") }
                                else -> call.launch { throw IllegalStateException("a coroutine of the call failed") }
                            }
                            if (path == "/caught") runCatching { awaitCancellation() } else awaitCancellation()
                            finish()
                        }
                    }
                try {
                    getWithoutAnswer(protocol, port, path)
                    heard.awaitEnded(1)
                } finally {
                    server.stop(100, 500)
                }
                val failed = path != "/cancelled"
                val status = if (failed) 500 else 499
                assertEquals(listOf<Int?>(status), heard.ended.value, "$protocol $path")
                assertEquals(listOf<Int?>(status), heard.logged.value, "$protocol $path")
                val cause = heard.causes.value.single()
                assertEquals(failed, cause !is CancellationException, "$protocol $path: $cause")
                val errors = log.callLines.filter { line -> generateSequence(line.cause) { it.cause }.any { it === cause } }
                assertEquals(if (failed && path != "/io") 1 else 0, errors.size, "$protocol $path: ${log.callLines}")
            }
        }

    /**
     * A client that resets its upload while a coroutine the application launched in the call reads it: the read may fail, and
     * cancel the call from the inside, before the engine does. The client left all the same: 499, and nothing is logged.
     */
    @Test fun negative_anUploadTheClientCutsUnderACoroutineOfTheCallIsTheClientsLeaving() =
        eachProtocol { protocol ->
            val heard = Heard()
            val log = CapturedLog()
            val (server, port) =
                server(protocol, heard, log) {
                    intercept(ApplicationCallPipeline.Call) {
                        val body = call.request.receiveChannel()
                        call.launch {
                            body.readByte()
                            heard.started.update { it + 1 }
                            while (true) body.readByte()
                        }
                        awaitCancellation()
                    }
                }
            try {
                resetUpload(protocol, port) { heard.awaitStarted(1) }
                heard.awaitEnded(1)
            } finally {
                server.stop(100, 500)
            }
            assertEquals(listOf<Int?>(499), heard.ended.value, "$protocol: ${heard.causes.value}")
            assertEquals(emptyList(), log.callLines, "$protocol")
        }

    /** Sends a POST and the first bytes of its body, and resets it once [arrived] returns; nothing else tells the server. */
    private suspend fun resetUpload(
        protocol: Protocol,
        port: Int,
        arrived: suspend () -> Unit,
    ) {
        val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "server.test", ":path" to "/upload")
        when (protocol) {
            Protocol.H1 -> {
                val c = open(port)
                try {
                    c.output.writeStringUtf8("POST /upload HTTP/1.1\r\nHost: server.test\r\nContent-Length: 100\r\n\r\nabc")
                    arrived()
                    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                    c.socket.abort()
                } finally {
                    c.close()
                }
            }

            Protocol.H2 -> {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, post, endStream = false)
                    raw.data(1, "abc".encodeToByteArray(), false)
                    arrived()
                    raw.rstStream(1, 0x8)
                }
            }

            Protocol.H3 -> {
                val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                try {
                    val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                    val st = c.quic.openBidi()
                    st.output.writeFully(rawHeadersFrame(rawFieldSection(post)))
                    st.output.writeFully(byteArrayOf(0, 3, 1, 2, 3)) // DATA, three bytes
                    st.output.flush()
                    arrived()
                    st.reset(Http3ErrorCode.REQUEST_CANCELLED)
                    // the server's answer to the reset: its own end of the stream, before the connection goes
                    runCatching { withTimeout(10.seconds) { st.input.readOrFail(ByteArray(1)) } }
                    c.close()
                } finally {
                    ep.close()
                }
            }
        }
    }

    /** Sends a GET for [path] and stays until the server ended the exchange: with no response. */
    private suspend fun getWithoutAnswer(
        protocol: Protocol,
        port: Int,
        path: String,
    ) {
        when (protocol) {
            Protocol.H1 -> {
                assertEquals("", rawHttp(port, "GET $path HTTP/1.1\r\nHost: server.test\r\n\r\n", tls = null))
            }

            Protocol.H2 -> {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, RawH2Client.get(path))
                    assertEquals(RawFrame.RST_STREAM, raw.await { it.stream == 1 && it.type != RawFrame.WINDOW_UPDATE }?.type)
                }
            }

            Protocol.H3 -> {
                val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                try {
                    val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                    val failure = runCatching { withTimeout(10.seconds) { c.request(http3Request("GET", "server.test", path)) } }
                    assertFalse(assertNotNull(failure.exceptionOrNull()) is TimeoutCancellationException)
                    c.close()
                } finally {
                    ep.close()
                }
            }
        }
    }

    /** An upgrade whose session runs until its call is cancelled, or that [fails] at once. */
    private class Session(
        private val heard: Heard,
        private val fails: Boolean,
    ) : OutgoingContent.ProtocolUpgrade() {
        override val headers = headersOf(HttpHeaders.Upgrade to listOf("websocket"), HttpHeaders.Connection to listOf("Upgrade"))

        override suspend fun upgrade(
            input: ByteReadChannel,
            output: ByteWriteChannel,
            engineContext: CoroutineContext,
            userContext: CoroutineContext,
        ): Job {
            heard.started.update { it + 1 }
            if (fails) throw IllegalStateException("the session failed")
            return Job() // never ends by itself
        }
    }

    /**
     * An upgraded session (a WebSocket's upgrade) that fails, or whose call is cancelled under it (by the client's reset of its
     * stream; over HTTP/1.1 by the stop), leaves Ktor's send with that: the call ends once all the same, as the 101 it was.
     */
    @Test fun negative_anUpgradedSessionThatIsCutEndsOnceForThePlugins() =
        eachProtocol { protocol ->
            for (fails in listOf(true, false)) {
                val heard = Heard()
                val (server, port) =
                    server(protocol, heard, CapturedLog()) { routing { get("/session") { call.respond(Session(heard, fails)) } } }
                val version = "sec-websocket-version" to "13"
                try {
                    when (protocol) {
                        Protocol.H1 -> {
                            val c = open(port)
                            try {
                                c.output.writeStringUtf8(
                                    "GET /session HTTP/1.1\r\nHost: server.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                                        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
                                )
                                heard.awaitStarted(1)
                                if (!fails) server.stop(100, 5000)
                                heard.awaitEnded(1)
                            } finally {
                                c.close()
                            }
                        }

                        Protocol.H2 -> {
                            RawH2Client.connect(port).use { raw ->
                                raw.preface()
                                val connect = listOf(":method" to "CONNECT", ":protocol" to "websocket")
                                raw.headers(1, connect + RawH2Client.get("/session").drop(1) + version, endStream = false)
                                heard.awaitStarted(1)
                                if (!fails) raw.rstStream(1, 0x8)
                                heard.awaitEnded(1)
                            }
                        }

                        Protocol.H3 -> {
                            val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                            try {
                                val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                                val st = rawExtendedConnect(c.quic, "websocket", "/session", listOf(version))
                                heard.awaitStarted(1)
                                if (!fails) {
                                    st.stopSending(Http3ErrorCode.REQUEST_CANCELLED)
                                    st.reset(Http3ErrorCode.REQUEST_CANCELLED)
                                }
                                heard.awaitEnded(1)
                                c.close()
                            } finally {
                                ep.close()
                            }
                        }
                    }
                } finally {
                    server.stop(100, 500)
                }
                heard.assertEndedOnce("$protocol, fails=$fails", 1, 101)
            }
        }

    /** A WebTransport session and a CONNECT-UDP tunnel the stop cancels end once for the plugins, as the 101 Ktor has for them. */
    @Test fun negative_aSessionAndATunnelTheStopCancelsEndOnceForThePlugins() =
        h3ServerTest {
            val heard = Heard()
            val loopback = InetSocketAddress("127.0.0.1", 0)
            val proxy =
                UdpProxy(
                    UdpProxyConfig(
                        targetFilter = UdpTargetFilter.addresses("127.0.0.1"),
                        refuseOwnAddresses = false,
                        packetTooBig = false,
                        socketFactory = { DatagramIo.open(loopback) },
                    ),
                )
            val (server, port) =
                server(Protocol.H3, heard, CapturedLog(), configure = {
                    http3 {
                        connectUdp = true
                        webTransport { enabled = true }
                    }
                }) {
                    routing {
                        connectUdp(proxy)
                        webTransport("/wt") {
                            heard.started.update { it + 1 }
                            awaitCancellation()
                        }
                    }
                }
            val ep = Http3Endpoint.bind(loopback)
            try {
                val settings =
                    http3Settings {
                        enableConnectProtocol = true
                        webTransport { enabled = true }
                    }
                val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")), settings = settings)
                withTimeout(10.seconds) {
                    c.connectUdp(UdpProxyTemplate.wellKnown("server.test"), "127.0.0.1", 9)
                    proxy.activeTunnels.first { it == 1 }
                    c.webTransport(
                        http3Request("CONNECT", "server.test", "/wt") { this.headers = Http3Headers.of("origin" to "https://server.test") },
                    )
                }
                heard.awaitStarted(1)
                server.stop(100, 5000)
                heard.awaitEnded(2)
                c.close()
            } finally {
                ep.close()
                server.stop(100, 500)
            }
            heard.assertEndedOnce("HTTP/3", 2, 101)
        }

    /** An upgraded session (HTTP/1.1 WebSocket) whose handler returns once its client is gone ends once, by Ktor's send: as the 101 it was. */
    @Test fun negative_aWebSocketWhoseClientIsGoneEndsOnceForThePlugins() =
        serverTest {
            val heard = Heard()
            val (server, port) =
                server(Protocol.H1, heard) {
                    install(WebSockets)
                    routing {
                        webSocketRaw("/ws") {
                            heard.started.update { it + 1 }
                            incoming.receiveCatching() // ends with the client: it sends nothing
                        }
                    }
                }
            try {
                val c = open(port)
                c.output.writeStringUtf8(
                    "GET /ws HTTP/1.1\r\nHost: server.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
                )
                heard.awaitStarted(1)
                withTimeout(10.seconds) { c.readUntil("\r\n\r\n") }
                @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                c.socket.abort()
                c.selector.close()
                heard.awaitEnded(1)
            } finally {
                server.stop(100, 500)
            }
            assertEquals(0, heard.active.value)
            assertEquals(listOf<Int?>(101), heard.logged.value)
            assertEquals(1, heard.wrapped.value)
        }

    /** A response that went out whole is ended once, by Ktor: the client's later reset and the handler's work after it add none. */
    @Test fun negative_anAnsweredCallIsNotEndedAgain() =
        eachProtocol { protocol ->
            val heard = Heard()
            val (server, port) =
                server(protocol, heard, CapturedLog()) {
                    routing {
                        get("/answered") {
                            call.respondText("first")
                            heard.started.update { it + 1 }
                            throw IllegalStateException("after the answer")
                        }
                        get("/ok") { call.respondText("ok") }
                    }
                }
            try {
                if (protocol != Protocol.H2) {
                    clientLeaves(protocol, port, heard, "/answered", count = 2)
                } else {
                    RawH2Client.connect(port).use { raw ->
                        raw.preface()
                        for (id in listOf(1, 3)) raw.headers(id, RawH2Client.get("/answered"))
                        heard.awaitEnded(2)
                    }
                }
            } finally {
                server.stop(100, 500)
            }
            assertEquals(0, heard.active.value, "$protocol")
            assertEquals(List<Int?>(2) { 200 }, heard.logged.value, "$protocol")
            assertEquals(2, heard.wrapped.value, "$protocol")
        }

    /**
     * A response head above the client's limit on a field section (SETTINGS_MAX_HEADER_LIST_SIZE, RFC 9113 section 6.5.2;
     * SETTINGS_MAX_FIELD_SECTION_SIZE, RFC 9114 section 4.2.2) is not sent: the call failed on the server, its client did not
     * leave. Its error response carries the same fields here and cannot go either.
     */
    @Test fun negative_aResponseHeadAboveTheClientsLimitIsTheServersFailure() =
        eachProtocol { protocol ->
            if (protocol == Protocol.H1) return@eachProtocol // no such limit
            val heard = Heard()
            val (server, port) =
                server(protocol, heard) {
                    routing {
                        get("/big") {
                            call.response.headers.append("x-big", "v".repeat(2_000))
                            call.respondText("never")
                        }
                        get("/ok") { call.respondText("ok") }
                    }
                }
            try {
                if (protocol == Protocol.H2) {
                    RawH2Client.connect(port).use { raw ->
                        raw.preface(0x6 to 1_000L)
                        raw.headers(1, RawH2Client.get("/ok"))
                        assertNotNull(raw.await { it.stream == 1 && it.endStream })
                        raw.headers(3, RawH2Client.get("/big"))
                        val end = assertNotNull(raw.await { it.stream == 3 })
                        assertEquals(RawFrame.RST_STREAM, end.type)
                        assertEquals(0x2, end.errorCode, "INTERNAL_ERROR")
                        heard.awaitEnded(2)
                    }
                } else {
                    val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                    try {
                        val c =
                            ep.connect(
                                InetSocketAddress("127.0.0.1", port),
                                ServerFixtures.clientTls(alpn = listOf("h3")),
                                settings = http3Settings { maxFieldSectionSize = 1_000 },
                            )
                        assertEquals(200, c.request(http3Request("GET", "server.test", "/ok")).also { it.body.discard() }.status)
                        assertTrue(runCatching { c.request(http3Request("GET", "server.test", "/big")) }.isFailure)
                        heard.awaitEnded(2)
                        c.close()
                    } finally {
                        ep.close()
                    }
                }
            } finally {
                server.stop(100, 500)
            }
            assertEquals(listOf<Int?>(200, 500), heard.ended.value, "$protocol: requestEnded")
            assertEquals(listOf<Int?>(200, 500), heard.logged.value, "$protocol: logged once each")
            assertTrue(heard.causes.value.last() is IOException, "$protocol: ${heard.causes.value.last()}")
            assertEquals(0, heard.active.value, "$protocol: the gauge of active calls")
        }

    /**
     * The other direction: request trailers above our limit fail the body under the handler, and the answer it still tries
     * fails with the same reason. That is the client's doing, not a response this side refused.
     */
    @Test fun negative_requestTrailersAboveOurLimitAreNotTheServersFailure() =
        eachProtocol { protocol ->
            if (protocol == Protocol.H1) return@eachProtocol // no field section of its own
            val heard = Heard()
            val limits: KuicksilverApplicationEngine.Configuration.() -> Unit = {
                http2 { settings { maxFieldSectionSize = 1_000 } }
                http3 { settings { maxFieldSectionSize = 1_000 } }
            }
            val (server, port) =
                server(protocol, heard, configure = limits) {
                    routing {
                        post("/upload") {
                            heard.started.update { it + 1 }
                            assertTrue(runCatching { call.receiveText() }.isFailure)
                            call.respondText("never") // the client has its answer, a 431 or a reset
                        }
                    }
                }
            val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "server.test", ":path" to "/upload")
            val trailers = listOf("x-big" to "v".repeat(1_500))
            try {
                if (protocol == Protocol.H2) {
                    RawH2Client.connect(port).use { raw ->
                        raw.preface()
                        raw.headers(1, post, endStream = false)
                        heard.awaitStarted(1)
                        raw.headers(1, trailers)
                        heard.awaitEnded(1)
                    }
                } else {
                    val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                    try {
                        val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                        val st = c.quic.openBidi()
                        st.output.writeFully(rawHeadersFrame(rawFieldSection(post)))
                        st.output.flush()
                        heard.awaitStarted(1)
                        serverStops(Http3ErrorCode.QPACK_DECOMPRESSION_FAILED) {
                            st.output.writeFully(rawHeadersFrame(rawFieldSection(trailers)))
                            st.output.flush()
                        }
                        heard.awaitEnded(1)
                        c.close()
                    } finally {
                        ep.close()
                    }
                }
            } finally {
                server.stop(100, 500)
            }
            heard.assertEndedOnce("$protocol", 1, 499)
        }
}
