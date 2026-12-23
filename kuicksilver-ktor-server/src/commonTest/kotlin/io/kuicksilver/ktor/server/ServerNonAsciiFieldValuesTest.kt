// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalAtomicApi::class, io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentDisposition
import io.ktor.http.Headers
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.http.headersOf
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCallPipeline
import io.ktor.server.application.call
import io.ktor.server.application.install
import io.ktor.server.request.header
import io.ktor.server.response.respond
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.server.websocket.WebSockets
import io.ktor.server.websocket.webSocket
import io.ktor.websocket.Frame
import io.ktor.websocket.readText
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.ktor.client.Http3Discovery
import io.kuicksilver.ktor.client.webTransport
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import io.ktor.client.plugins.websocket.WebSockets as ClientWebSockets
import io.ktor.client.plugins.websocket.webSocket as clientWebSocket
import io.kuicksilver.ktor.client.Kuicksilver as KuicksilverClient

/**
 * Header values outside ASCII through both engines (RFC 9110 section 5.5: obs-text is allowed on the wire): over HTTP/1.1,
 * HTTP/2 and HTTP/3 alike they arrive as the text that was sent, and with `allowNonAsciiFieldValues = false` the sender
 * refuses them before anything is written while the receiver still reads them.
 */
class ServerNonAsciiFieldValuesTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val versions = listOf(HttpProtocolVersion.HTTP_1_1, HttpProtocolVersion.HTTP_2_0, HttpProtocolVersion.HTTP_3_0)
    private val texts = listOf("caf\u00e9", "\u0416", "\ud83d\ude00", "a\u010ab: c", "\u20ac 5")

    private fun client(
        version: HttpProtocolVersion,
        allow: Boolean,
    ) = HttpClient(KuicksilverClient) {
        install(ClientWebSockets)
        engine {
            allowNonAsciiFieldValues = allow
            tls { trust = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa))) }
            http2 { enabled = version == HttpProtocolVersion.HTTP_2_0 }
            http3 { if (version == HttpProtocolVersion.HTTP_3_0) discovery = Http3Discovery.H3Only else enabled = false }
        }
    }

    /** Runs [block] with the authority of a server of [module] and a client, once for each version of HTTP. */
    private fun overEveryVersion(
        serverAllows: Boolean = true,
        clientAllows: Boolean = true,
        module: Application.() -> Unit,
        block: suspend (authority: String, client: HttpClient, version: HttpProtocolVersion) -> Unit,
    ) = h3ServerTest {
        val (server, port) =
            tlsServer(configure = {
                allowNonAsciiFieldValues = serverAllows
                http2 { enabled = true }
                http3 { webTransport { enabled = true } }
            }) { module() }
        try {
            for (version in versions) {
                client(version, clientAllows).use { c ->
                    withTimeout(20.seconds) { block("127.0.0.1:$port", c, version) }
                }
            }
        } finally {
            server.stop(100, 500)
        }
    }

    /** Sends back in a field, and in the content, what came in the request's fields. */
    private fun Application.echo() =
        routing {
            get("/") {
                val got = texts.indices.map { call.request.header("x-$it") }
                got.forEachIndexed { i, v -> v?.let { call.response.headers.append("x-$i", it) } }
                call.respondText(got.joinToString("|"))
            }
        }

    @Test fun valuesOutsideAsciiPassBothWays() =
        overEveryVersion(module = { echo() }) { authority, c, version ->
            repeat(2) {
                val r = c.get("https://$authority/") { texts.forEachIndexed { i, v -> header("x-$i", v) } }
                assertEquals(version, r.version)
                assertEquals(texts.joinToString("|"), r.bodyAsText())
                assertEquals(texts, texts.indices.map { r.headers["x-$it"] })
                assertEquals(setOf<String?>(null), setOf(r.headers["b"], r.headers["set-cookie"]))
            }
        }

    @Test fun negative_aServerWithoutThemSendsNone() {
        val names = AtomicInt(0)
        overEveryVersion(serverAllows = false, module = {
            routing {
                get("/set/{i}") {
                    val e =
                        assertFailsWith<IllegalArgumentException> {
                            call.response.headers.append("x-a", texts[call.parameters["i"]!!.toInt()])
                        }
                    if ("x-a" in e.message!! && texts.none { it in e.message!! }) names.incrementAndFetch()
                    throw e
                }
                get("/content/{i}") {
                    call.respond(
                        object : OutgoingContent.ByteArrayContent() {
                            override val headers: Headers = headersOf("x-a", texts[call.parameters["i"]!!.toInt()])

                            override fun bytes() = "sent".encodeToByteArray()
                        },
                    )
                }
                // received as ever, and Ktor's own encoding of a file name is ASCII
                get("/in") {
                    val name = ContentDisposition.Attachment.withParameter(ContentDisposition.Parameters.FileNameAsterisk, "\u0416")
                    call.response.headers.append(HttpHeaders.ContentDisposition, name.toString())
                    call.respondText("${call.request.header("x-a")}")
                }
            }
        }) { authority, c, version ->
            names.store(0)
            for (path in listOf("set", "content")) {
                for (i in texts.indices) {
                    val r = c.get("https://$authority/$path/$i")
                    assertEquals(HttpStatusCode.InternalServerError, r.status, "$version $path ${texts[i]}")
                }
            }
            assertEquals(texts.size, names.load())
            val r = c.get("https://$authority/in") { header("x-a", texts[1]) }
            assertEquals(texts[1], r.bodyAsText())
            assertEquals(true, r.headers[HttpHeaders.ContentDisposition]?.all { it.code < 0x80 })
        }
    }

    @Test fun negative_aClientWithoutThemSendsNone() {
        val calls = AtomicInt(0)
        overEveryVersion(clientAllows = false, module = {
            routing {
                get("/") {
                    calls.incrementAndFetch()
                    call.response.headers.append("x-a", texts[1])
                    call.respondText("ok")
                }
            }
        }) { authority, c, version ->
            calls.store(0)
            for (v in texts) {
                val e = assertFailsWith<IllegalArgumentException>("$version $v") { c.get("https://$authority/") { header("X-Name", v) } }
                assertTrue("X-Name" in e.message!! && v !in e.message!!, e.message)
            }
            assertEquals(0, calls.load())
            val r: HttpResponse = c.get("https://$authority/") { header("X-Name", "ascii") }
            assertEquals(texts[1], r.headers["x-a"])
        }
    }

    private fun Application.webSockets() {
        install(WebSockets)
        routing {
            get("/") { call.respondText("ok") }
            route("/ws") {
                intercept(ApplicationCallPipeline.Plugins) { call.response.headers.append("x-reply", texts[1]) }
                webSocket { send(Frame.Text("${call.request.header("x-ask")}")) }
            }
        }
    }

    @Test fun valuesOutsideAsciiPassInAWebSocketHandshake() =
        overEveryVersion(module = { webSockets() }) { authority, c, version ->
            c.get("https://$authority/") // a WebSocket goes over HTTP/2 on a connection the client has (RFC 8441 section 3)
            c.clientWebSocket("wss://$authority/ws", { header("x-ask", texts[2]) }) {
                assertEquals(version, call.response.version)
                assertEquals(texts[1], call.response.headers["x-reply"])
                assertEquals(texts[2], (incoming.receive() as Frame.Text).readText())
            }
        }

    @Test fun negative_aWebSocketHandshakeIsHeldToTheOption() {
        overEveryVersion(clientAllows = false, module = { webSockets() }) { authority, c, version ->
            c.get("https://$authority/")
            assertFailsWith<IllegalArgumentException>("$version") {
                c.clientWebSocket("wss://$authority/ws", { header("x-ask", texts[2]) }) { }
            }
            c.clientWebSocket("wss://$authority/ws") { assertEquals("null", (incoming.receive() as Frame.Text).readText()) }
        }
        overEveryVersion(serverAllows = false, module = { webSockets() }) { authority, c, version ->
            c.get("https://$authority/")
            val e = assertFailsWith<Exception>("$version") { c.clientWebSocket("wss://$authority/ws") { } }
            assertTrue("500" in e.toString() + e.cause, "$version: $e")
        }
    }

    @Test fun aWebTransportHandshakeIsHeldToTheOption() {
        val module: Application.() -> Unit = {
            routing {
                webTransport("/wt") { s ->
                    s.sendDatagram(ByteArray(1))
                    s.closed.await()
                }
            }
        }
        for (allow in listOf(true, false)) {
            overEveryVersion(clientAllows = allow, module = module) { authority, c, version ->
                if (version != HttpProtocolVersion.HTTP_3_0) return@overEveryVersion
                val headers = Http3Headers.of("x-ask" to texts[2])
                if (allow) {
                    c.webTransport("https://$authority/wt", headers = headers).close()
                } else {
                    val e = assertFailsWith<IllegalArgumentException> { c.webTransport("https://$authority/wt", headers = headers) }
                    assertTrue("x-ask" in e.message!! && "allowNonAsciiFieldValues" in e.message!!, e.message)
                }
            }
        }
    }
}
