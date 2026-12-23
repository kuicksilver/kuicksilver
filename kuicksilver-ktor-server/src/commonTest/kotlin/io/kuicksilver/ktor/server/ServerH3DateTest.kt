// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.fromHttpToGmtDate
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.application.install
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.server.response.respondRedirect
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.server.websocket.WebSockets
import io.ktor.server.websocket.webSocket
import io.ktor.util.date.getTimeMillis
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.UdpProxy
import io.kuicksilver.http3.UdpProxyConfig
import io.kuicksilver.http3.UdpProxyTemplate
import io.kuicksilver.http3.UdpTargetFilter
import io.kuicksilver.http3.connectUdp
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.webTransport
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.DatagramIo
import kotlinx.coroutines.withTimeout
import kotlin.math.abs
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * RFC 9110 section 6.6.1: "An origin server with a clock (as defined in Section 5.6.7) MUST generate a Date header field
 * in all 2xx (Successful), 3xx (Redirection), and 4xx (Client Error) responses". Over HTTP/3, as over HTTP/1.1 and HTTP/2, the
 * engine adds it to every final response the application left without one.
 */
class ServerH3DateTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val extended =
        http3Settings {
            enableConnectProtocol = true
            webTransport { enabled = true }
        }

    private suspend fun <T> h3(
        port: Int,
        block: suspend (Http3Connection) -> T,
    ): T {
        val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
        try {
            val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")), settings = extended)
            try {
                return block(c)
            } finally {
                c.close()
            }
        } finally {
            ep.close()
        }
    }

    /** One `date` field, an IMF-fixdate within a minute of now. */
    private fun assertDateNow(
        headers: Http3Headers,
        what: String,
    ) {
        val all = headers.fields.filter { it.first == "date" }.map { it.second }
        assertEquals(1, all.size, "$what: one date field, got $all in ${headers.fields}")
        val at = all.single().fromHttpToGmtDate().timestamp
        assertTrue(abs(getTimeMillis() - at) < 60_000, "$what: ${all.single()} is not now")
        assertTrue(all.single().endsWith(" GMT"), "$what: ${all.single()}")
    }

    @Test fun everyFinalResponseOfTheApplicationCarriesDate() =
        h3ServerTest {
            val (server, port) =
                tlsServer {
                    routing {
                        get("/ok") { call.respondText("ok") }
                        get("/writer") { call.respond(HttpStatusCode.Accepted) }
                        get("/204") { call.respond(HttpStatusCode.NoContent) }
                        get("/304") { call.respond(HttpStatusCode.NotModified) }
                        get("/302") { call.respondRedirect("/ok") }
                        get("/403") { call.respond(HttpStatusCode.Forbidden) }
                        get("/boom") { error("the handler failed") }
                    }
                }
            try {
                h3(port) { c ->
                    for ((path, status) in listOf(
                        "/ok" to 200,
                        "/writer" to 202,
                        "/204" to 204,
                        "/304" to 304,
                        "/302" to 302,
                        "/403" to 403,
                        "/nowhere" to 404, // routing's own answer
                        "/boom" to 500, // MAY in a 5xx; sent, as over HTTP/1.1 and HTTP/2
                    )) {
                        val r = withTimeout(10.seconds) { c.request(http3Request("GET", "server.test", path)) }
                        assertEquals(status, r.status, path)
                        assertDateNow(r.headers, "$status $path")
                    }
                    val head = withTimeout(10.seconds) { c.request(http3Request("HEAD", "server.test", "/ok")) }
                    assertDateNow(head.headers, "HEAD")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** The application's own Date stays, and is the only one (Ktor's DefaultHeaders sets one, a proxying handler copies one). */
    @Test fun negative_theApplicationsDateIsNotDoubled() =
        h3ServerTest {
            val own = "Tue, 15 Nov 1994 08:12:31 GMT"
            val (server, port) =
                tlsServer {
                    routing {
                        get("/own") {
                            call.response.header(HttpHeaders.Date, own)
                            call.respondText("ok")
                        }
                    }
                }
            try {
                h3(port) { c ->
                    val r = withTimeout(10.seconds) { c.request(http3Request("GET", "server.test", "/own")) }
                    assertEquals(
                        listOf(own),
                        r.headers.fields
                            .filter { it.first == "date" }
                            .map { it.second },
                    )
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** The answers a CONNECT-UDP proxy writes below the call: the 200 of a tunnel and the refusal of a target. */
    @Test fun connectUdpAnswersCarryDate() =
        h3ServerTest {
            val template = UdpProxyTemplate.wellKnown("server.test")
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
            val (server, port) = tlsServer({ http3 { connectUdp = true } }) { routing { connectUdp(proxy) } }
            try {
                h3(port) { c ->
                    val tunnel = withTimeout(10.seconds) { c.connectUdp(template, "127.0.0.1", 9) }
                    assertDateNow(tunnel.stream.stream.headers, "the tunnel's 200")
                    tunnel.close()
                    val refused =
                        assertFailsWith<Http3Exception.ConnectRejected> {
                            withTimeout(10.seconds) { c.connectUdp(template, "127.0.0.2", 9) }
                        }
                    assertEquals(403, refused.status)
                    assertDateNow(refused.headers, "a refused target")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** The 2xx that opens a WebSocket (RFC 9220) or a WebTransport session, and the answers that refuse one. */
    @Test fun extendedConnectAnswersCarryDate() =
        h3ServerTest {
            val (server, port) =
                tlsServer({
                    webSockets { overHttp3 = true }
                    http3 { webTransport { enabled = true } }
                }) {
                    install(WebSockets)
                    routing {
                        webSocket("/ws") { }
                        webTransport("/wt") { it.closed.await() }
                    }
                }
            try {
                h3(port) { c ->
                    val ws =
                        http3Request("CONNECT", "server.test", "/ws") {
                            headers = Http3Headers(listOf("sec-websocket-version" to "13"))
                        }
                    val stream = withTimeout(10.seconds) { c.connect(ws, "websocket") }
                    assertDateNow(stream.headers, "the WebSocket's 200")
                    stream.reset(io.kuicksilver.http3.Http3ErrorCode.REQUEST_CANCELLED)

                    val wt =
                        http3Request("CONNECT", "server.test", "/wt") {
                            headers =
                                Http3Headers(listOf("origin" to "https://server.test"))
                        }
                    val session = withTimeout(10.seconds) { c.webTransport(wt) }
                    assertDateNow(session.headers, "the WebTransport session's 200")
                    session.close(0, "done")

                    val refused =
                        assertFailsWith<Http3Exception.ConnectRejected> {
                            withTimeout(10.seconds) { c.connect(http3Request("CONNECT", "server.test", "/nowhere"), "websocket") }
                        }
                    assertEquals(404, refused.status)
                    assertDateNow(refused.headers, "a refused WebSocket")
                    // a protocol the engine does not serve: its own 501 (RFC 9220 section 3)
                    val unknown =
                        assertFailsWith<Http3Exception.ConnectRejected> {
                            withTimeout(10.seconds) { c.connect(http3Request("CONNECT", "server.test", "/ws"), "nothing-known") }
                        }
                    assertEquals(501, unknown.status)
                    assertNotNull(unknown.headers["date"], "the engine's own 501")
                }
            } finally {
                server.stop(100, 500)
            }
        }
}
