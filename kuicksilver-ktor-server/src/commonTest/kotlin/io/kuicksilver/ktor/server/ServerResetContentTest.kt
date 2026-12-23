// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.client.HttpClient
import io.ktor.client.request.prepareRequest
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.HttpStatusCode
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.application.Application
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.ktor.client.Http3Discovery
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import io.kuicksilver.ktor.client.Kuicksilver as KuicksilverClient

/**
 * RFC 9110 section 15.3.6: "Since the 205 status code implies that no additional content will be provided, a server MUST
 * NOT generate content in a 205 response." Unlike a 204 or a 304 it does not end with its head by definition (RFC 9112
 * section 6.3 item 1 names those two only), so it says that its content is empty: `Content-Length: 0`, whatever the
 * application gave, over every HTTP version.
 */
class ServerResetContentTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val reset = HttpStatusCode.ResetContent
    private val paths = listOf("/empty", "/text", "/bytes", "/writer", "/channel", "/length")

    private val module: Application.() -> Unit = {
        routing {
            get("/") { call.respondText("root") }
            for (path in paths) {
                route(path) {
                    handle {
                        when (path) {
                            "/empty" -> {
                                call.respond(reset)
                            }

                            "/text" -> {
                                call.respondText("hello", status = reset)
                            }

                            "/bytes" -> {
                                call.respondBytes(ByteArray(100_000), status = reset)
                            }

                            // it would never end: a response without content does not run it
                            "/writer" -> {
                                call.respondBytesWriter(status = reset) { awaitCancellation() }
                            }

                            "/channel" -> {
                                call.respond(reset, ByteReadChannel("hello"))
                            }

                            else -> {
                                call.respondBytesWriter(status = reset, contentLength = 5) { writeFully("hello".encodeToByteArray()) }
                            }
                        }
                    }
                }
            }
        }
    }

    private suspend fun client(
        port: Int,
        version: HttpProtocolVersion,
        block: suspend (suspend (HttpMethod, String) -> Unit) -> Unit,
    ) = HttpClient(KuicksilverClient) {
        engine {
            tls { trust = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa))) }
            http3 {
                enabled = version == HttpProtocolVersion.HTTP_3_0
                if (enabled) discovery = Http3Discovery.H3Only
            }
        }
    }.use { c ->
        block { method, path ->
            withTimeout(10.seconds) {
                c.prepareRequest("https://127.0.0.1:$port$path") { this.method = method }.execute { r ->
                    assertEquals(version, r.version)
                    assertEquals(205, r.status.value, "$method $path")
                    assertEquals(listOf("0"), r.headers.getAll(HttpHeaders.ContentLength), "$method $path")
                    assertEquals(0, r.bodyAsChannel().readFullBody().size, "$method $path")
                }
            }
        }
    }

    @Test fun negative_a205CarriesNoContentOverHttp1() =
        serverTest {
            val (server, port) = tlsServer(module = module)
            try {
                for (request in paths.flatMap { listOf("GET $it", "HEAD $it") }) {
                    val host = "Host: server.test\r\n"
                    val both = "$request HTTP/1.1\r\n$host\r\nGET / HTTP/1.1\r\n${host}Connection: close\r\n\r\n"
                    val resp = withTimeout(10.seconds) { rawHttp(port, both) }
                    val head = resp.substringBefore("\r\n\r\n")
                    assertTrue(head.startsWith("HTTP/1.1 205 "), "$request: $resp")
                    val framing =
                        head.lines().filter {
                            it.startsWith("Content-Length:", ignoreCase = true) || it.startsWith("Transfer-Encoding:", ignoreCase = true)
                        }
                    assertEquals(listOf("content-length: 0"), framing.map { it.lowercase() }, "$request: $resp")
                    // the connection goes on, and the next response follows the head at once
                    assertTrue(resp.substringAfter("\r\n\r\n").startsWith("HTTP/1.1 200 "), "$request: $resp")
                    assertTrue(resp.endsWith("root"), "$request: $resp")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun negative_a205CarriesNoContentOverHttp2() =
        serverTest {
            val (server, port) = h2TlsServer(module = module)
            try {
                client(port, HttpProtocolVersion.HTTP_2_0) { get ->
                    for (path in paths) for (m in listOf(HttpMethod.Get, HttpMethod.Head)) get(m, path)
                }
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    for ((n, path) in paths.withIndex()) {
                        val stream = 2 * n + 1
                        raw.headers(stream, RawH2Client.get(path))
                        val f = assertNotNull(raw.await { it.stream == stream && it.type != RawFrame.WINDOW_UPDATE }, path)
                        assertTrue(f.type == RawFrame.HEADERS && f.endStream, "$path: the head ends the stream, not $f")
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun negative_a205CarriesNoContentOverHttp3() =
        h3ServerTest {
            val (server, port) = tlsServer(module = module)
            try {
                client(port, HttpProtocolVersion.HTTP_3_0) { get ->
                    for (path in paths) for (m in listOf(HttpMethod.Get, HttpMethod.Head)) get(m, path)
                }
                val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                try {
                    val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                    for (path in paths) {
                        val st = c.quic.openBidi()
                        val fields = listOf(":method" to "GET", ":scheme" to "https", ":authority" to "server.test", ":path" to path)
                        st.output.writeFully(rawHeadersFrame(rawFieldSection(fields)))
                        st.output.flushAndClose()
                        val types = withTimeout(10.seconds) { rawFrames(st.input.readFullBody()) }.map { it.first }
                        assertTrue(1L in types && 0L !in types, "$path: a head and no DATA, not $types")
                    }
                    c.close()
                } finally {
                    ep.close()
                }
            } finally {
                server.stop(100, 500)
            }
        }
}
