// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.client.HttpClient
import io.ktor.client.request.header
import io.ktor.client.request.request
import io.ktor.http.HttpMethod
import io.ktor.http.HttpProtocolVersion
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.application.Application
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.kuicksilver.http3.Http3EarlyDataPolicy
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.http3Request
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import io.kuicksilver.ktor.client.Kuicksilver as KuicksilverClient

/**
 * `Early-Data: 1` from a gateway that forwarded a request it received in early data (RFC 8470 section 5.1): the request
 * may be a replay, whatever the TLS state of this hop. `receivedEarly` says so, and a request the early-data policy does
 * not declare replayable is answered with 425 Too Early (waiting for this hop's handshake cannot make it safe).
 */
class ServerEarlyDataHeaderTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private var unsafeCalls = 0

    private var sendPipelines = 0

    private val routes: Application.() -> Unit = {
        sendPipeline.intercept(io.ktor.server.response.ApplicationSendPipeline.Before) { sendPipelines++ }
        routing {
            get("/e") { call.respondText("early=${call.request.receivedEarly}") }
            post("/p") {
                unsafeCalls++
                call.respondText("processed")
            }
        }
    }

    @Test fun gatewayMarkedGetIsReceivedEarlyOverH1() =
        serverTest {
            val (server, port) = tlsServer(module = routes)
            try {
                val plain = rawHttp(port, "GET /e HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n")
                assertTrue(plain.endsWith("early=false"), plain)
                val marked = rawHttp(port, "GET /e HTTP/1.1\r\nHost: server.test\r\nEarly-Data: 1\r\nConnection: close\r\n\r\n")
                assertTrue(marked.endsWith("early=true"), marked)
                // "Multiple or invalid instances of the header field MUST be treated as equivalent to a single instance with a value of 1"
                val invalid = rawHttp(port, "GET /e HTTP/1.1\r\nHost: server.test\r\nEarly-Data: 0\r\nConnection: close\r\n\r\n")
                assertTrue(invalid.endsWith("early=true"), invalid)
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun negative_gatewayMarkedPostIsTooEarlyOverH1() =
        serverTest {
            val (server, port) = tlsServer(module = routes)
            try {
                val resp =
                    rawHttp(
                        port,
                        "POST /p HTTP/1.1\r\nHost: server.test\r\nEarly-Data: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                assertTrue(resp.startsWith("HTTP/1.1 425"), resp)
                assertTrue("\r\nDate: " in resp, resp)
                assertEquals(0, unsafeCalls, "the application processed a request that may be a replay")
                assertEquals(0, sendPipelines, "the 425 is the engine's own, as over HTTP/2 and HTTP/3")
            } finally {
                server.stop(100, 500)
            }
        }

    /** Replayable: whatever is under `/e`, with a POST that says it is idempotent, and nothing else. */
    private val policy =
        Http3EarlyDataPolicy.WaitForHandshake { req ->
            check(req.headers["x-fail"] == null) { "a policy's own failure" }
            (req.method == "GET" && req.path?.startsWith("/e") == true && isOurs(req.authority)) ||
                (req.method == "POST" && req.headers["idempotency-key"] == "k1")
        }

    /** `server.test` over HTTP/1.1; the client of the HTTP/2 test names the address it connects to. */
    private fun isOurs(authority: String?) = authority == "server.test" || authority?.startsWith("127.0.0.1:") == true

    /** Request lines and fields, and the status [policy] leads to. */
    private val underThePolicy =
        listOf(
            Triple("GET", "/e?a=1", emptyList<Pair<String, String>>()) to 200,
            Triple("GET", "/admin/run", emptyList<Pair<String, String>>()) to 425,
            Triple("HEAD", "/e", emptyList<Pair<String, String>>()) to 425,
            Triple("POST", "/p", listOf("idempotency-key" to "k1")) to 200,
            Triple("POST", "/p", emptyList<Pair<String, String>>()) to 425,
            Triple("GET", "/e", listOf("x-fail" to "1")) to 425,
        )

    /** The engine's `http3 { earlyData { policy } }` decides over HTTP/1.1, for an origin-form and an absolute-form target. */
    @Test fun negative_theConfiguredPolicyDecidesOverH1() =
        serverTest {
            val (server, port) = tlsServer({ http3 { earlyData { policy = this@ServerEarlyDataHeaderTest.policy } } }, module = routes)
            try {
                for ((request, status) in underThePolicy) {
                    val (method, path, fields) = request
                    for (target in listOf(path, "https://server.test$path")) {
                        val more = fields.joinToString("") { (n, v) -> "${n.uppercase()}: $v\r\n" }
                        val length = if (method == "POST") "Content-Length: 0\r\n" else ""
                        val head = "$method $target HTTP/1.1\r\nHost: server.test\r\nEarly-Data: 1\r\nConnection: close\r\n"
                        val resp = rawHttp(port, "$head$more$length\r\n")
                        assertTrue(resp.startsWith("HTTP/1.1 $status "), "$method $target $fields: $resp")
                    }
                }
                val unmarked = rawHttp(port, "POST /p HTTP/1.1\r\nHost: server.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                assertTrue(unmarked.endsWith("processed"), "the policy is for early requests only: $unmarked")
            } finally {
                server.stop(100, 500)
            }
        }

    /** And over HTTP/2. */
    @Test fun negative_theConfiguredPolicyDecidesOverH2() =
        serverTest {
            val (server, port) = h2TlsServer({ http3 { earlyData { policy = this@ServerEarlyDataHeaderTest.policy } } }, module = routes)
            try {
                HttpClient(KuicksilverClient) {
                    expectSuccess = false
                    engine {
                        tls { trust = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa))) }
                        http3 { enabled = false }
                    }
                }.use { client ->
                    for ((request, status) in underThePolicy) {
                        val (method, path, fields) = request
                        val resp =
                            withTimeout(10.seconds) {
                                client.request("https://127.0.0.1:$port$path") {
                                    this.method = HttpMethod(method)
                                    header("Early-Data", "1")
                                    for ((n, v) in fields) header(n, v)
                                }
                            }
                        assertEquals(HttpProtocolVersion.HTTP_2_0, resp.version)
                        assertEquals(status, resp.status.value, "$method $path $fields")
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun negative_gatewayMarkedRequestsOverH3() =
        h3ServerTest {
            val (server, port) = tlsServer(module = routes)
            try {
                val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                try {
                    val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                    try {
                        val early = Http3Headers(listOf("early-data" to "1"))
                        val get =
                            c.request(
                                http3Request("GET", "server.test", "/e") {
                                    headers = early
                                },
                            )
                        assertEquals("early=true", get.body.readFullBody().decodeToString())
                        val post =
                            c.request(
                                http3Request("POST", "server.test", "/p") {
                                    headers = early
                                },
                            )
                        assertEquals(425, post.status)
                        assertTrue(post.headers["date"] != null, "RFC 9110 section 6.6.1: Date on a 4xx")
                        post.body.readFullBody()
                        assertEquals(0, unsafeCalls, "the application processed a request that may be a replay")
                    } finally {
                        c.close()
                    }
                } finally {
                    ep.close()
                }
            } finally {
                server.stop(100, 500)
            }
        }
}
