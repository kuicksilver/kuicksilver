// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.request
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.Headers
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.http.headersOf
import io.ktor.server.application.Application
import io.ktor.server.application.call
import io.ktor.server.request.header
import io.ktor.server.request.httpMethod
import io.ktor.server.response.respond
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.kuicksilver.ktor.client.Http3Discovery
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
import io.kuicksilver.ktor.client.Kuicksilver as KuicksilverClient

/**
 * RFC 9110 section 2.2: "A sender MUST NOT generate protocol elements that do not match the grammar defined by the
 * corresponding ABNF rules." A header field an application sets against the grammar of its name (section 5.1), its value
 * (section 5.5) or its Content-Length (section 8.6) is refused where it is set, over HTTP/1.1, HTTP/2 and HTTP/3 alike: on
 * the server the call fails and the client reads a 500, on the client the request fails before anything of it is sent.
 */
@OptIn(ExperimentalAtomicApi::class)
class ServerSentFieldsTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val versions = listOf(HttpProtocolVersion.HTTP_1_1, HttpProtocolVersion.HTTP_2_0, HttpProtocolVersion.HTTP_3_0)

    private val bad =
        listOf(
            "X-A" to "a\u007f",
            "X-A" to "\u007f",
            "X-A" to "half \ud83d pair",
            "X-\u00e9" to "v",
            "X-\u0416" to "v",
            "X-\u007f" to "v",
            "" to "v",
            HttpHeaders.ContentLength to "+5",
            HttpHeaders.ContentLength to "-1",
            HttpHeaders.ContentLength to "abc",
            HttpHeaders.ContentLength to "5, 5",
            HttpHeaders.ContentLength to "\u0665", // a digit, but no DIGIT
            "content-length" to "",
        )

    private fun client(version: HttpProtocolVersion) =
        HttpClient(KuicksilverClient) {
            engine {
                tls { trust = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa))) }
                http2 { enabled = version == HttpProtocolVersion.HTTP_2_0 }
                http3 { if (version == HttpProtocolVersion.HTTP_3_0) discovery = Http3Discovery.H3Only else enabled = false }
            }
        }

    /** Runs [block] with the base URL of a server of [module] and a client, once for each version of HTTP. */
    private fun overEveryVersion(
        module: Application.() -> Unit,
        block: suspend (base: String, client: HttpClient, version: HttpProtocolVersion) -> Unit,
    ) = h3ServerTest {
        val (server, port) = tlsServer(configure = { http2 { enabled = true } }) { module() }
        try {
            for (version in versions) client(version).use { c -> withTimeout(20.seconds) { block("https://127.0.0.1:$port", c, version) } }
        } finally {
            server.stop(100, 500)
        }
    }

    @Test fun negative_aServerSendsNoFieldAgainstTheGrammar() {
        val refused = AtomicInt(0)
        overEveryVersion({
            routing {
                get("/set/{i}") {
                    val (n, v) = bad[call.parameters["i"]!!.toInt()]
                    try {
                        call.response.headers.append(n, v)
                    } catch (e: IllegalArgumentException) {
                        refused.incrementAndFetch()
                        throw e
                    }
                    call.respondText("sent")
                }
                get("/content/{i}") {
                    val (n, v) = bad[call.parameters["i"]!!.toInt()]
                    call.respond(
                        object : OutgoingContent.ByteArrayContent() {
                            override val headers: Headers = headersOf(n, v)

                            override fun bytes() = "sent".encodeToByteArray()
                        },
                    )
                }
                get("/ok") { call.respondText("ok") }
            }
        }) { base, c, version ->
            refused.store(0)
            for (path in listOf("set", "content")) {
                for ((i, field) in bad.withIndex()) {
                    val r = c.get("$base/$path/$i")
                    assertEquals(version, r.version)
                    assertEquals(HttpStatusCode.InternalServerError, r.status, "$version $path ${field.first}: ${field.second}")
                }
                assertEquals("ok", c.get("$base/ok").bodyAsText())
            }
            assertEquals(bad.size, refused.load())
        }
    }

    @Test fun negative_aClientSendsNoFieldAgainstTheGrammar() {
        val calls = AtomicInt(0)
        overEveryVersion({
            routing {
                post("/") {
                    calls.incrementAndFetch()
                    call.respondText("called")
                }
            }
        }) { base, c, version ->
            calls.store(0)
            for ((n, v) in bad) {
                val e =
                    assertFailsWith<IllegalArgumentException>("$version $n: $v") {
                        c.post(base) {
                            header(n, v)
                            setBody("12345")
                        }
                    }
                if (v.length > 1) assertTrue(v !in e.message.orEmpty(), "the message has the value: ${e.message}")
                assertFailsWith<IllegalArgumentException>("$version $n: $v of the content") {
                    c.post(base) {
                        setBody(
                            object : OutgoingContent.ByteArrayContent() {
                                override val headers: Headers = headersOf(n, v)
                                override val contentType = ContentType.Text.Plain

                                override fun bytes() = "12345".encodeToByteArray()
                            },
                        )
                    }
                }
            }
            assertEquals(0, calls.load())
            assertEquals("called", c.post(base).bodyAsText())
        }
    }

    /** A method is a token too (RFC 9110 section 9.1). */
    @Test fun negative_aClientSendsNoMethodAgainstTheGrammar() {
        val calls = AtomicInt(0)
        overEveryVersion({
            intercept(io.ktor.server.application.ApplicationCallPipeline.Call) {
                calls.incrementAndFetch()
                call.respondText(call.request.httpMethod.value)
            }
        }) { base, c, version ->
            calls.store(0)
            for (m in listOf("", "G T", "GET\u007f", "G\u00e9T", "GET /a HTTP/1.1\r\nX: y\r\n\r\nGET")) {
                assertFailsWith<IllegalArgumentException>("$version $m") { c.request(base) { method = HttpMethod(m) } }
            }
            assertEquals(0, calls.load())
            assertEquals("a!B-9", c.request(base) { method = HttpMethod("a!B-9") }.bodyAsText())
        }
    }

    /** What the grammar has is sent: every tchar in a name, HTAB and OWS in a value, leading zeros in a length. */
    @Test fun fieldsWithinTheGrammarAreSent() =
        overEveryVersion({
            routing {
                post("/") {
                    call.response.headers.append("x!#$%&'*+-.^_`|~9", "a\tb")
                    call.respondText("${call.request.header("x!#$%&'*+-.^_`|~9")}|${call.request.header("x-ows")}")
                }
            }
        }) { base, c, _ ->
            val r =
                c.post(base) {
                    header("x!#$%&'*+-.^_`|~9", "c\td")
                    header("x-ows", " e ")
                    header(HttpHeaders.ContentLength, "005")
                    setBody("12345")
                }
            assertEquals("c\td|e", r.bodyAsText())
            assertEquals("a\tb", r.headers["x!#$%&'*+-.^_`|~9"])
        }
}
