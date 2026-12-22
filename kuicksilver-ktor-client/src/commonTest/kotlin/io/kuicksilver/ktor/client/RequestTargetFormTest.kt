// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.request
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpMethod
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.takeFrom
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readBuffer
import io.kuicksilver.ktor.client.h1.writeHeaders
import io.kuicksilver.ktor.server.webTransport
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.test.runTest
import kotlinx.io.readString
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * What the engine sends as the request's target for a URL without a path. RFC 9110 section 7.1: "For OPTIONS
 * (Section 9.3.7), the request target can be a single asterisk ("*")", which names the server as a whole (section 9.3.7).
 * Every other request, and an OPTIONS with a query, gets "/" (RFC 9112 section 3.2.1, RFC 9113 section 8.3.1, RFC 9114
 * section 4.3.1).
 */
class RequestTargetFormTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** What follows the authority in the URL, the method, and the target each version sends. */
    private val cases =
        listOf(
            Triple("", HttpMethod.Options, "*"),
            Triple("/", HttpMethod.Options, "/"),
            Triple("?a=1", HttpMethod.Options, "/?a=1"),
            Triple("?", HttpMethod.Options, "/?"),
            Triple("/x", HttpMethod.Options, "/x"),
            Triple("#f", HttpMethod.Options, "*"),
            Triple("", HttpMethod.Get, "/"),
            Triple("", HttpMethod.Head, "/"),
            Triple("?a=1", HttpMethod.Get, "/?a=1"),
        )

    private suspend fun requestLine(
        url: String,
        method: HttpMethod,
        overProxy: Boolean,
    ): String {
        val wire = ByteChannel()
        val data =
            HttpRequestBuilder()
                .apply {
                    this.url.takeFrom(url)
                    this.method = method
                }.build()
        writeHeaders(data, wire, overProxy = overProxy)
        wire.flushAndClose()
        return wire
            .readBuffer()
            .readString()
            .lineSequence()
            .first()
    }

    /** RFC 9112 section 3.2.4: a client "MUST send only "*" (%x2A) as the request-target" for a server-wide OPTIONS. */
    @Test fun http1SendsAsteriskForAServerWideOptions() =
        runTest {
            for ((rest, method, target) in cases) {
                assertEquals("${method.value} $target HTTP/1.1", requestLine("http://server.test$rest", method, false), rest)
            }
        }

    /**
     * To a proxy the target is in absolute form; for a server-wide OPTIONS it is the URI with an empty path, which the last
     * proxy turns into "*" (RFC 9112 section 3.2.4: `OPTIONS http://www.example.org:8001 HTTP/1.1`).
     */
    @Test fun http1ToAProxySendsTheUriWithoutAPathForAServerWideOptions() =
        runTest {
            for ((rest, method, target) in cases) {
                val expected = "http://server.test:8001" + if (target == "*") "" else target
                assertEquals("${method.value} $expected HTTP/1.1", requestLine("http://server.test:8001$rest", method, true), rest)
            }
        }

    private suspend fun HttpClient.check(
        port: Int,
        version: HttpProtocolVersion,
    ) {
        for ((rest, method, target) in cases) {
            if (method == HttpMethod.Head) continue // the server answers with the target in the body
            val r = request("https://127.0.0.1:$port$rest") { this.method = method }
            assertEquals(version, r.version)
            assertEquals(target, r.bodyAsText(), "${method.value} $rest")
        }
    }

    /** RFC 9113 section 8.3.1: a server-wide OPTIONS "MUST include a ":path" pseudo-header field with a value of '*'". */
    @Test fun http2SendsAsteriskForAServerWideOptions() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r ->
                r.respond(200)
                r.sendBody(ByteReadChannel(r.path.orEmpty().encodeToByteArray()))
            }) { port, _ -> testClient().use { it.check(port, HttpProtocolVersion.HTTP_2_0) } }
        }

    /**
     * RFC 9114 section 4.3.1: "An OPTIONS request that does not include a path component includes the value * (ASCII 0x2a)
     * for the :path pseudo-header field".
     */
    @Test fun http3SendsAsteriskForAServerWideOptions() =
        h3Test {
            RawH3Server.run(onRequest = { _, r -> r.answer(r.path.orEmpty()) }) { server ->
                testClient(Http3Discovery.H3Only).use { it.check(server.port, HttpProtocolVersion.HTTP_3_0) }
            }
        }

    /** A WebTransport CONNECT names a resource, never the server: no path is "/", also before a query. */
    @Test fun aWebTransportSessionWithoutAPathAsksForSlash() =
        h3Test {
            val (server, port) =
                testServer(configure = { http3 { webTransport { enabled = true } } }) {
                    routing { webTransport("/") { session -> session.closed.await() } }
                }
            try {
                testClient(Http3Discovery.H3Only).use { c ->
                    for (rest in listOf("", "?a=1")) c.webTransport("https://127.0.0.1:$port$rest").close(0, "done")
                }
            } finally {
                server.stopSuspend(100, 1000)
            }
        }
}
