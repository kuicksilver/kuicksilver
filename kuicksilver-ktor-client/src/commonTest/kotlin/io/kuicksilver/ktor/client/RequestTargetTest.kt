// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.request
import io.ktor.client.request.setBody
import io.ktor.client.request.url
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpMethod
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.content.OutgoingContent
import io.ktor.http.encodedPath
import io.ktor.http.headersOf
import io.ktor.server.request.uri
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.availableForRead
import io.ktor.utils.io.readBuffer
import io.kuicksilver.ktor.client.h1.writeHeaders
import io.kuicksilver.ktor.client.h3.H3Pool.Companion.h3Path
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.test.runTest
import kotlinx.io.readString
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * The target of a request on the wire: the request-target of HTTP/1.1 (RFC 9112 section 3.2) and the `:path` of HTTP/2 and
 * HTTP/3 are one text for one URL, `absolute-path [ "?" query ]` in RFC 3986's characters. Ktor's URL parser encodes a
 * path but keeps a query as the application typed it.
 */
class RequestTargetTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** What an application types after `http://h`, and the target it is sent as. */
    private val targets =
        listOf(
            "" to "/",
            "?a=1" to "/?a=1",
            "/s?q=a|b" to "/s?q=a%7Cb",
            "/s?q=a b" to "/s?q=a%20b",
            "/s?q=\"{x}\"" to "/s?q=%22%7Bx%7D%22",
            "/s?q[]=1&q[]=2" to "/s?q%5B%5D=1&q%5B%5D=2",
            "/s?q=<a>^`\\" to "/s?q=%3Ca%3E%5E%60%5C",
            "/s?q=\u00e9" to "/s?q=%C3%A9",
            "/s?q=\u0416" to "/s?q=%D0%96",
            "/s?q=\uD83D\uDE00" to "/s?q=%F0%9F%98%80",
            // what is encoded already stays, in the case it was written in
            "/s?q=%7C%7c%20" to "/s?q=%7C%7c%20",
            "/s?q=%D0%96+x" to "/s?q=%D0%96+x",
            // every character a query may hold
            "/s?a-._~!$&'()*+,;=:@/?z" to "/s?a-._~!$&'()*+,;=:@/?z",
            "/a b/\u00e9" to "/a%20b/%C3%A9",
        )

    private suspend fun requestLine(
        overProxy: Boolean,
        block: HttpRequestBuilder.() -> Unit,
    ): String {
        val wire = ByteChannel()
        writeHeaders(HttpRequestBuilder().apply(block).build(), wire, overProxy)
        wire.flushAndClose()
        return wire.readBuffer().readString().substringBefore("\r\n")
    }

    /** One target for every protocol, the absolute-form for an HTTP proxy included. */
    @Test fun negative_aTargetHoldsOnlyUriCharacters() =
        runTest {
            for ((typed, sent) in targets) {
                assertEquals("GET $sent HTTP/1.1", requestLine(false) { url("http://h$typed") }, typed)
                assertEquals("GET http://h$sent HTTP/1.1", requestLine(true) { url("http://h$typed") }, "$typed, absolute-form")
                assertEquals(
                    sent,
                    HttpRequestBuilder()
                        .apply { url("http://h$typed") }
                        .build()
                        .url
                        .h3Path(),
                    "$typed, :path",
                )
            }
        }

    /** A path or a query set already encoded is not trusted to be so. */
    @Test fun negative_aTargetSetAsEncodedHoldsOnlyUriCharacters() =
        runTest {
            val block: HttpRequestBuilder.() -> Unit = {
                url("http://h/")
                url.encodedPath = "/a b|%7C"
            }
            assertEquals("GET /a%20b%7C%7C HTTP/1.1", requestLine(false, block))
            assertEquals(
                "/a%20b%7C%7C",
                HttpRequestBuilder()
                    .apply(block)
                    .build()
                    .url
                    .h3Path(),
            )
            val query: HttpRequestBuilder.() -> Unit = {
                url("http://h/s")
                url.encodedParameters.append("q", "a|%7C ")
            }
            assertEquals("GET /s?q=a%7C%7C%20 HTTP/1.1", requestLine(false, query))
        }

    /**
     * A control character has no place in a URL, and no encoding the application can have meant: the call fails before
     * anything is sent, over every protocol. A method is a token (RFC 9110 section 9.1).
     */
    @Test fun negative_aControlCharacterInTheTargetIsRefused() =
        runTest {
            for (c in listOf("\r", "\n", "\r\n", "\u0000", "\t", "\u001f", "\u007f")) {
                val r = HttpRequestBuilder().apply { url("http://h/s?q=a${c}b") }.build()
                val wire = ByteChannel()
                assertFailsWith<IllegalArgumentException>(c) { writeHeaders(r, wire, overProxy = false) }
                assertEquals(0, wire.availableForRead, "something was sent")
                assertFailsWith<IllegalArgumentException>(c) { r.url.h3Path() }
            }
            for (m in listOf("GET /x", "GET\r\n", "", "G\u00c9T")) {
                val r =
                    HttpRequestBuilder()
                        .apply {
                            url("http://h/")
                            method = HttpMethod(m)
                        }.build()
                val wire = ByteChannel()
                assertFailsWith<IllegalArgumentException>(m) { writeHeaders(r, wire, overProxy = false) }
                assertEquals(0, wire.availableForRead, "something was sent")
            }
        }

    /**
     * The engine refuses such a request before it looks for a connection: nothing listens on the port, and the call fails
     * for its target, not with a refused connection.
     */
    @Test fun negative_anUnsendableRequestFailsBeforeAConnection() =
        clientTest {
            for (d in listOf(null, Http3Discovery.H3Only)) {
                testClient(d).use { c ->
                    val url = if (d == null) "http://127.0.0.1:1" else "https://127.0.0.1:1"
                    assertFailsWith<IllegalArgumentException> { c.get("$url/s?q=a\r\nb") }
                    assertFailsWith<IllegalArgumentException> { c.request("$url/") { method = HttpMethod("GET /x") } }
                    // a length only the content's own fields name
                    val body =
                        object : OutgoingContent.ReadChannelContent() {
                            override val headers = headersOf("Content-Length", "abc")

                            override fun readFrom() = ByteReadChannel("hello".encodeToByteArray())
                        }
                    assertFailsWith<IllegalArgumentException> { c.post("$url/") { setBody(body) } }
                }
            }
        }

    /** Our client and our server agree on every target, over each protocol, for GET and POST alike. */
    @Test fun aTargetReachesTheServerTheSameOverEveryProtocol() =
        h3Test {
            for ((protocol, discovery) in listOf(
                HttpProtocolVersion.HTTP_1_1 to null,
                HttpProtocolVersion.HTTP_2_0 to null,
                HttpProtocolVersion.HTTP_3_0 to Http3Discovery.H3Only,
            )) {
                val plain = protocol == HttpProtocolVersion.HTTP_1_1
                val (server, port) =
                    testServer(plain, configure = { http2 { enabled = true } }) {
                        routing {
                            get("/s") { call.respondText(call.request.uri) }
                            post("/s") { call.respondText(call.request.uri) }
                        }
                    }
                try {
                    testClient(discovery).use { c ->
                        for ((typed, sent) in targets.filter { it.first.startsWith("/s") }) {
                            val url = "${if (plain) "http" else "https"}://127.0.0.1:$port$typed"
                            for (r in listOf(c.get(url), c.post(url))) {
                                assertEquals(protocol, r.version)
                                assertEquals(200, r.status.value, "$protocol $typed")
                                assertEquals(sent, r.bodyAsText(), "$protocol $typed")
                                assertEquals(
                                    url,
                                    r.call.request.url
                                        .toString(),
                                    "a redirect",
                                )
                            }
                        }
                    }
                } finally {
                    server.stopSuspend(0, 0)
                }
            }
        }
}
