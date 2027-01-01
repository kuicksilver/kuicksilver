// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.post
import io.ktor.client.request.request
import io.ktor.client.request.setBody
import io.ktor.client.request.takeFrom
import io.ktor.client.request.url
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpMethod
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.content.OutgoingContent
import io.ktor.http.content.TextContent
import io.ktor.server.application.install
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondText
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readBuffer
import io.ktor.websocket.Frame
import io.ktor.websocket.readText
import io.ktor.websocket.send
import io.kuicksilver.ktor.client.h1.ExpectationFailedKey
import io.kuicksilver.ktor.client.h1.writeHeaders
import io.kuicksilver.ktor.client.h3.H3Pool
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.test.runTest
import kotlinx.io.readString
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import io.ktor.server.websocket.WebSockets as ServerWebSockets
import io.ktor.server.websocket.webSocket as serverWebSocket

/**
 * The request fields the engine sends, for the same request over HTTP/1.1 (the head [writeHeaders] writes) and over
 * HTTP/2 and HTTP/3 (the field list `H3Pool.headersOf` makes for both). An application may spell a field name in any
 * case (RFC 9110 section 5.1: field names are case-insensitive), typically lower case when it copies the fields of an
 * HTTP/2 or HTTP/3 request it received.
 */
class RequestFieldsTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun request(
        body: Any? = null,
        method: HttpMethod = HttpMethod.Post,
        block: HttpRequestBuilder.() -> Unit = {},
    ): HttpRequestData =
        HttpRequestBuilder()
            .apply {
                url("http://127.0.0.1:8080/")
                this.method = method
                body?.let { setBody(it) }
                block()
            }.build()

    /** A streamed body of 5 bytes that declares no length of its own. */
    private fun streamed() =
        object : OutgoingContent.ReadChannelContent() {
            override fun readFrom() = ByteReadChannel("hello".encodeToByteArray())
        }

    /** The field lines of the HTTP/1.1 head of [r], names in lower case. */
    private suspend fun h1(
        r: HttpRequestData,
        last: Boolean = false,
    ): List<Pair<String, String>> {
        val wire = ByteChannel()
        writeHeaders(r, wire, overProxy = false, last = last)
        wire.flushAndClose()
        return wire
            .readBuffer()
            .readString()
            .substringBefore("\r\n\r\n")
            .lines()
            .drop(1)
            .map { it.substringBefore(':').lowercase() to it.substringAfter(':').trim() }
    }

    /** The regular fields of [r] over HTTP/2 and HTTP/3. */
    private fun h23(r: HttpRequestData): List<Pair<String, String>> = H3Pool.headersOf(r).fields

    private fun List<Pair<String, String>>.of(name: String) = filter { it.first == name }.map { it.second }

    /**
     * RFC 9110 section 5.3: "a sender MUST NOT generate multiple field lines with the same name in a message [...] unless
     * that field's definition allows multiple field line values to be recombined as a comma-separated list", and
     * Content-Length is no such field (section 8.6). Before, `content-length` in lower case went out next to the engine's
     * own Content-Length.
     */
    @Test fun negative_aLowerCaseContentLengthIsSentOnce() =
        runTest {
            for (name in listOf("content-length", "Content-Length", "CONTENT-LENGTH")) {
                val r = request(streamed()) { headers.append(name, "5") }
                assertEquals(listOf("5"), h1(r).of("content-length"), "HTTP/1.1, $name")
                assertEquals(listOf("5"), h23(r).of("content-length"), "HTTP/2 and HTTP/3, $name")
            }
        }

    /**
     * RFC 9112 section 6.2: "A sender MUST NOT send a Content-Length header field in any message that contains a
     * Transfer-Encoding header field." Before, both went out when the application spelled them in lower case.
     */
    @Test fun negative_aLowerCaseContentLengthNeverComesWithTransferEncoding() =
        runTest {
            for ((length, coding) in listOf("content-length" to "transfer-encoding", "Content-Length" to "Transfer-Encoding")) {
                val r =
                    request(streamed()) {
                        headers.append(length, "5")
                        headers.append(coding, "chunked")
                    }
                val head = h1(r)
                assertEquals(listOf("chunked"), head.of("transfer-encoding"), "$length: $head")
                assertEquals(emptyList(), head.of("content-length"), "$length: $head")
                // HTTP/2 and HTTP/3 have no transfer codings (RFC 9113 section 8.2.2, RFC 9114 section 4.2)
                assertEquals(emptyList(), h23(r).of("transfer-encoding"))
                assertEquals(listOf("5"), h23(r).of("content-length"))
            }
        }

    /**
     * A gateway copies the fields of a request it received and sends a content of its own: the server reads that content
     * and its length over every protocol, and an HTTP/1.1 connection carries the next request (RFC 9110 section 8.6: a
     * Content-Length "that is known to be incorrect" is not forwarded).
     */
    @Test fun negative_aCopiedContentLengthDoesNotReplaceTheContents() =
        overEveryProtocol { c, url, protocol ->
            for (given in listOf("12", "3", "0", "5")) {
                for (body in listOf(TextContent("hello", ContentType.Text.Plain), "hello".encodeToByteArray())) {
                    val r =
                        c.post(url) {
                            headers.append("content-length", given)
                            setBody(body)
                        }
                    assertEquals(protocol, r.version)
                    assertEquals("5 hello", r.bodyAsText(), "$protocol, $given")
                }
            }
        }

    /** A Content-Length that is no number is the application's mistake, no copy of a message: the call fails, nothing goes out. */
    @Test fun negative_aContentLengthThatIsNoNumberFailsTheCall() =
        overEveryProtocol { c, url, protocol ->
            for (given in listOf("abc", "+5", "")) {
                assertFailsWith<IllegalArgumentException>("$protocol, $given") {
                    c.post(url) {
                        headers.append("content-length", given)
                        setBody("hello")
                    }
                }
            }
        }

    /**
     * RFC 9110 section 8.6: "A user agent SHOULD NOT send a Content-Length header field when the request message does not
     * contain content and the method semantics do not anticipate such data." The server sees none in a GET, a HEAD, a DELETE
     * or a WebSocket's handshake (over HTTP/2 and HTTP/3 a CONNECT, whatever method the application named), and 0 in a POST
     * without content, over every protocol and whatever the application's fields say.
     */
    @Test fun negative_onlyAMethodWithContentDeclaresNone() =
        overEveryProtocol { c, url, protocol ->
            for (given in listOf(null, "0", "12")) {
                for ((method, seen) in listOf("GET" to "none", "HEAD" to "none", "DELETE" to "none", "POST" to "0")) {
                    val r =
                        c.request(url) {
                            this.method = HttpMethod(method)
                            given?.let { headers.append("content-length", it) }
                        }
                    assertEquals(protocol, r.version)
                    assertEquals(seen, r.headers["X-Length"], "$protocol, $method, $given")
                }
                val methods = if (protocol == HttpProtocolVersion.HTTP_1_1) listOf("GET") else listOf("GET", "POST")
                for (method in methods) {
                    c.webSocket({
                        url(url.replaceFirst("http", "ws") + "ws")
                        this.method = HttpMethod(method)
                        given?.let { headers.append("content-length", it) }
                    }) {
                        assertEquals(protocol, call.response.version)
                        assertEquals("none", (incoming.receive() as Frame.Text).readText(), "$protocol, WebSocket, $given")
                    }
                }
            }
        }

    /** Bytes that do not say their length: [made] counts how often they were asked for, each time one more of them. */
    private class CountedBytes : OutgoingContent.ByteArrayContent() {
        var made = 0

        override fun bytes() = "hello".encodeToByteArray() + ByteArray(made++) { '!'.code.toByte() }
    }

    /**
     * RFC 9110 section 8.6: "A user agent SHOULD send Content-Length in a request when the method defines a meaning for
     * enclosed content and it is not sending Transfer-Encoding." Bytes have a length even when their content does not say
     * it. They are asked for once in a call, and what was measured is what is sent; a call sent again asks for them anew.
     */
    @Test fun negative_bytesThatSayNoLengthAreMadeOnceAndMeasured() =
        overEveryProtocol { c, url, protocol ->
            for (given in listOf(null, "12", "5")) {
                val content = CountedBytes()
                val r =
                    c.post(url) {
                        given?.let { headers.append("content-length", it) }
                        setBody(content)
                    }
                assertEquals(protocol, r.version)
                assertEquals("5 hello", r.bodyAsText(), "$protocol, $given")
                assertEquals(1, content.made, "$protocol, $given")
            }
            val content = CountedBytes()
            val wrapped =
                object : OutgoingContent.ContentWrapper(content) {
                    override fun copy(delegate: OutgoingContent) = this
                }
            val first = c.post(url) { setBody(wrapped) }
            assertEquals("5 hello", first.bodyAsText(), "$protocol")
            // made from the first call's request, with the attributes it had in the engine
            val again = c.request(HttpRequestBuilder().takeFrom(first.call.request))
            assertEquals("6 hello!", again.bodyAsText(), "$protocol, sent again")
            assertEquals(2, content.made, "$protocol, sent again")
        }

    /**
     * [block] with a client whose requests go over each protocol, and the URL of a server that answers a POST with the
     * Content-Length it got and the content, any request with that length in X-Length, and a WebSocket at `ws` with it as
     * its first frame.
     */
    private fun overEveryProtocol(block: suspend (HttpClient, String, HttpProtocolVersion) -> Unit) =
        h3Test {
            for ((protocol, discovery) in listOf(
                HttpProtocolVersion.HTTP_1_1 to null,
                HttpProtocolVersion.HTTP_2_0 to null,
                HttpProtocolVersion.HTTP_3_0 to Http3Discovery.H3Only,
            )) {
                val plain = protocol == HttpProtocolVersion.HTTP_1_1
                val (server, port) =
                    testServer(plain, configure = { http2 { enabled = true } }) {
                        install(ServerWebSockets)
                        routing {
                            route("/") {
                                handle {
                                    val length = call.request.headers["Content-Length"]
                                    call.response.headers.append("X-Length", length ?: "none")
                                    call.respondText("$length ${call.receiveText()}")
                                }
                            }
                            serverWebSocket("/ws") { send(Frame.Text(call.request.headers["Content-Length"] ?: "none")) }
                        }
                    }
                try {
                    testClient(discovery, block = { install(WebSockets) }).use { c ->
                        block(c, "${if (plain) "http" else "https"}://127.0.0.1:$port/", protocol)
                    }
                } finally {
                    server.stopSuspend(0, 0)
                }
            }
        }

    /** Content-Type is a singleton field too: the body's type and a lower-case field of the request made two. */
    @Test fun negative_aLowerCaseContentTypeIsSentOnce() =
        runTest {
            for (name in listOf("content-type", "Content-Type")) {
                val typed = request(TextContent("{}", ContentType.Application.Json)) { headers.append(name, "text/plain") }
                assertEquals(listOf("application/json"), h1(typed).of("content-type"), "HTTP/1.1, $name: the body's type")
                assertEquals(listOf("application/json"), h23(typed).of("content-type"), "HTTP/2 and HTTP/3, $name")
                val untyped = request(streamed()) { headers.append(name, "text/plain") }
                assertEquals(listOf("text/plain"), h1(untyped).of("content-type"), "HTTP/1.1, $name: the request's field")
                assertEquals(listOf("text/plain"), h23(untyped).of("content-type"), "HTTP/2 and HTTP/3, $name")
            }
        }

    /**
     * RFC 9113 section 8.2.3: the Cookie field "contains multiple values, but does not use a COMMA (",") as a separator",
     * and the lines an HTTP/2 or HTTP/3 request splits it into are joined with "; " before they go anywhere else. The
     * cookies of a request go out as one field joined that way, whatever case the application spelled the name in and
     * wherever the values come from (the request, its content, both spellings).
     */
    @Test fun negative_cookiesAreNeverJoinedWithAComma() =
        runTest {
            for (names in listOf("cookie" to "cookie", "Cookie" to "Cookie", "COOKIE" to "cookie", "Cookie" to "cookie")) {
                val r =
                    request {
                        headers.append(names.first, "a=1")
                        headers.append(names.second, "b=2")
                    }
                assertEquals(listOf("a=1; b=2"), h1(r).of("cookie"), "HTTP/1.1, $names")
                assertEquals(listOf("a=1; b=2"), h23(r).of("cookie"), "HTTP/2 and HTTP/3, $names")
            }
            val one = request { headers.append("cookie", "a=1; b=2") }
            assertEquals(listOf("a=1; b=2"), h1(one).of("cookie"))
            assertEquals(emptyList(), h1(request()).of("cookie"))
            val inContent =
                object : OutgoingContent.ByteArrayContent() {
                    override val headers = io.ktor.http.headersOf("cookie", "b=2")

                    override fun bytes() = "hello".encodeToByteArray()
                }
            val both = request(inContent) { headers.append("cookie", "a=1") }
            assertEquals(listOf("a=1; b=2"), h1(both).of("cookie"), "a cookie of the content's")
        }

    /** One Expect line with a body, whatever the case of the application's field; before, `expect` came twice. */
    @Test fun negative_aLowerCaseExpectIsSentOnce() =
        runTest {
            for (name in listOf("expect", "Expect")) {
                val r = request(streamed()) { headers.append(name, "100-continue") }
                assertEquals(listOf("100-continue"), h1(r).of("expect"), "HTTP/1.1, $name")
                assertEquals(listOf("100-continue"), h23(r).of("expect"), "HTTP/2 and HTTP/3, $name")
            }
        }

    /**
     * RFC 9110 section 10.1.1: "A client MUST NOT generate a 100-continue expectation in a request that does not include
     * content." Over HTTP/1.1 the field was dropped (in its canonical spelling only); over HTTP/2 and HTTP/3 it went out.
     * The request sent again after a 417 carries none either ("SHOULD repeat that request without a 100-continue
     * expectation").
     */
    @Test fun negative_expectWithoutContentIsNotSent() =
        runTest {
            for (name in listOf("expect", "Expect")) {
                for (method in listOf(HttpMethod.Get, HttpMethod.Delete, HttpMethod.Post)) {
                    val r = request(method = method) { headers.append(name, "100-continue") }
                    assertEquals(emptyList(), h1(r).of("expect"), "HTTP/1.1, $name, ${method.value}")
                    assertEquals(emptyList(), h23(r).of("expect"), "HTTP/2 and HTTP/3, $name, ${method.value}")
                }
                val refused = request(streamed()) { headers.append(name, "100-continue") }
                refused.attributes.put(ExpectationFailedKey, Unit)
                assertEquals(emptyList(), h1(refused).of("expect"), "HTTP/1.1, $name, after a 417")
                assertEquals(emptyList(), h23(refused).of("expect"), "HTTP/2 and HTTP/3, $name, after a 417")
            }
        }

    /**
     * RFC 9112 section 3.2: "If the target URI includes an authority component, then a client MUST send a field value for
     * Host that is identical to that authority component, excluding any userinfo subcomponent and its "@" delimiter".
     * The request's authority is its URL's over every protocol: one Host line with it over HTTP/1.1, `:authority` and
     * no `host` field over HTTP/2 and HTTP/3 (RFC 9113 section 8.3.1, RFC 9114 section 4.3.1). Before, HTTP/1.1 sent an
     * application's Host field as given, so one call reached another virtual host over HTTP/1.1 than over HTTP/2 or
     * HTTP/3, depending on what ALPN or the protocol race picked.
     */
    @Test fun negative_anApplicationsHostFieldIsNotSent() =
        runTest {
            for (name in listOf("Host", "host")) {
                for (value in listOf("other.example", "127.0.0.1:8080", "127.0.0.1")) {
                    val r = request(method = HttpMethod.Get) { headers.append(name, value) }
                    assertEquals(listOf("127.0.0.1:8080"), h1(r).of("host"), "HTTP/1.1, $name: $value")
                    assertEquals(emptyList(), h23(r).of("host"), "HTTP/2 and HTTP/3, $name: $value")
                }
            }
            // the URL's default port is not part of the authority sent (RFC 9110 section 4.2.3)
            val plain =
                HttpRequestBuilder()
                    .apply {
                        url("http://example.test:80/")
                        headers.append("Host", "example.test:80")
                    }.build()
            assertEquals(listOf("example.test"), h1(plain).of("host"))
        }

    /**
     * RFC 9113 section 8.2.2 and RFC 9114 section 4.2: "The only exception to this is the TE header field, which MAY be
     * present in an HTTP/2 request; when it is, it MUST NOT contain any value other than "trailers"". An application's
     * `TE: trailers` (gRPC clients send it, and servers read from it that no intermediary dropped trailers) goes out over
     * HTTP/2 and HTTP/3 as over HTTP/1.1; any other value is HTTP/1.1's and stays out. Before, the field was dropped
     * whatever its value.
     */
    @Test fun negative_teGoesOutOnlyAsTrailers() =
        runTest {
            for (name in listOf("TE", "te")) {
                for (value in listOf("trailers", "Trailers", " trailers ")) {
                    val r = request(method = HttpMethod.Get) { headers.append(name, value) }
                    assertEquals(listOf("trailers"), h23(r).of("te"), "HTTP/2 and HTTP/3, $name: '$value'")
                    assertEquals(listOf(value.trim()), h1(r).of("te"), "HTTP/1.1, $name: '$value'")
                }
                for (value in listOf("gzip", "trailers, deflate;q=0.5", "", "trailers;q=1")) {
                    val r = request(method = HttpMethod.Get) { headers.append(name, value) }
                    assertEquals(emptyList(), h23(r).of("te"), "HTTP/2 and HTTP/3, $name: '$value'")
                }
                // two field lines are one list (RFC 9110 section 5.3): not "trailers" alone
                val twice =
                    request(method = HttpMethod.Get) {
                        headers.append(name, "trailers")
                        headers.append(name, "gzip")
                    }
                assertEquals(emptyList(), h23(twice).of("te"))
            }
        }

    /**
     * RFC 9112 section 9.6: "A sender SHOULD send a Connection header field [...] containing the "close" connection option
     * when it intends to close a connection": once, after the application's own options; an upgrade is left alone.
     */
    @Test fun negative_theLastRequestOfAConnectionSaysCloseOnce() =
        runTest {
            val expected =
                listOf(
                    null to listOf("close"),
                    "close" to listOf("close"),
                    "foo, CLOSE" to listOf("foo, CLOSE"),
                    "foo" to listOf("foo, close"),
                    "" to listOf("close"),
                    "Upgrade" to listOf("Upgrade"),
                    "foo, upgrade" to listOf("foo, upgrade"),
                )
            for ((given, sent) in expected) {
                val r = request { given?.let { headers.append("Connection", it) } }
                assertEquals(sent, h1(r, last = true).of("connection"), "$given")
                assertEquals(listOfNotNull(given), h1(r).of("connection"), "not the last: $given")
            }
            val r = request { headers.append("TE", "trailers") }
            assertEquals(listOf("TE, close"), h1(r, last = true).of("connection"))
        }

    /**
     * RFC 9110 section 10.1.4: "A sender of TE MUST also send a "TE" connection option within the Connection header
     * field to inform intermediaries not to forward this field." Over HTTP/1.1 the engine adds the option to the
     * application's Connection field, or sends one, whenever a TE field goes out, and never twice. Before, `TE` went out
     * without it.
     */
    @Test fun negative_teOverHttp1ComesWithItsConnectionOption() =
        runTest {
            fun connectionOf(block: HttpRequestBuilder.() -> Unit) = request(method = HttpMethod.Get, block = block)
            assertEquals(listOf("TE"), h1(connectionOf { headers.append("TE", "trailers") }).of("connection"))
            assertEquals(listOf("TE"), h1(connectionOf { headers.append("te", "gzip;q=0.5") }).of("connection"))
            val close =
                connectionOf {
                    headers.append("TE", "trailers")
                    headers.append("Connection", "close")
                }
            assertEquals(listOf("close, TE"), h1(close).of("connection"))
            for (given in listOf("TE", "te, close", "keep-alive,Te")) {
                val named =
                    connectionOf {
                        headers.append("TE", "trailers")
                        headers.append("connection", given)
                    }
                assertEquals(listOf(given), h1(named).of("connection"), given)
            }
            // without a TE field the Connection field is the application's, or none
            assertEquals(listOf("close"), h1(connectionOf { headers.append("Connection", "close") }).of("connection"))
            assertEquals(emptyList(), h1(connectionOf { }).of("connection"))
            // HTTP/2 and HTTP/3 have no Connection field (RFC 9113 section 8.2.2, RFC 9114 section 4.2)
            assertEquals(emptyList(), h23(close).of("connection"))
        }

    /** [HostPort] compares hosts as the pools do: the case of ASCII letters makes no difference, the port does. */
    @Test fun negative_hostPortIgnoresTheCaseOfTheHost() {
        assertEquals(HostPort("api.example.com", 443), HostPort("API.Example.com", 443))
        assertEquals(HostPort("api.example.com", 443).hashCode(), HostPort("API.Example.com", 443).hashCode())
        assertEquals(true, HostPort("API.example.COM", 443) in setOf(HostPort("api.example.com", 443)))
        assertEquals(false, HostPort("api.example.com", 443) == HostPort("api.example.com", 8443))
        assertEquals(false, HostPort("api.example.com", 443) == HostPort("api.example.org", 443))
        assertEquals("API.Example.com:443", HostPort("API.Example.com", 443).toString())
    }

    /** One address or name is one [HostPort], in the spelling of a URL host or without its brackets. */
    @Test fun negative_hostPortComparesHostsNotSpellings() {
        for ((a, b) in listOf(
            "2001:db8::1" to
                io.ktor.http
                    .Url("https://[2001:DB8:0::1]/")
                    .host,
            "10.0.0.1" to "10.1",
            "10.0.0.1" to "[::ffff:10.0.0.1]",
            "api.example.com" to "api.example.com.",
            "fe80::1" to "[fe80::1%25en0]",
        )) {
            assertEquals(HostPort(a, 443), HostPort(b, 443))
            assertEquals(true, HostPort(b, 443) in setOf(HostPort(a, 443)), b)
        }
        assertEquals(false, HostPort("2001:db8::1", 443) == HostPort("2001:db8::10", 443))
        assertEquals(false, HostPort("::10.0.0.1", 443) == HostPort("10.0.0.1", 443))
        assertEquals(false, HostPort("b\u212a.test", 443) == HostPort("bk.test", 443), "ASCII letters only")
        assertEquals("[2001:DB8:0::1]", HostPort("[2001:DB8:0::1]", 443).host, "as given")
    }

    /** Whether an application's Host field names another authority than the URL's: what the engine warns about once. */
    @Test fun hostFieldDiffersComparesAuthorities() {
        fun differs(
            url: String,
            host: String?,
        ) = hostFieldDiffers(
            HttpRequestBuilder()
                .apply {
                    url(url)
                    host?.let { headers.append("host", it) }
                }.build(),
        )
        assertEquals(null, differs("https://example.test/", null))
        // the same authority: the case of the host and a default port make no difference (RFC 9110 section 4.2.3)
        for (same in listOf("example.test", "EXAMPLE.test", "example.test:443", " example.test ")) {
            assertEquals(null, differs("https://example.test/", same), same)
        }
        assertEquals(null, differs("https://example.test:8443/", "example.test:8443"))
        for (other in listOf("other.test", "example.test:8443", "example.test:80", "", "example.test, example.test")) {
            assertEquals(other.trim(), differs("https://example.test/", other), other)
        }
        assertEquals("example.test", differs("https://example.test:8443/", "example.test"))
        assertEquals("[::1]:8080", differs("http://[::1]/", "[::1]:8080"))
        assertEquals(null, differs("http://[::1]:8080/", "[::1]:8080"))
    }

    /**
     * The Host field is compared with the authority that is sent ([wireAuthority]): for a zoned URL host that is the address
     * without its zone, so a Host field naming exactly it is no other authority. Before, the zone was compared too and
     * such a field was warned about.
     */
    @Test fun negative_hostFieldDiffersComparesTheAuthorityThatIsSent() {
        fun differs(host: String) =
            hostFieldDiffers(
                HttpRequestBuilder()
                    .apply {
                        url("http://[fe80::1%25en0]:8080/")
                        headers.append("host", host)
                    }.build(),
            )
        assertEquals(null, differs("[fe80::1]:8080"))
        assertEquals("[fe80::1%25en0]:8080", differs("[fe80::1%25en0]:8080"))
    }
}
