// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.http.headersOf
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCallPipeline
import io.ktor.server.application.call
import io.ktor.server.engine.connector
import io.ktor.server.engine.embeddedServer
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.head
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** How the server frames the responses the application gives it (RFC 9110 sections 6 and 8.6, RFC 9112 sections 4 and 6). */
@OptIn(ExperimentalAtomicApi::class)
class ServerH1ResponseFramingTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Bodies the application produced for responses that have none (the streamed routes below count them). */
    private val producedForNothing = AtomicInt(0)

    /** Content with a coding of its own and without a length. */
    private object CodedStream : OutgoingContent.WriteChannelContent() {
        override val headers = headersOf(HttpHeaders.ContentEncoding, "gzip")

        override suspend fun writeTo(channel: ByteWriteChannel) = channel.writeStringUtf8("tunnel")
    }

    private val routes: Application.() -> Unit = {
        // a CONNECT target is in authority-form, which routing by path does not see
        intercept(ApplicationCallPipeline.Plugins) {
            if (call.request.local.method.value == "CONNECT") {
                when (call.request.local.uri) {
                    "stream.example:443" -> call.respondBytesWriter { writeStringUtf8("tunnel") }
                    "coded.example:443" -> call.respond(CodedStream)
                    else -> call.respondText("tunnel")
                }
                finish()
            }
        }
        routing {
            get("/") { call.respondText("root") }
            get("/204") { call.respond(HttpStatusCode.NoContent) }
            get("/204-stream") { call.respondBytesWriter(status = HttpStatusCode.NoContent) {} }
            get("/304") {
                call.response.header(HttpHeaders.ETag, "\"v1\"")
                call.respond(HttpStatusCode.NotModified)
            }
            get("/304-stream") { call.respondBytesWriter(status = HttpStatusCode.NotModified) {} }
            head("/head-text") { call.respondText("x") }
            head("/head-stream") { call.respondBytesWriter { writeStringUtf8("abc") } }
            get("/204-text") { call.respondText("x", status = HttpStatusCode.NoContent) }
            get("/304-text") { call.respondText("xy", status = HttpStatusCode.NotModified) }
            get("/own-date") {
                call.response.header(HttpHeaders.Date, "Sun, 06 Nov 1994 08:49:37 GMT")
                call.respondText("dated")
            }
            get("/reason-crlf") { call.respond(HttpStatusCode(200, "OK\r\nX-Injected: 1")) }
            get("/reason-nul") { call.respond(HttpStatusCode(299, "a\u0000b")) }
            get("/reason-ok") { call.respond(HttpStatusCode(299, "Tr\u00e8s\tbien !")) }
            get("/length-and-stream") {
                call.response.header(HttpHeaders.ContentLength, "5")
                call.respondBytesWriter { writeStringUtf8("hello") }
            }
            get("/own-coding") {
                call.response.headers.append(HttpHeaders.TransferEncoding, "x-own", safeOnly = false)
                call.respondText("hello")
            }
            get("/own-coding-stream") {
                call.response.headers.append(HttpHeaders.TransferEncoding, "x-own", safeOnly = false)
                call.respondBytesWriter { writeStringUtf8("hello") }
            }
            for ((path, coding) in listOf("/own-chunked-stream" to "chunked", "/own-coding-chunked-stream" to "x-own, chunked")) {
                get(path) {
                    call.response.headers.append(HttpHeaders.TransferEncoding, coding, safeOnly = false)
                    call.respondBytesWriter { writeStringUtf8("hello") }
                }
            }
            head("/head-heavy") {
                call.respondBytesWriter {
                    producedForNothing.incrementAndFetch()
                    writeFully(ByteArray(1 shl 20))
                }
            }
            get("/102") { call.respond(HttpStatusCode.Processing) }
            get("/101") { call.respond(HttpStatusCode.SwitchingProtocols) }
            get("/103-text") {
                call.response.header("Link", "</style.css>; rel=preload")
                call.respondText("hint", status = HttpStatusCode(103, "Early Hints"))
            }
            get("/102-stream") { call.respondBytesWriter(status = HttpStatusCode.Processing) { writeStringUtf8("abc") } }
            get("/204-heavy") {
                call.respond(
                    object : OutgoingContent.ReadChannelContent() {
                        override val status = HttpStatusCode.NoContent

                        override fun readFrom(): ByteReadChannel {
                            producedForNothing.incrementAndFetch()
                            return ByteReadChannel(ByteArray(1 shl 20))
                        }
                    },
                )
            }
            get("/hop") {
                call.response.header(HttpHeaders.Connection, "X-Hop")
                call.response.header("X-Hop", "1")
                call.respondText("hop")
            }
            get("/nbsp-close") {
                call.response.header(HttpHeaders.Connection, "close\u00a0")
                call.respondText("nbsp")
            }
            get("/keep-alive") {
                call.response.header(HttpHeaders.Connection, "keep-alive, X-Hop")
                call.respondText("kept")
            }
            get("/304-stream-text") { call.respondBytesWriter(status = HttpStatusCode.NotModified) { writeStringUtf8("abc") } }
        }
    }

    /**
     * RFC 9110 section 8.6: a server MUST NOT send Content-Length in a 1xx or 204 response, nor (RFC 9112 section 6.1)
     * Transfer-Encoding; for a 304 Transfer-Encoding is not sent either, and Content-Length only when it equals the
     * length the 200 would have, which `Content-Length: 0` from Ktor's empty content does not say. Before, `respond(NoContent)`
     * went out with `Content-Length: 0`, and a streamed 204 or 304 with `Transfer-Encoding: chunked`. The next response
     * on the connection follows right after the head.
     */
    @Test fun negative_noFramingFieldsOn204And304() =
        serverTest {
            plainServer { port ->
                for (path in listOf("/204", "/204-stream", "/304", "/304-stream")) {
                    val resp =
                        withTimeout(10.seconds) {
                            rawHttp(
                                port,
                                "GET $path HTTP/1.1\r\nHost: s\r\n\r\nGET / HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n",
                                tls = null,
                            )
                        }
                    val head = resp.substringBefore("\r\n\r\n")
                    assertTrue(head.startsWith("HTTP/1.1 ${path.substring(1, 4)} "), "$path: $resp")
                    assertFalse(head.contains("Content-Length", ignoreCase = true), "$path: $resp")
                    assertFalse(head.contains("Transfer-Encoding", ignoreCase = true), "$path: $resp")
                    assertTrue(resp.substringAfter("\r\n\r\n").startsWith("HTTP/1.1 200 "), "$path: $resp")
                    assertTrue(resp.endsWith("root"), "$path: $resp")
                    if (path == "/304") assertTrue(head.contains("\r\nETag: \"v1\""), resp)
                }
            }
        }

    /**
     * A 1xx is never a final response (RFC 9110 section 15.2: it is "an interim response ... prior to completing the
     * requested action and sending a final response"; a client reads on for the final one): the application's goes out as
     * a 500 without content, whatever content it had, as over HTTP/2, and the next response follows it. A 101 without an
     * upgrade is one too, also to a request that offered an upgrade: the connection stays HTTP/1.1.
     */
    @Test fun negative_aFinalInterimStatusIs500() =
        serverTest {
            plainServer { port ->
                val offer = "Upgrade: test\r\nConnection: Upgrade\r\n"
                for ((path, fields) in listOf("/102" to "", "/101" to "", "/101" to offer, "/103-text" to "", "/102-stream" to "")) {
                    for (method in listOf("GET", "HEAD")) {
                        if (method == "HEAD" && fields.isNotEmpty()) continue
                        val resp =
                            withTimeout(10.seconds) {
                                rawHttp(
                                    port,
                                    "$method $path HTTP/1.1\r\nHost: s\r\n$fields\r\nGET / HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n",
                                    tls = null,
                                )
                            }
                        val case = "$method $path $fields: $resp"
                        val head = resp.substringBefore("\r\n\r\n")
                        if (method == "GET") {
                            assertTrue(head.startsWith("HTTP/1.1 500 "), case)
                            assertTrue("\r\nContent-Length: 0" in head, case)
                            assertFalse("Link:" in head, case)
                        }
                        assertFalse("HTTP/1.1 1" in resp, case)
                        assertTrue(resp.substringAfter("\r\n\r\n").startsWith("HTTP/1.1 200 "), case)
                        assertTrue(resp.endsWith("root"), case)
                    }
                }
            }
        }

    /**
     * The `close` the server announces for a request that said `Connection: close` (RFC 9112 section 9.6: the server
     * SHOULD send a "close" connection option in its final response) joins the options the application listed: each
     * names a hop-by-hop field an intermediary must remove (RFC 9110 section 7.6.1), so dropping `X-Hop` would let the
     * field travel on. `keep-alive` goes, as it contradicts `close`. Before, the field was replaced by `close`.
     */
    @Test fun negative_closeIsAddedToTheApplicationsConnectionOptions() =
        serverTest {
            plainServer { port ->
                for ((path, expected) in listOf("/hop" to "X-Hop, close", "/keep-alive" to "X-Hop, close")) {
                    val resp =
                        withTimeout(10.seconds) {
                            rawHttp(port, "GET $path HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n", tls = null)
                        }
                    val head = resp.substringBefore("\r\n\r\n")
                    assertTrue(head.startsWith("HTTP/1.1 200 "), "$path: $resp")
                    val connection = head.lines().filter { it.startsWith("Connection:", ignoreCase = true) }
                    assertEquals(listOf(expected), connection.map { it.substringAfter(':').trim() }, "$path: $resp")
                }
            }
        }

    /**
     * RFC 9112 section 9.3: a connection persists after an HTTP/1.0 request only by the `keep-alive` option, in the
     * request and in the response ("If the received protocol is HTTP/1.0, the "keep-alive" connection option is present"),
     * so a response the connection goes on after says it, next to the options the application listed, and one it ends with
     * says `close` instead. An HTTP/1.1 connection persists without a word.
     */
    @Test fun negative_aConnectionKeptForAnHttp10ClientIsSaidToBe() =
        serverTest {
            plainServer { port ->
                val asked = listOf("Connection: keep-alive", "Connection: x, Keep-Alive", "Connection: x\r\nConnection: keep-alive")
                for (connection in asked) {
                    for ((path, expected) in listOf(
                        "/" to "keep-alive",
                        "/102" to "keep-alive",
                        "/103-text" to "keep-alive",
                        "/204" to "keep-alive",
                        "/hop" to "X-Hop, keep-alive",
                        "/keep-alive" to "keep-alive, X-Hop",
                    )) {
                        val resp =
                            withTimeout(10.seconds) {
                                rawHttp(port, "GET $path HTTP/1.0\r\n$connection\r\n\r\nGET / HTTP/1.0\r\n\r\n", tls = null)
                            }
                        val heads = resp.split("HTTP/1.1 ").drop(1).map { it.substringBefore("\r\n\r\n") }
                        assertEquals(2, heads.size, "$path [$connection]: $resp") // the connection went on
                        assertEquals(listOf(expected, "close"), heads.map(::connectionOf), "$path [$connection]: $resp")
                    }
                }
                val resp =
                    withTimeout(10.seconds) {
                        rawHttp(
                            port,
                            "GET /102 HTTP/1.1\r\nHost: s\r\n\r\nGET / HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n",
                            tls = null,
                        )
                    }
                val heads = resp.split("HTTP/1.1 ").drop(1).map { it.substringBefore("\r\n\r\n") }
                assertEquals(listOf("", "close"), heads.map(::connectionOf), resp)
            }
        }

    /** The Connection field lines of a response's [head], as one value. */
    private fun connectionOf(head: String): String =
        head.lines().filter { it.startsWith("Connection:", ignoreCase = true) }.joinToString("|") { it.substringAfter(':').trim() }

    /**
     * The application's own Connection options are read with OWS of SP and HTAB only (RFC 9110 section 5.6.3): `close<NBSP>`
     * is not the `close` option, so the server still announces its own `close` for a request that asked for it. Before,
     * Kotlin's Unicode `trim()` took it for `close` and the response went out without one.
     */
    @Test fun negative_unicodeSpaceInTheApplicationsConnectionIsNoOws() =
        serverTest {
            plainServer { port ->
                val resp =
                    withTimeout(
                        10.seconds,
                    ) { rawHttp(port, "GET /nbsp-close HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n", tls = null) }
                val head = resp.substringBefore("\r\n\r\n")
                val connection =
                    head
                        .lines()
                        .filter {
                            it.startsWith(
                                "Connection:",
                                ignoreCase = true,
                            )
                        }.map { it.substringAfter(':').trim(' ') }
                assertEquals(listOf("close\u00a0, close"), connection, resp)
            }
        }

    /**
     * RFC 9110 section 9.3.2: the server MUST NOT send content in the response to HEAD; a 1xx, 204 or 304 response has
     * none either (sections 15.2, 15.3.5, 15.4.5; RFC 9112 section 6.3 item 1). What the application writes for one is
     * dropped, the fields stay (a HEAD response keeps the Content-Length or Transfer-Encoding a GET would have). Before,
     * `head("/") { call.respondText("x") }` without AutoHeadResponse sent `x`, which a keep-alive client reads as the
     * start of the next response.
     */
    @Test fun negative_noContentForHeadAnd204And304() =
        serverTest {
            plainServer { port ->
                for ((request, field) in listOf(
                    "HEAD /head-text" to "Content-Length: 1",
                    "HEAD /head-stream" to "Transfer-Encoding: chunked",
                    "GET /204-text" to null,
                    "GET /304-text" to "Content-Length: 2",
                    "GET /304-stream-text" to null,
                )) {
                    val resp =
                        withTimeout(10.seconds) {
                            rawHttp(
                                port,
                                "$request HTTP/1.1\r\nHost: s\r\n\r\nGET / HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n",
                                tls = null,
                            )
                        }
                    val head = resp.substringBefore("\r\n\r\n")
                    if (field != null) assertTrue(head.contains("\r\n$field\r\n"), "$request: $resp")
                    assertTrue(resp.substringAfter("\r\n\r\n").startsWith("HTTP/1.1 200 "), "$request: $resp")
                    assertEquals(2, Regex("HTTP/1.1 ").findAll(resp).count(), "$request: $resp")
                    assertTrue(resp.endsWith("root"), "$request: $resp")
                }
            }
        }

    /**
     * A response that has no content (HEAD here, a 204 with a channel) goes out without running the application's body
     * writer: what it would write is never sent (RFC 9110 section 9.3.2, RFC 9112 section 6.3 item 1), so producing it
     * is work for nothing. Before, a streamed HEAD body was produced in full into a discarding sink. A channel the
     * application hands over is never read (Ktor itself cancels it afterwards).
     */
    @Test fun noBodyIsProducedForAResponseWithoutContent() =
        serverTest {
            plainServer { port ->
                for (request in listOf("HEAD /head-heavy", "GET /204-heavy")) {
                    val resp =
                        withTimeout(10.seconds) {
                            rawHttp(
                                port,
                                "$request HTTP/1.1\r\nHost: s\r\n\r\nGET / HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n",
                                tls = null,
                            )
                        }
                    assertEquals(2, Regex("HTTP/1.1 ").findAll(resp).count(), "$request: $resp")
                    assertTrue(resp.endsWith("root"), "$request: $resp")
                }
                assertEquals(1, producedForNothing.load(), "the HEAD writer ran (the 204's readFrom is Ktor's own call)")
            }
        }

    /**
     * RFC 9110 section 6.6.1: an origin server with a clock MUST generate a Date field in its 2xx, 3xx and 4xx responses
     * (and MAY in 5xx), in IMF-fixdate. Before, only the DefaultHeaders plugin added it, and the engine's own refusals
     * (400, 414, 431, 501, 505) had none. A Date the application set is kept, not doubled.
     */
    @Test fun responsesCarryDate() =
        serverTest {
            plainServer { port ->
                val imfFixdate =
                    Regex(
                        "\r\nDate: (Mon|Tue|Wed|Thu|Fri|Sat|Sun), \\d{2} (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \\d{4} \\d{2}:\\d{2}:\\d{2} GMT\r\n",
                    )
                for ((request, status) in listOf(
                    "GET / HTTP/1.1\r\nHost: s\r\n" to "200",
                    "GET /missing HTTP/1.1\r\nHost: s\r\n" to "404",
                    "GET /204 HTTP/1.1\r\nHost: s\r\n" to "204",
                    "GET / HTTP/1.1\r\nHost: s\r\nbad line\r\n" to "400",
                    "GET / HTTP/1.1\r\n" to "400",
                    "GET / HTTP/2.0\r\nHost: s\r\n" to "505",
                    "GET /${"a".repeat(9_000)} HTTP/1.1\r\nHost: s\r\n" to "414",
                    "POST / HTTP/1.1\r\nHost: s\r\nTransfer-Encoding: gzip, chunked\r\n" to "501",
                    "GET / HTTP/1.1\r\nHost: s\r\n" + "X-P: ${"p".repeat(8_000)}\r\n".repeat(9) to "431",
                )) {
                    val resp = withTimeout(10.seconds) { rawHttp(port, "${request}Connection: close\r\n\r\n", tls = null) }
                    val head = resp.substringBefore("\r\n\r\n") + "\r\n"
                    assertTrue(head.startsWith("HTTP/1.1 $status "), "${request.take(40)}: $resp")
                    assertEquals(1, imfFixdate.findAll(head).count(), "${request.take(40)}: $resp")
                }
                val own =
                    withTimeout(10.seconds) { rawHttp(port, "GET /own-date HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n", tls = null) }
                assertEquals(1, Regex("\r\nDate: ").findAll(own).count(), own)
                assertTrue(own.contains("\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\n"), own)
            }
        }

    /**
     * reason-phrase = *( HTAB / SP / VCHAR / obs-text ) (RFC 9112 section 4). An application's status description with
     * another character (CR, LF, NUL) is replaced by the registered reason of its code, or none: a CR LF there split the
     * response (`X-Injected` became a field). A valid one, obs-text included (UTF-8), goes out as it is.
     */
    @Test fun negative_invalidReasonPhraseIsReplaced() =
        serverTest {
            plainServer { port ->
                for ((path, line) in listOf(
                    "/reason-crlf" to "HTTP/1.1 200 OK",
                    "/reason-nul" to "HTTP/1.1 299 ",
                    "/reason-ok" to "HTTP/1.1 299 Tr\u00e8s\tbien !",
                )) {
                    val resp =
                        withTimeout(10.seconds) { rawHttp(port, "GET $path HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n", tls = null) }
                    assertEquals(line, resp.substringBefore("\r\n"), "$path: $resp")
                    assertFalse(resp.contains("X-Injected"), "$path: $resp")
                }
            }
        }

    /**
     * RFC 9112 section 6.2: a sender MUST NOT send a Content-Length field in any message that contains a
     * Transfer-Encoding field. An application's Content-Length on a streamed response (which Ktor frames with
     * `Transfer-Encoding: chunked`) is dropped; the chunked framing stays. Before, both went out, and a recipient that
     * frames by Content-Length reads the chunk framing as the body.
     */
    @Test fun negative_noContentLengthWithTransferEncoding() =
        serverTest {
            plainServer { port ->
                val resp =
                    withTimeout(10.seconds) {
                        rawHttp(
                            port,
                            "GET /length-and-stream HTTP/1.1\r\nHost: s\r\n\r\nGET / HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n",
                            tls = null,
                        )
                    }
                val head = resp.substringBefore("\r\n\r\n")
                assertTrue(head.contains("\r\nTransfer-Encoding: chunked"), resp)
                assertFalse(head.contains("Content-Length", ignoreCase = true), resp)
                assertTrue(resp.contains("\r\n\r\n5\r\nhello\r\n0\r\n\r\nHTTP/1.1 200 "), resp)
                assertTrue(resp.endsWith("root"), resp)
            }
        }

    /**
     * RFC 9112 section 6.1: "If any transfer coding other than chunked is applied to a response's content, the sender MUST
     * either apply chunked as the final transfer coding or terminate the message by closing the connection." A coding the
     * application put on content of a known length ends with the close, which the head announces; on streamed content,
     * where Ktor adds `chunked`, the content is chunked and the connection goes on.
     */
    @Test fun negative_aTransferCodingOfTheApplicationsIsFramed() =
        serverTest {
            plainServer { port ->
                suspend fun two(path: String) =
                    withTimeout(10.seconds) {
                        rawHttp(
                            port,
                            "GET $path HTTP/1.1\r\nHost: s\r\n\r\nGET / HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n",
                            tls = null,
                        )
                    }
                val closed = two("/own-coding")
                assertTrue("\r\nConnection: close\r\n" in closed.substringBefore("\r\n\r\n") + "\r\n", closed)
                assertFalse("Content-Length" in closed, closed)
                assertTrue(closed.endsWith("\r\n\r\nhello"), closed)
                val chunked = two("/own-coding-stream")
                assertFalse("\r\nConnection: close" in chunked.substringBefore("\r\n\r\n"), chunked)
                assertTrue("\r\n\r\n5\r\nhello\r\n0\r\n\r\nHTTP/1.1 200 " in chunked, chunked)
                assertTrue(chunked.endsWith("root"), chunked)
                // `chunked` is named once, last, also when the application names it next to Ktor (section 6.1)
                for ((path, coding) in listOf("/own-chunked-stream" to "chunked", "/own-coding-chunked-stream" to "x-own, chunked")) {
                    val got = two(path)
                    val lines = got.substringBefore("\r\n\r\n").lines().filter { it.startsWith("Transfer-Encoding:", ignoreCase = true) }
                    assertEquals(listOf("Transfer-Encoding: $coding"), lines, got)
                    assertTrue("\r\n\r\n5\r\nhello\r\n0\r\n\r\nHTTP/1.1 200 " in got, got)
                    assertTrue(got.endsWith("root"), got)
                }
            }
        }

    /**
     * A 2xx to CONNECT promises a tunnel: "Any 2xx (Successful) response indicates that the sender (and all inbound
     * proxies) will switch to tunnel mode immediately after the response header section" (RFC 9110 section 9.3.6). The
     * engine cannot tunnel (the handler gets no connection), so it answers `501 Not Implemented` instead, with
     * `Connection: close` and a short text, warns in the application log, and closes the connection without reading
     * anything behind the CONNECT as a request (RFC 9931 section 8). Before, the 2xx went out and the client's tunnel
     * bytes were read and dropped until the close.
     */
    @Test fun negative_2xxToConnectIsAnswered501() =
        serverTest {
            val log = CapturedLog()
            plainServer(log) { port ->
                for (target in listOf("a.example:443", "stream.example:443", "coded.example:443")) {
                    val resp =
                        withTimeout(10.seconds) {
                            rawHttp(port, "CONNECT $target HTTP/1.1\r\nHost: $target\r\n\r\nGET / HTTP/1.1\r\nHost: s\r\n\r\n", tls = null)
                        }
                    val head = resp.substringBefore("\r\n\r\n") + "\r\n"
                    val body = resp.substringAfter("\r\n\r\n")
                    assertTrue(head.startsWith("HTTP/1.1 501 Not Implemented\r\n"), "$target: $resp")
                    assertTrue(head.contains("\r\nConnection: close\r\n"), "$target: $resp")
                    assertTrue(head.contains("\r\nContent-Type: text/plain; charset=utf-8\r\n"), "$target: $resp")
                    assertTrue(head.contains("\r\nContent-Length: ${body.length}\r\n"), "$target: $resp")
                    assertFalse(head.contains("Transfer-Encoding", ignoreCase = true), "$target: $resp")
                    assertEquals("This server does not support CONNECT tunnels.\n", body, "$target: $resp")
                }
            }
            assertEquals(3, log.lines.count { it.level == "WARN" && "CONNECT" in it.message }, "${log.lines}")
        }

    /** The 501 that replaces a 2xx to CONNECT is the status the call reports, as listeners and logs read it. */
    @Test fun negative_2xxToConnectReports501() =
        serverTest {
            lateinit var reported: Channel<HttpStatusCode?>
            plainServer(module = {
                reported = reportedStatuses()
                routes()
            }) { port ->
                withTimeout(10.seconds) { rawHttp(port, "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n", tls = null) }
                assertEquals(HttpStatusCode.NotImplemented, withTimeout(5.seconds) { reported.receive() })
            }
        }

    private suspend fun plainServer(
        log: CapturedLog? = null,
        module: Application.() -> Unit = routes,
        block: suspend (Int) -> Unit,
    ) {
        val server =
            kuicksilverServer(log, configure = {
                connector {
                    host = "127.0.0.1"
                    port = 0
                }
            }, module = module)
        server.startSuspend(false)
        try {
            block(
                server.engine
                    .resolvedConnectors()
                    .first()
                    .port,
            )
        } finally {
            server.stop(100, 500)
        }
    }
}
