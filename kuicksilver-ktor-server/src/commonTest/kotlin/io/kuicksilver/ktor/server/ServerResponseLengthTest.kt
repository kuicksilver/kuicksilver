// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.http.content.compressed
import io.ktor.http.headersOf
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.application.Application
import io.ktor.server.application.install
import io.ktor.server.plugins.autohead.AutoHeadResponse
import io.ktor.server.request.header
import io.ktor.server.response.ApplicationSendPipeline
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.util.ContentEncoder
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.reader
import io.ktor.utils.io.toByteArray
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writer
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeout
import kotlin.coroutines.CoroutineContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The Content-Length of a response as it leaves the server, the same rules over HTTP/1.1, HTTP/2 and HTTP/3: one line at
 * most (RFC 9110 section 5.3: "a sender MUST NOT generate multiple field lines with the same name in a message"), the length
 * of the content that follows (section 8.6; RFC 9113 section 8.1.1, RFC 9114 section 4.1.2), and for HEAD the length the GET
 * would have had or none (section 8.6). Read from the octets on the wire, so no client's parser stands in between.
 */
class ServerResponseLengthTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private enum class Protocol { H1, H10, H2, H3 }

    /** What the client got: the [lengths] of a head's lines (null without a head), the content, and whether it ended whole. */
    private class Answer(
        val lengths: List<String>?,
        val content: ByteArray,
        val complete: Boolean,
        val head: String = "",
    ) {
        override fun toString(): String = "Answer(lengths=$lengths, ${content.size} bytes, complete=$complete)"
    }

    /** Stands in for Ktor's Compression: a coding that leaves out every other byte and does not know its length ahead. */
    private object Halves : ContentEncoder {
        override val name = "halves"

        private fun halve(b: ByteArray) = ByteArray((b.size + 1) / 2) { b[it * 2] }

        override fun encode(
            source: ByteReadChannel,
            coroutineContext: CoroutineContext,
        ): ByteReadChannel = CoroutineScope(coroutineContext).writer { channel.writeFully(halve(source.toByteArray())) }.channel

        override fun encode(
            source: ByteWriteChannel,
            coroutineContext: CoroutineContext,
        ): ByteWriteChannel =
            CoroutineScope(coroutineContext)
                .reader {
                    source.writeFully(halve(channel.toByteArray()))
                    source.flushAndClose()
                }.channel

        override fun decode(
            source: ByteReadChannel,
            coroutineContext: CoroutineContext,
        ): ByteReadChannel = error("not used")
    }

    private fun empty(
        length: Long?,
        of: HttpStatusCode = HttpStatusCode.OK,
    ) = object : OutgoingContent.NoContent() {
        override val contentLength = length
        override val status = of
    }

    /** Content without any, with the fields of coded content: a plugin's, or a cached response's. */
    private object CodedEmpty : OutgoingContent.NoContent() {
        override val headers = headersOf(HttpHeaders.ContentEncoding, "gzip")
    }

    private class CodedStream(
        override val status: HttpStatusCode,
    ) : OutgoingContent.WriteChannelContent() {
        override val headers = headersOf(HttpHeaders.ContentEncoding, "gzip")

        override suspend fun writeTo(channel: ByteWriteChannel) = channel.writeFully(ByteArray(SIZE))
    }

    private fun Application.routes() {
        install(AutoHeadResponse)
        sendPipeline.intercept(ApplicationSendPipeline.ContentEncoding) {
            if (context.request.header(HttpHeaders.AcceptEncoding) != Halves.name) return@intercept
            (subject as? OutgoingContent)?.compressed(Halves, context.coroutineContext)?.let { proceedWith(it) }
        }
        routing {
            get("/twice") {
                call.response.header(HttpHeaders.ContentLength, "5")
                call.respondBytes(ByteArray(5))
            }
            get("/thrice") {
                repeat(2) { call.response.header(HttpHeaders.ContentLength, " 5") }
                call.respondBytesWriter(contentLength = 5) { writeFully(ByteArray(5)) }
            }
            get("/disagree") {
                call.response.header(HttpHeaders.ContentLength, "5")
                call.respondBytesWriter(contentLength = 10) { writeFully(ByteArray(5)) }
            }
            get("/no-number") {
                call.response.header(HttpHeaders.ContentLength, "+5")
                call.respond(empty(null))
            }
            get("/empty-5") { call.respond(empty(5)) }
            get("/ok-5") {
                call.response.header(HttpHeaders.ContentLength, "5")
                call.respond(HttpStatusCode.OK)
            }
            get("/empty-bytes-5") {
                call.respond(
                    object : OutgoingContent.ByteArrayContent() {
                        override val contentLength = 5L

                        override fun bytes() = ByteArray(0)
                    },
                )
            }
            get("/ok") { call.respond(HttpStatusCode.OK) }
            get("/coded-empty") { call.respond(CodedEmpty) }
            get("/coded-103") { call.respond(CodedStream(HttpStatusCode(103, "Early Hints"))) }
            get("/205/text") { call.respondText("done", status = HttpStatusCode.ResetContent) }
            get("/205/status") { call.respond(HttpStatusCode.ResetContent) }
            get("/205/length") {
                call.response.header(HttpHeaders.ContentLength, "4")
                call.respondText("done", status = HttpStatusCode.ResetContent)
            }
            get("/205/writer") { call.respondBytesWriter(status = HttpStatusCode.ResetContent) { writeFully(ByteArray(4)) } }
            get("/205/channel") { call.respond(HttpStatusCode.ResetContent, ByteReadChannel(ByteArray(4))) }
            get("/bytes") { call.respondBytes(ByteArray(SIZE) { it.toByte() }) }
            get("/streamed") { call.respondBytesWriter { writeFully(ByteArray(SIZE) { it.toByte() }) } }
            get("/streamed-with-length") {
                call.response.header(HttpHeaders.ContentLength, SIZE.toString())
                call.respondBytesWriter { writeFully(ByteArray(SIZE) { it.toByte() }) }
            }
            get("/streamed-too-short") {
                call.response.header(HttpHeaders.ContentLength, "${SIZE + 1}")
                call.respondBytesWriter { writeFully(ByteArray(SIZE)) }
            }
            get("/streamed-too-long") {
                call.response.header(HttpHeaders.ContentLength, "${SIZE - 1}")
                call.respondBytesWriter { writeFully(ByteArray(SIZE)) }
            }
            get("/streamed-disagree") {
                for (n in listOf(SIZE, SIZE + 1)) call.response.header(HttpHeaders.ContentLength, "$n")
                call.respondBytesWriter { writeFully(ByteArray(SIZE)) }
            }
            get("/bytes-with-length") {
                call.response.header(HttpHeaders.ContentLength, SIZE.toString())
                call.respondBytes(ByteArray(SIZE) { it.toByte() })
            }
            get("/304-twice") {
                repeat(2) { call.response.header(HttpHeaders.ContentLength, "1234") }
                call.respond(HttpStatusCode.NotModified)
            }
            get("/head-length") {
                call.response.header(HttpHeaders.ContentLength, "1234")
                call.respond(HttpStatusCode.OK)
            }
            get("/head-disagree") {
                call.response.header(HttpHeaders.ContentLength, "5")
                call.respondText("abc")
            }
        }
    }

    private suspend fun overH1(
        port: Int,
        method: String,
        path: String,
        coding: String?,
        version: String = "1.1",
    ): Answer {
        val accept = if (coding == null) "" else "Accept-Encoding: $coding\r\n"
        val raw = runCatching { rawHttp(port, "$method $path HTTP/$version\r\nHost: server.test\r\n${accept}Connection: close\r\n\r\n") }
        val text = raw.getOrNull() ?: return Answer(null, ByteArray(0), complete = false)
        if ("\r\n\r\n" !in text) return Answer(null, ByteArray(0), complete = false)
        val head = text.substringBefore("\r\n\r\n") + "\r\n"
        val rest = text.substringAfter("\r\n\r\n")
        val lengths = Regex("(?i)\r\ncontent-length: *([^\r]*)").findAll(head).map { it.groupValues[1] }.toList()
        val chunked = "transfer-encoding: chunked" in head.lowercase()
        val whole =
            when {
                method == "HEAD" -> rest.isEmpty()
                chunked -> rest.endsWith("0\r\n\r\n")
                else -> true
            }
        val size =
            if (method == "HEAD" || !chunked) {
                rest.length
            } else {
                // the content of these routes has no CR in a chunk-size line's place: the sizes alone are summed
                var at = 0
                var sum = 0
                while (at < rest.length) {
                    val n = rest.substring(at).substringBefore("\r\n").toIntOrNull(16) ?: break
                    sum += n
                    at = rest.indexOf("\r\n", at) + 2 + n + 2
                }
                sum
            }
        return Answer(lengths, ByteArray(size), whole, head)
    }

    private suspend fun overH2(
        port: Int,
        method: String,
        path: String,
        coding: String?,
    ): Answer {
        RawH2Client.connect(port).use { raw ->
            raw.preface()
            val request = listOf(":method" to method) + RawH2Client.get(path).drop(1)
            raw.headers(1, request + listOfNotNull(coding?.let { "accept-encoding" to it }))
            var lengths: List<String>? = null
            var content = ByteArray(0)
            while (true) {
                val f = assertNotNull(raw.await { it.stream == 1 }, "$method $path: the connection ended")
                when (f.type) {
                    RawFrame.HEADERS -> lengths = contentLengthLines(f.payload, qpack = false)
                    RawFrame.DATA -> content += f.payload
                    RawFrame.RST_STREAM -> return Answer(lengths, content, complete = false)
                }
                if (f.endStream && f.type != RawFrame.WINDOW_UPDATE) return Answer(lengths, content, complete = true)
            }
        }
    }

    private suspend fun overH3(
        port: Int,
        method: String,
        path: String,
        coding: String?,
    ): Answer {
        val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
        try {
            // no QPACK dynamic table for the server's encoder: the section below is read on its own
            val settings = io.kuicksilver.http3.http3Settings { qpack { maxTableCapacity = 0 } }
            val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")), settings = settings)
            try {
                c.peerSettings.filterNotNull().first()
                val request = listOf(":method" to method) + RawH2Client.get(path).drop(1)
                val st = c.quic.openBidi()
                st.output.writeFully(rawHeadersFrame(rawFieldSection(request + listOfNotNull(coding?.let { "accept-encoding" to it }))))
                // a server that answered already stops the request's stream (RFC 9114 section 4.1)
                runCatching { st.output.flushAndClose() }
                val got = kotlinx.io.Buffer()
                val b = ByteArray(16_384)
                val whole =
                    runCatching {
                        while (true) {
                            val n = st.input.readOrFail(b)
                            if (n < 0) break
                            got.write(b, 0, n)
                        }
                    }.isSuccess
                val bytes = ByteArray(got.size.toInt()).also { a -> for (i in a.indices) a[i] = got.readByte() }
                // a reset may cut a frame short; no head of the answers these tests read whole is
                val frames = runCatching { rawFrames(bytes) }.getOrElse { if (whole) throw it else emptyList() }
                return Answer(
                    frames.firstOrNull { it.first == 1L }?.let { contentLengthLines(it.second, qpack = true) },
                    frames.filter { it.first == 0L }.fold(ByteArray(0)) { a, f -> a + f.second },
                    whole,
                )
            } finally {
                c.close()
            }
        } finally {
            ep.close()
        }
    }

    /** [check] on the answer to [method] [path] over each of [protocols], with [coding] accepted. */
    private suspend fun each(
        port: Int,
        path: String,
        method: String = "GET",
        coding: String? = null,
        protocols: List<Protocol> = listOf(Protocol.H1, Protocol.H2, Protocol.H3),
        check: (String, Answer) -> Unit,
    ) {
        for (p in protocols) {
            val answer =
                withTimeout(10.seconds) {
                    when (p) {
                        Protocol.H1 -> overH1(port, method, path, coding)
                        Protocol.H10 -> overH1(port, method, path, coding, version = "1.0")
                        Protocol.H2 -> overH2(port, method, path, coding)
                        Protocol.H3 -> overH3(port, method, path, coding)
                    }
                }
            check("$p $method $path (coding $coding): $answer", answer)
        }
    }

    private fun lengthTest(block: suspend (port: Int) -> Unit) =
        h3ServerTest {
            val log = CapturedLog() // the refused responses are logged
            val (server, port) = tlsServer(log = log) { routes() }
            try {
                block(port)
            } finally {
                server.stop(100, 500)
            }
        }

    /** The application's Content-Length next to the equal one Ktor adds goes out once. */
    @Test fun aLengthSaidTwiceGoesOutOnce() =
        lengthTest { port ->
            for (path in listOf("/twice", "/thrice")) {
                each(port, path) { what, a ->
                    assertEquals(listOf("5"), a.lengths, what)
                    assertTrue(a.complete, what)
                    assertEquals(5, a.content.size, what)
                }
            }
        }

    /** Lines that do not say one length fail the response before its head goes out. */
    @Test fun negative_lengthsThatDisagreeNeverGoOut() =
        lengthTest { port ->
            for (path in listOf("/disagree", "/ok-5")) {
                each(port, path) { what, a ->
                    assertEquals(null, a.lengths, what)
                    assertFalse(a.complete, what)
                }
            }
        }

    /** A line that is no number is refused as the application sets it: the client gets the 500 of a failed call, whole. */
    @Test fun negative_aLengthThatIsNoNumberNeverGoesOut() =
        lengthTest { port ->
            each(port, "/no-number") { what, a ->
                assertEquals(listOf("${a.content.size}"), a.lengths, what)
                assertTrue(a.complete, what)
                assertTrue(" 500 " in a.head || "not 1*DIGIT" in a.content.decodeToString(), what)
            }
        }

    /** A response without content never ends whole after a head that declares some. */
    @Test fun negative_aLengthWithoutItsContentIsNoCompleteResponse() =
        lengthTest { port ->
            for (path in listOf("/empty-5", "/empty-bytes-5")) each(port, path) { what, a -> assertFalse(a.complete, what) }
            each(port, "/ok") { what, a ->
                assertEquals(listOf("0"), a.lengths, what)
                assertTrue(a.complete, what)
            }
        }

    /** Content without any says 0 also with a Content-Encoding: nothing was coded, so no length was lost. */
    @Test fun codedContentWithoutAnySaysZero() =
        lengthTest { port ->
            each(port, "/coded-empty", protocols = Protocol.entries) { what, a ->
                assertEquals(listOf("0"), a.lengths, what)
                assertTrue(a.complete, what)
                assertEquals(0, a.content.size, what)
            }
        }

    /** What a connection kept alive carries for GET [path], sent twice at once over HTTP/[version]: the response heads. */
    private suspend fun twoOnOneConnection(
        port: Int,
        path: String,
        version: String,
        method: String = "GET",
    ): List<String> {
        val request = "$method $path HTTP/$version\r\nHost: server.test\r\n"
        val got = withTimeout(10.seconds) { rawHttp(port, "${request}Connection: keep-alive\r\n\r\n${request}Connection: close\r\n\r\n") }
        return got.split("HTTP/1.1 ").drop(1)
    }

    /**
     * RFC 9112 section 9.3: "In order to remain persistent, all messages on a connection need to have a self-defined message
     * length". A response that says neither a length nor `chunked` is read until the close (section 6.3 item 8), the next
     * response as its content. A Content-Encoding on content that does not go out takes no length away: neither from empty
     * content nor from the engine's own 500 for a final 1xx.
     */
    @Test fun negative_noResponseWithoutALengthOnAConnectionThatGoesOn() =
        lengthTest { port ->
            for (version in listOf("1.1", "1.0")) {
                for ((path, status) in listOf("/coded-empty" to "200", "/coded-103" to "500")) {
                    val responses = twoOnOneConnection(port, path, version)
                    assertEquals(2, responses.size, "HTTP/$version $path: $responses")
                    for (r in responses) {
                        assertTrue(r.startsWith("$status "), "HTTP/$version $path: $r")
                        assertTrue("\r\nContent-Length: 0\r\n" in r && r.endsWith("\r\n\r\n"), "HTTP/$version $path: $r")
                    }
                    assertFalse("\r\nConnection: close" in responses[0], "HTTP/$version $path: $responses")
                }
                // the 500 is the engine's own, so its length is known for HEAD too
                val head = twoOnOneConnection(port, "/coded-103", version, "HEAD")
                assertTrue(head.size == 2 && head.all { "\r\nContent-Length: 0\r\n" in it }, "HTTP/$version HEAD: $head")
            }
        }

    /** RFC 9110 section 15.3.6: "a server MUST NOT generate content in a 205 response". It says a length of 0. */
    @Test fun negative_a205HasNoContent() =
        lengthTest { port ->
            for (path in listOf("text", "status", "length", "writer", "channel")) {
                for (method in listOf("GET", "HEAD")) {
                    each(port, "/205/$path", method, protocols = Protocol.entries) { what, a ->
                        assertEquals(listOf("0"), a.lengths, what)
                        assertEquals(0, a.content.size, what)
                        assertTrue(a.complete, what)
                        assertFalse("transfer-encoding" in a.head.lowercase(), what)
                    }
                }
            }
        }

    /**
     * A coding a plugin applies (Ktor's Compression) changes the length after the application gave its own: Ktor frames the
     * content as one of unknown length, and the application's value does not go out on any protocol.
     */
    @Test fun aLengthMadeStaleByACodingIsLeftOut() =
        lengthTest { port ->
            for (path in listOf("/streamed-with-length", "/bytes-with-length")) {
                each(port, path, coding = Halves.name, protocols = Protocol.entries) { what, a ->
                    assertEquals(emptyList(), a.lengths, what)
                    assertTrue(a.complete, what)
                    assertEquals(SIZE / 2, a.content.size, what)
                }
            }
            each(port, "/bytes-with-length") { what, a ->
                assertEquals(listOf(SIZE.toString()), a.lengths, what)
                assertEquals(SIZE, a.content.size, what)
            }
        }

    /**
     * RFC 9110 section 8.6: "in the absence of Transfer-Encoding, an origin server SHOULD send a Content-Length header field
     * when the content size is known prior to sending the complete header section". The application says it in a header, next
     * to content without a length of its own and without a coding: it goes out where Ktor's `chunked` does not.
     */
    @Test fun aLengthTheApplicationSaysOfStreamedContentGoesOut() =
        lengthTest { port ->
            each(port, "/streamed-with-length", protocols = Protocol.entries) { what, a ->
                assertEquals(if (what.startsWith("H1 ")) emptyList() else listOf(SIZE.toString()), a.lengths, what)
                assertTrue(a.complete, what)
                assertEquals(SIZE, a.content.size, what)
            }
            // the length says where the content ends, so an HTTP/1.0 connection goes on after it (RFC 9112 section 9.3)
            val request = "GET /streamed-with-length HTTP/1.0\r\nHost: server.test\r\n"
            val two = rawHttp(port, "${request}Connection: keep-alive\r\n\r\n${request}Connection: close\r\n\r\n")
            assertEquals(2, Regex("HTTP/1.1 200 OK\r\n").findAll(two).count())
            assertFalse("transfer-encoding" in two.lowercase())
        }

    /** The content is held to it then, and lines that disagree fail the response, as with a length of the content's own. */
    @Test fun negative_aWrongLengthTheApplicationSaysOfStreamedContentIsNoCompleteResponse() =
        lengthTest { port ->
            val protocols = listOf(Protocol.H2, Protocol.H3)
            for (path in listOf("/streamed-too-short", "/streamed-too-long", "/streamed-disagree")) {
                each(port, path, protocols = protocols) { what, a -> assertFalse(a.complete, what) }
                // `chunked` says where the content ends, and the header does not go out
                each(port, path, protocols = listOf(Protocol.H1)) { what, a ->
                    assertEquals(emptyList(), a.lengths, what)
                    assertTrue(a.complete, what)
                }
            }
            each(port, "/streamed-disagree", protocols = protocols) { what, a -> assertEquals(null, a.lengths, what) }
            // over HTTP/1.0 the connection ends with it: less content than its length says, and no answer to the next request.
            // A right length is answered, and so is the request after it
            val ok = "GET /ok HTTP/1.0\r\nHost: server.test\r\n"
            val both = withTimeout(10.seconds) { rawHttpUntilCut(port, "${ok}Connection: keep-alive\r\n\r\n$ok\r\n") }
            assertEquals(2, Regex("HTTP/1.1 200 ").findAll(both).count(), both)
            for ((path, declared) in listOf(
                "/streamed-too-short" to SIZE + 1,
                "/streamed-too-long" to SIZE - 1,
                "/streamed-disagree" to 0,
            )) {
                val request = "GET $path HTTP/1.0\r\nHost: server.test\r\nConnection: keep-alive\r\n\r\n"
                val got = withTimeout(10.seconds) { rawHttpUntilCut(port, "$request$ok\r\n") }
                if (got.isEmpty()) continue // nothing of the response had gone out, or the reset overtook it
                assertTrue(declared > 0 && "\r\nContent-Length: $declared\r\n" in got, "$path: $got")
                assertEquals(1, Regex("HTTP/1.1 ").findAll(got).count(), "$path: $got")
                assertTrue(got.substringAfter("\r\n\r\n", "").length < declared, "$path: $got")
            }
        }

    /**
     * RFC 9110 section 8.6: no Content-Length in a response to HEAD "unless its field value equals the decimal number of
     * octets that would have been sent in the content of a response if the same request had used the GET method".
     */
    @Test fun aHeadSaysTheLengthOfTheGetOrNone() =
        lengthTest { port ->
            val head =
                listOf(
                    Triple("/bytes", null, listOf(SIZE.toString())),
                    Triple("/streamed", null, emptyList()),
                    Triple("/bytes", Halves.name, emptyList()),
                    Triple("/streamed", Halves.name, emptyList()),
                    Triple("/bytes-with-length", Halves.name, emptyList()),
                    Triple("/streamed-with-length", Halves.name, emptyList()),
                    Triple("/bytes-with-length", null, listOf(SIZE.toString())),
                    Triple("/streamed-with-length", null, listOf(SIZE.toString())),
                    Triple("/head-length", null, listOf("1234")),
                    Triple("/head-disagree", null, emptyList()),
                )
            for ((path, coding, lengths) in head) {
                each(port, path, "HEAD", coding, Protocol.entries) { what, a ->
                    assertEquals(lengths, a.lengths, what)
                    assertTrue(a.complete, what)
                    assertEquals(0, a.content.size, what)
                }
            }
            each(port, "/304-twice") { what, a ->
                assertEquals(listOf("1234"), a.lengths, what)
                assertTrue(a.complete, what)
            }
        }

    private companion object {
        const val SIZE = 1000
    }
}
