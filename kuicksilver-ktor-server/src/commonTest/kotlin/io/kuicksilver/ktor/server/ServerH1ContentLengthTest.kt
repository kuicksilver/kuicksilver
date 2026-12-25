// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.http.HttpHeaders
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.Application
import io.ktor.server.engine.connector
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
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

/**
 * An HTTP/1.1 response is held to its Content-Length, as an HTTP/2 or HTTP/3 one is. RFC 9110 section 8.6: "a sender MUST
 * NOT forward a message with a Content-Length header field value that is known to be incorrect"; RFC 9112 section 8: "A
 * message that uses a valid Content-Length is incomplete if the size of the message body received (in octets) is less
 * than the value given by Content-Length". A writer that gives fewer or more bytes than the response declared left a
 * keep-alive connection out of step: the client read the next response's first bytes as the rest of this body, or this
 * body's extra bytes as the next response.
 */
@OptIn(ExperimentalAtomicApi::class)
class ServerH1ContentLengthTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val nextCalls = AtomicInt(0)

    private val routes: Application.() -> Unit = {
        routing {
            get("/short") { call.respondBytesWriter(contentLength = 10) { writeFully(ByteArray(3) { 'a'.code.toByte() }) } }
            get("/short-flushed") {
                call.respondBytesWriter(contentLength = 10) {
                    writeFully(ByteArray(3) { 'a'.code.toByte() })
                    flush()
                }
            }
            get("/long") { call.respondBytesWriter(contentLength = 2) { writeFully(ByteArray(5) { 'b'.code.toByte() }) } }
            get("/long-in-pieces") {
                call.respondBytesWriter(contentLength = 4) {
                    repeat(3) {
                        writeFully(ByteArray(3) { 'c'.code.toByte() })
                        flush()
                    }
                }
            }
            get("/exact") {
                call.respondBytesWriter(contentLength = 6) {
                    writeStringUtf8("abc")
                    flush()
                    writeStringUtf8("def")
                }
            }
            get("/empty") { call.respondBytesWriter(contentLength = 0) { } }
            get("/bytes-short") {
                call.response.header(HttpHeaders.ContentLength, "10")
                call.respondBytes(ByteArray(3) { 'd'.code.toByte() })
            }
            // several of the engine's writes: a part of it would go out before its end shows that it is short
            get("/bytes-short-large") {
                call.response.header(HttpHeaders.ContentLength, "1000000")
                call.respondBytes(ByteArray(500_000) { 'd'.code.toByte() })
            }
            get("/bytes-same") {
                call.response.header(HttpHeaders.ContentLength, "3")
                call.respondBytes(ByteArray(3) { 'e'.code.toByte() })
            }
            get("/no-content-5") { call.respond(noContent(5)) }
            get("/no-content-0") { call.respond(noContent(0)) }
            get("/no-content-204") { call.respond(noContent(5, io.ktor.http.HttpStatusCode.NoContent)) }
            get("/no-content-304") { call.respond(noContent(5, io.ktor.http.HttpStatusCode.NotModified)) }
            route("/no-content-head", io.ktor.http.HttpMethod.Head) { handle { call.respond(noContent(5)) } }
            get("/no-content-chunked") {
                call.response.headers.append(HttpHeaders.TransferEncoding, "chunked", safeOnly = false)
                call.respond(noContent(null))
            }
            // a response without content keeps the length the application gave it: a HEAD says what the GET would
            route("/head-length", io.ktor.http.HttpMethod.Head) {
                handle {
                    call.response.header(HttpHeaders.ContentLength, "1234")
                    call.respond(io.ktor.http.HttpStatusCode.OK)
                }
            }
            // and a 304 what the 200 would
            get("/304-length") {
                call.response.header(HttpHeaders.ContentLength, "1234")
                call.respond(io.ktor.http.HttpStatusCode.NotModified)
            }
            get("/next") {
                nextCalls.incrementAndFetch()
                call.respondText("next")
            }
            post("/count") {
                nextCalls.incrementAndFetch()
                call.respondText("counted")
            }
        }
    }

    /** Content that says it has none, and [length] as its Content-Length. */
    private fun noContent(
        length: Long?,
        of: io.ktor.http.HttpStatusCode = io.ktor.http.HttpStatusCode.OK,
    ) = object : io.ktor.http.content.OutgoingContent.NoContent() {
        override val contentLength = length
        override val status = of
    }

    /** Everything the server sent on one connection for [request] until it ended, and the failure that ended it (a reset), if any. */
    private suspend fun exchange(
        port: Int,
        request: String,
    ): Pair<String, Throwable?> {
        val selector = SelectorManager(Dispatchers.IO)
        try {
            val socket =
                io.kuicksilver.ktor.network
                    .connectTcp(selector, InetSocketAddress("127.0.0.1", port))
            try {
                val w = socket.openWriteChannel(autoFlush = true)
                val r = socket.openReadChannel()
                w.writeStringUtf8(request)
                w.flush()
                val out = StringBuilder()
                val b = ByteArray(8192)
                return try {
                    while (true) {
                        val n = r.readOrFail(b)
                        if (n < 0) break
                        out.append(b.decodeToString(0, n))
                    }
                    out.toString() to null
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (e: Throwable) {
                    out.toString() to e
                }
            } finally {
                socket.close()
            }
        } finally {
            selector.close()
        }
    }

    private suspend fun server(block: suspend (Int) -> Unit) {
        val server =
            kuicksilverServer(null, configure = {
                connector {
                    host = "127.0.0.1"
                    port = 0
                }
            }, module = routes)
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

    private fun get(
        path: String,
        close: Boolean = false,
    ) = "GET $path HTTP/1.1\r\nHost: s\r\n" + (if (close) "Connection: close\r\n" else "") + "\r\n"

    private fun bodyOf(response: String): String = response.substringAfter("\r\n\r\n", "")

    /**
     * Fewer bytes than declared: the response is cut (the connection ends there, never cleanly after a whole message), and
     * the request pipelined behind it gets no answer on this connection, so nothing is read as the missing bytes.
     */
    @Test fun negative_writerWithFewerBytesThanDeclaredCutsTheConnection() =
        serverTest {
            server { port ->
                for (path in listOf("/short", "/short-flushed")) {
                    val (got, _) = withTimeout(20.seconds) { exchange(port, get(path) + get("/next", close = true)) }
                    assertFalse("next" in got, "$path: the next response was sent after a short body: $got")
                    assertEquals(0, Regex("HTTP/1.1 200").findAll(got.substringAfter("\r\n\r\n", "")).count(), "$path: $got")
                    assertTrue(bodyOf(got).length <= 3, "$path: ${bodyOf(got)}")
                }
            }
        }

    /** More bytes than declared: none past the declared length goes out, and the connection ends there. */
    @Test fun negative_writerWithMoreBytesThanDeclaredCutsTheConnection() =
        serverTest {
            server { port ->
                val (long, _) = withTimeout(20.seconds) { exchange(port, get("/long") + get("/next", close = true)) }
                assertTrue(bodyOf(long).length <= 2, "bytes past the declared length went out: $long")
                assertFalse("next" in long, long)
                val (pieces, _) = withTimeout(20.seconds) { exchange(port, get("/long-in-pieces") + get("/next", close = true)) }
                assertTrue(bodyOf(pieces).length <= 4, "bytes past the declared length went out: $pieces")
                assertFalse("next" in pieces, pieces)
            }
        }

    /** A request with an unsafe method pipelined behind a response that failed is not processed (RFC 9112 section 9.3.2). */
    @Test fun negative_noUnsafeRequestIsProcessedAfterACutResponse() =
        serverTest {
            server { port ->
                val before = nextCalls.load()
                val post = "POST /count HTTP/1.1\r\nHost: s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                val (got, _) = withTimeout(20.seconds) { exchange(port, get("/short") + post) }
                assertFalse("counted" in got, got)
                assertEquals(before, nextCalls.load(), "the request behind the cut response was processed")
            }
        }

    /** The declared length exactly, in several writes, and a declared empty body: served, and the connection goes on. */
    @Test fun writerWithExactlyTheDeclaredBytesKeepsTheConnection() =
        serverTest {
            server { port ->
                val (got, failure) = withTimeout(20.seconds) { exchange(port, get("/exact") + get("/empty") + get("/next", close = true)) }
                assertEquals(null, failure)
                assertEquals(3, Regex("HTTP/1.1 200 OK\r\n").findAll(got).count(), got)
                assertTrue("\r\n\r\nabcdefHTTP/1.1 200 OK" in got, got)
                assertTrue(got.endsWith("next"), got)
            }
        }

    /**
     * The application's own Content-Length next to Ktor's for the same bytes: one line goes out, and the connection goes
     * on. A response without content (a HEAD, a 304) keeps the application's length, the one a GET or a 200 would have
     * had, on its own line: Ktor's `Content-Length: 0` for the empty content does not go out next to it (RFC 9110 section
     * 8.6: such a response MUST NOT carry another value).
     */
    @Test fun aLengthSaidTwiceGoesOutOnce() =
        serverTest {
            server { port ->
                val (got, failure) = withTimeout(20.seconds) { exchange(port, get("/bytes-same") + get("/next", close = true)) }
                assertEquals(null, failure)
                assertEquals(1, Regex("Content-Length: 3\r\n").findAll(got.substringBefore("\r\n\r\n")).count(), got)
                assertTrue(got.endsWith("next"), got)
                val head = "HEAD /head-length HTTP/1.1\r\nHost: s\r\n\r\n"
                val (h, headFailure) = withTimeout(20.seconds) { exchange(port, head + get("/next", close = true)) }
                assertEquals(null, headFailure)
                assertEquals(
                    listOf("Content-Length: 1234"),
                    h.substringBefore("\r\n\r\n").lines().filter { it.startsWith("Content-Length:", ignoreCase = true) },
                    h,
                )
                assertTrue(h.endsWith("next"), "the connection went on after the HEAD: $h")
                val (n, notModifiedFailure) = withTimeout(20.seconds) { exchange(port, get("/304-length") + get("/next", close = true)) }
                assertEquals(null, notModifiedFailure)
                assertEquals(
                    listOf("Content-Length: 1234"),
                    n.substringBefore("\r\n\r\n").lines().filter { it.startsWith("Content-Length:", ignoreCase = true) },
                    n,
                )
                assertTrue(n.endsWith("next"), "the connection went on after the 304: $n")
            }
        }

    /** Bytes in hand that do not match a Content-Length the application set itself: no response goes out with the wrong length. */
    @Test fun negative_bytesThatDoNotMatchADeclaredLengthAreNotSent() =
        serverTest {
            server { port ->
                // the response before it shows that the connection served up to it
                for (path in listOf("/bytes-short", "/bytes-short-large")) {
                    val requests = get("/next") + get(path) + get("/next", close = true)
                    val (all, _) = withTimeout(20.seconds) { exchange(port, requests) }
                    val got = "$path, ${all.length} characters: ${all.take(500)}"
                    assertFalse("Content-Length: 10" in all, "a head with the wrong length went out: $got")
                    assertFalse("ddd" in all, "the short body went out: $got")
                    assertEquals(1, Regex("HTTP/1.1 ").findAll(all).count(), "more than the response before it: $got")
                    assertTrue(all.endsWith("next"), got)
                }
            }
        }

    /**
     * Content that has none, with a Content-Length above 0, for a response that would have content: the client would wait
     * for bytes that never come, or read the next response as them. No response goes out with that length (RFC 9110 section
     * 8.6) and the connection ends after the ones before it.
     */
    @Test fun negative_noContentWithALengthIsNotSent() =
        serverTest {
            server { port ->
                val (got, _) = withTimeout(20.seconds) { exchange(port, get("/next") + get("/no-content-5") + get("/next", close = true)) }
                assertFalse("Content-Length: 5" in got, got)
                assertEquals(1, Regex("HTTP/1.1 ").findAll(got).count(), "more than the response before it: $got")
                assertTrue(got.endsWith("next"), got)
            }
        }

    /** Where the length is right (0), or says what another response would have had (HEAD, 304), or is dropped (204), it stays valid. */
    @Test fun noContentWithAValidLengthKeepsTheConnection() =
        serverTest {
            server { port ->
                for ((path, line) in listOf("0" to "0", "204" to null, "304" to "5", "head" to "5", "chunked" to "0")) {
                    val first = get("/no-content-$path").let { if (path == "head") it.replaceFirst("GET", "HEAD") else it }
                    val (got, failure) = withTimeout(20.seconds) { exchange(port, first + get("/next", close = true)) }
                    assertEquals(null, failure, "$path: $got")
                    val fields = got.substringBefore("\r\n\r\n").lines()
                    assertEquals(
                        listOfNotNull(line),
                        fields.filter { it.startsWith("Content-Length:", ignoreCase = true) }.map { it.substringAfter(": ") },
                        "$path: $got",
                    )
                    assertTrue(fields.none { it.startsWith("Transfer-Encoding", ignoreCase = true) }, "$path: $got")
                    assertTrue(bodyOf(got).startsWith("HTTP/1.1 200 ") && got.endsWith("next"), "$path: $got")
                }
            }
        }
}
