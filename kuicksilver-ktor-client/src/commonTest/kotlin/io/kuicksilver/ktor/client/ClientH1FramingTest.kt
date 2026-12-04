// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.engine.ProxyBuilder
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.request.url
import io.ktor.client.statement.bodyAsText
import io.ktor.http.Headers
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.Url
import io.ktor.http.content.OutgoingContent
import io.ktor.http.headersOf
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.LineEnding
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readFully
import io.ktor.utils.io.readLine
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.io.ConnectionEndedException
import io.kuicksilver.ktor.client.h1.FIRST_CONTACT_BODY_LIMIT
import io.kuicksilver.ktor.client.h1.writeBody
import io.kuicksilver.ktor.client.h1.writeHeaders
import io.kuicksilver.ktor.network.bindTcp
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import kotlinx.io.readString
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** How the client finds the end of an HTTP/1.1 response and whether the connection may carry another one (RFC 9112 section 6.3). */
class ClientH1FramingTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * Two different Content-Length values: the framing is invalid, the response is discarded and the connection closed
     * (RFC 9112 section 6.3 item 5). Before, the first value framed the body and the rest of the bytes became the
     * response to the next request on that connection (response splitting).
     */
    @Test fun negative_conflictingContentLengthFailsAndClosesConnection() =
        clientTest {
            val served = ArrayList<Int>()
            rawServerPerConnection({ index, input, output ->
                readHead(input)
                served += index
                if (index == 0) {
                    output.writeStringUtf8(
                        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 42\r\n\r\nhello" +
                            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil",
                    )
                } else {
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ngood")
                }
                readHead(input)
            }) { port ->
                testClient().use { c ->
                    val first = runCatching { c.get("http://127.0.0.1:$port/1").bodyAsText() }
                    assertTrue(first.isFailure, "a response with conflicting Content-Length was accepted: ${first.getOrNull()}")
                    assertEquals("good", c.get("http://127.0.0.1:$port/2").bodyAsText())
                }
            }
            assertEquals(listOf(0, 1), served, "the second request went out on the first connection")
        }

    /**
     * An empty Connection field (and one of only OWS, with a bare LF) is a valid empty list (RFC 9110 section 5.6.1.2):
     * the response is read and the connection, which nothing closes, carries the next request. Before, the engine failed
     * the call with Ktor's IllegalArgumentException from `ConnectionOptions.parse`.
     */
    @Test fun negative_anEmptyConnectionFieldIsAnEmptyList() =
        clientTest {
            val connections = ArrayList<Int>()
            rawServerPerConnection({ index, input, output ->
                connections += index
                for (head in listOf("HTTP/1.1 200 OK\r\nConnection:\r\n", "HTTP/1.1 200 OK\nConnection: \t\n")) {
                    readHead(input)
                    output.writeStringUtf8(head + "Content-Length: 2\r\n\r\nok")
                    output.flush()
                }
                readHead(input)
            }) { port ->
                testClient().use { c ->
                    assertEquals("ok", c.get("http://127.0.0.1:$port/1").bodyAsText())
                    assertEquals("ok", c.get("http://127.0.0.1:$port/2").bodyAsText())
                }
            }
            assertEquals(listOf(0), connections, "both requests on one connection")
        }

    /** Content-Length is 1*DIGIT (RFC 9110 section 8.6): a sign is not a length. */
    @Test fun negative_signedContentLengthRejected() =
        clientTest {
            rawServerPerConnection({ _, input, output ->
                readHead(input)
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello")
                readHead(input)
            }) { port ->
                testClient().use { c ->
                    val r = runCatching { c.get("http://127.0.0.1:$port/").bodyAsText() }
                    assertTrue(r.isFailure, "Content-Length: +5 was accepted: ${r.getOrNull()}")
                }
            }
        }

    /** Identical values (repeated, or a list) are one length (RFC 9110 section 8.6). */
    @Test fun identicalContentLengthsAreOneLength() =
        clientTest {
            rawServerPerConnection({ _, input, output ->
                readHead(input)
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5, 5\r\n\r\nhello")
                readHead(input)
            }) { port ->
                testClient().use { c -> assertEquals("hello", c.get("http://127.0.0.1:$port/").bodyAsText()) }
            }
        }

    /**
     * Content-Length together with Transfer-Encoding: the chunked coding frames the body, and the connection is not reused
     * (RFC 9112 section 6.3 item 3: a possible smuggling or splitting attempt, to be handled as an error).
     */
    @Test fun negative_contentLengthWithTransferEncodingIsNotReused() =
        clientTest {
            val served = ArrayList<Int>()
            rawServerPerConnection({ index, input, output ->
                while (true) {
                    if (readHead(input).isEmpty()) break
                    served += index
                    output.writeStringUtf8(
                        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                    )
                }
            }) { port ->
                testClient().use { c ->
                    assertEquals("hello", c.get("http://127.0.0.1:$port/1").bodyAsText())
                    assertEquals("hello", c.get("http://127.0.0.1:$port/2").bodyAsText())
                }
            }
            assertEquals(listOf(0, 1), served, "the connection was reused after a Content-Length + Transfer-Encoding response")
        }

    /**
     * No Content-Length, no Transfer-Encoding: the body ends when the server closes the connection (RFC 9112 section 6.3
     * item 8). Before, the client failed with "Failed to parse request body".
     */
    @Test fun closeDelimitedResponseIsReadToTheEnd() =
        clientTest {
            rawServerPerConnection({ _, input, output ->
                readHead(input)
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nlegacy body")
            }) { port ->
                testClient().use { c -> assertEquals("legacy body", c.get("http://127.0.0.1:$port/").bodyAsText()) }
            }
        }

    /**
     * RFC 9112 section 2.2: a bare LF ends the status line and each field line of a response head (a MAY the client takes,
     * as for the server's request head); the chunk-size line takes CRLF alone (`h1.ChunkedBodyTest`).
     */
    @Test fun bareLfEndsTheLinesOfAResponseHead() =
        clientTest {
            rawServerPerConnection({ _, input, output ->
                readHead(input)
                output.writeStringUtf8("HTTP/1.1 200 OK\nContent-Length: 2\nX-A: b\n\nok")
            }) { port ->
                testClient().use { c ->
                    val r = c.get("http://127.0.0.1:$port/")
                    assertEquals("b", r.headers["X-A"])
                    assertEquals("ok", r.bodyAsText())
                }
            }
        }

    /**
     * A coding before the final `chunked` (`Transfer-Encoding: gzip, chunked`, which a server sends to a client that asked
     * for it with `TE: gzip`): the chunked coding is removed (RFC 9112 section 7), the other codings are the application's
     * to remove, so the body reaches it still coded and the Transfer-Encoding field as the server sent it (as a request body
     * the application coded itself goes out, `contentTransferEncodingEndsWithChunked`).
     */
    @Test fun codingsBeforeChunkedReachTheApplication() =
        clientTest {
            rawServerPerConnection({ _, input, output ->
                readHead(input)
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n5\r\nzzzzz\r\n0\r\n\r\n")
            }) { port ->
                testClient().use { c ->
                    val r = c.get("http://127.0.0.1:$port/")
                    assertEquals("gzip, chunked", r.headers[HttpHeaders.TransferEncoding])
                    assertEquals("zzzzz", r.bodyAsText())
                }
            }
        }

    /**
     * A trailer section after the last chunk (RFC 9112 section 7.1.2) ends the body like an empty one, and the connection
     * stays reusable. Before, the body failed with "Expected CR" and the connection was closed.
     */
    @Test fun chunkedTrailersAreAccepted() =
        clientTest {
            val served = ArrayList<Int>()
            rawServerPerConnection({ index, input, output ->
                readHead(input)
                served += index
                output.writeStringUtf8(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: Server-Timing\r\n\r\n" +
                        "5\r\nhello\r\n0\r\nServer-Timing: db;dur=53\r\nX-Checksum: 1\r\n\r\n",
                )
                readHead(input)
                served += index
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                readHead(input)
            }) { port ->
                testClient().use { c ->
                    assertEquals("hello", c.get("http://127.0.0.1:$port/1").bodyAsText())
                    assertEquals("ok", c.get("http://127.0.0.1:$port/2").bodyAsText())
                }
            }
            assertEquals(listOf(0, 0), served)
        }

    /**
     * A trailer line outside the field-line grammar (RFC 9112 section 7.1.2, RFC 9110 sections 5.1 and 5.5) fails the
     * body, as Go's net/http and curl hold; a folded or bare-LF trailer line is read as in the head (a user agent replaces
     * an obs-fold, section 5.2; a bare LF ends a line, section 2.2). Before, every line but one with a bare CR was skipped.
     */
    @Test fun negative_malformedTrailerLineFailsTheBody() =
        clientTest {
            rawServerPerConnection({ index, input, output ->
                readHead(input)
                val trailer = if (index == 0) "X-A: a\u0000b\r\n" else "X-A: a\r\n b\nX-B: c\n"
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n$trailer\r\n")
                readHead(input)
            }) { port ->
                testClient().use { c ->
                    val r = runCatching { c.get("http://127.0.0.1:$port/").bodyAsText() }
                    assertTrue(r.isFailure, "a trailer with NUL was accepted")
                    assertEquals("hello", c.get("http://127.0.0.1:$port/").bodyAsText())
                }
            }
        }

    /** A trailer section is bounded: one larger than 16 KiB fails the body. */
    @Test fun negative_hugeTrailerSectionFails() =
        clientTest {
            rawServerPerConnection({ _, input, output ->
                readHead(input)
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n")
                repeat(100) { output.writeStringUtf8("X-Pad-$it: ${"a".repeat(200)}\r\n") }
                output.writeStringUtf8("\r\n")
                readHead(input)
            }) { port ->
                testClient().use { c ->
                    val r = runCatching { c.get("http://127.0.0.1:$port/").bodyAsText() }
                    assertTrue(r.isFailure, "a 20 KB trailer section was accepted")
                }
            }
        }

    /**
     * Whitespace right before the CRLF of a chunk-size line is outside the grammar of RFC 9112 section 7.1 and fails the
     * response body; before, it was tolerated and the body delivered.
     */
    @Test fun negative_whitespaceBeforeTheChunkLineEndFails() =
        clientTest {
            for (sizeLine in listOf("5 \r\n", "5;a\t\r\n", "5;a=b \r\n")) {
                rawServerPerConnection({ _, input, output ->
                    readHead(input)
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n${sizeLine}hello\r\n0\r\n\r\n")
                }) { port ->
                    testClient().use { c ->
                        val r = runCatching { c.get("http://127.0.0.1:$port/").bodyAsText() }
                        assertTrue(r.isFailure, "${sizeLine.trimEnd()}: the body was delivered: ${r.getOrNull()}")
                    }
                }
            }
        }

    /** A chunked body cut before its last chunk is incomplete (RFC 9112 section 8), not a short body. */
    @Test fun negative_chunkedBodyCutBeforeLastChunkFails() =
        clientTest {
            rawServerPerConnection({ _, input, output ->
                readHead(input)
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n")
            }) { port ->
                testClient().use { c ->
                    val r = runCatching { c.get("http://127.0.0.1:$port/").bodyAsText() }
                    assertTrue(r.isFailure, "a truncated chunked body was delivered as complete: ${r.getOrNull()}")
                    assertPeerClosed(r.exceptionOrNull()!!)
                }
            }
        }

    /** A body shorter than its Content-Length is incomplete (RFC 9112 section 8), not a short body. */
    @Test fun negative_contentLengthBodyCutShortFails() =
        clientTest {
            rawServerPerConnection({ _, input, output ->
                readHead(input)
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")
            }) { port ->
                testClient().use { c ->
                    val r = runCatching { c.get("http://127.0.0.1:$port/").bodyAsText() }
                    assertTrue(r.isFailure, "a truncated body was delivered as complete: ${r.getOrNull()}")
                    assertPeerClosed(r.exceptionOrNull()!!)
                }
            }
        }

    /** A server that closes without any response: the peer's end, typed (the stale-connection retry is for reused ones). */
    @Test fun negative_aServerClosingBeforeItsResponseIsAPeerClose() =
        clientTest {
            rawServerPerConnection({ _, input, _ -> readHead(input) }) { port ->
                testClient().use { c ->
                    val r = runCatching { c.get("http://127.0.0.1:$port/").bodyAsText() }
                    assertTrue(r.isFailure, "no response, yet the call succeeded: ${r.getOrNull()}")
                    assertPeerClosed(r.exceptionOrNull()!!)
                }
            }
        }

    /**
     * The peer's end of a truncated response is a [ConnectionEndedException.PeerClosed] among [e]'s causes, under the
     * EOFException it always was (RFC 9112 section 8: an incomplete message).
     */
    private fun assertPeerClosed(e: Throwable) {
        val causes = generateSequence(e) { it.cause }.take(16).toList()
        assertTrue(causes.any { it is ConnectionEndedException.PeerClosed }, "no PeerClosed among the causes of $e: $causes")
        assertTrue(causes.any { it is kotlinx.io.EOFException }, "no EOFException among the causes of $e: $causes")
    }

    /**
     * A request that says `Connection: close` is the last one on its connection (RFC 9112 section 9.6), even when the
     * server does not echo the option.
     */
    @Test fun requestConnectionCloseEndsTheConnection() =
        clientTest {
            val served = ArrayList<Int>()
            rawServerPerConnection({ index, input, output ->
                while (true) {
                    if (readHead(input).isEmpty()) break
                    served += index
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                }
            }) { port ->
                testClient().use { c ->
                    assertEquals("ok", c.get("http://127.0.0.1:$port/1") { header(HttpHeaders.Connection, "close") }.bodyAsText())
                    assertEquals("ok", c.get("http://127.0.0.1:$port/2").bodyAsText())
                }
            }
            assertEquals(listOf(0, 1), served, "a request went out on a connection after one that said Connection: close")
        }

    /**
     * Whitespace other than SP and HTAB around a framing field value (VT, FF, U+00A0 sent as `C2 A0`) makes it invalid:
     * OWS is `*( SP / HTAB )` (RFC 9110 section 5.6.3), Content-Length is `1*DIGIT` (RFC 9110 section 8.6), a transfer
     * coding is a token (RFC 9112 section 6.1). The response fails and its connection is not reused (RFC 9112 section 6.3
     * item 5; an invalid Transfer-Encoding leaves the framing as unknown). Before, Kotlin's `trim()` stripped them, so the
     * client framed the body by a value that a proxy in front of it may have ignored, and the bytes behind became the
     * response to the next request (response splitting).
     */
    @Test fun negative_nonOwsWhitespaceInFramingFieldsFails() =
        clientTest {
            val cases =
                listOf(
                    "Content-Length: 5\u000b\r\n\r\nhello",
                    "Content-Length: 5\u000c\r\n\r\nhello",
                    "Content-Length: 5 \r\n\r\nhello",
                    "Transfer-Encoding: chunked \r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                    "Transfer-Encoding: chunked\u000b\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                    "Transfer-Encoding: chunked\u000c\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                    "Transfer-Encoding: chun ked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                    "Transfer-Encoding: chunked, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                )
            for (case in cases) {
                val shown =
                    case
                        .substringBefore("\r\n\r\n")
                        .map {
                            if (it.code < 0x20 ||
                                it.code > 0x7e
                            ) {
                                "\\u" + it.code.toString(16).padStart(4, '0')
                            } else {
                                "$it"
                            }
                        }.joinToString("")
                val served = ArrayList<Int>()
                rawServerPerConnection({ index, input, output ->
                    while (true) {
                        if (readHead(input).isEmpty()) break
                        served += index
                        output.writeStringUtf8(
                            if (index == 0) "HTTP/1.1 200 OK\r\n$case" else "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ngood",
                        )
                    }
                }) { port ->
                    testClient().use { c ->
                        val first = runCatching { c.get("http://127.0.0.1:$port/1").bodyAsText() }
                        assertTrue(first.isFailure, "$shown was accepted: ${first.getOrNull()}")
                        assertEquals("good", c.get("http://127.0.0.1:$port/2").bodyAsText(), shown)
                    }
                }
                assertEquals(listOf(0, 1), served, "$shown: the second request went out on the first connection")
            }
        }

    /** SP and HTAB are OWS (RFC 9110 section 5.6.3) and coding names are case-insensitive (RFC 9112 section 7). */
    @Test fun owsAndCaseInFramingFieldsAreAccepted() =
        clientTest {
            for (case in listOf(
                "Content-Length: \t5 \t\r\n\r\nhello",
                "Transfer-Encoding: \t, ChUnKeD \t\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            )) {
                val served = ArrayList<Int>()
                rawServerPerConnection({ index, input, output ->
                    while (true) {
                        if (readHead(input).isEmpty()) break
                        served += index
                        output.writeStringUtf8("HTTP/1.1 200 OK\r\n$case")
                    }
                }) { port ->
                    testClient().use { c ->
                        assertEquals("hello", c.get("http://127.0.0.1:$port/1").bodyAsText(), case)
                        assertEquals("hello", c.get("http://127.0.0.1:$port/2").bodyAsText(), case)
                    }
                }
                assertEquals(listOf(0, 0), served, "$case: the connection was not reused")
            }
        }

    /**
     * An HTTP/1.0 response with Transfer-Encoding has faulty framing, even with a Content-Length (RFC 9112 section 6.1
     * MUST): neither field frames it, so the body is read until the server closes (section 6.3 item 8), as it was sent,
     * and the connection is not reused. Before, the chunked coding of an HTTP/1.0 response was decoded.
     */
    @Test fun http10ResponseWithTransferEncodingIsCloseDelimited() =
        clientTest {
            val served = ArrayList<Int>()
            rawServerPerConnection({ index, input, output ->
                readHead(input)
                served += index
                output.writeStringUtf8("HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
            }) { port ->
                testClient().use { c ->
                    assertEquals("5\r\nhello\r\n0\r\n\r\n", c.get("http://127.0.0.1:$port/1").bodyAsText())
                    assertEquals("5\r\nhello\r\n0\r\n\r\n", c.get("http://127.0.0.1:$port/2").bodyAsText())
                }
            }
            assertEquals(listOf(0, 1), served)
        }

    /**
     * A request body with a transfer coding of its own (`Transfer-Encoding: gzip` in the content's headers) goes out with
     * `chunked` as its final coding (RFC 9112 section 6.1: a sender that applies a coding other than chunked MUST apply
     * chunked last) and without Content-Length, even when the content has a length (section 6.2: MUST NOT send both).
     * Before, the head said `Transfer-Encoding: gzip` over a chunk-encoded body, or `Content-Length: 5` and
     * `Transfer-Encoding: gzip` together.
     */
    @Test fun contentTransferEncodingEndsWithChunked() =
        runTest {
            for ((coding, length) in listOf("gzip" to null, "gzip" to 5L, "chunked" to 5L, "gzip, chunked" to null)) {
                val content =
                    object : OutgoingContent.ByteArrayContent() {
                        override val headers: Headers = headersOf(HttpHeaders.TransferEncoding, coding)
                        override val contentLength: Long? = length

                        override fun bytes() = "hello".encodeToByteArray()
                    }
                val request =
                    HttpRequestBuilder()
                        .apply {
                            url("http://127.0.0.1:8080/")
                            method = HttpMethod.Post
                            setBody(content)
                        }.build()
                val wire = ByteChannel()
                writeHeaders(request, wire, overProxy = false)
                writeBody(request, wire, coroutineContext)
                wire.flushAndClose()
                val sent = wire.readBuffer().readString()
                val head = sent.substringBefore("\r\n\r\n").lines().drop(1)
                val te = head.filter { it.startsWith("Transfer-Encoding:", ignoreCase = true) }
                val expected = if (coding.endsWith("chunked")) coding else "$coding, chunked"
                assertEquals(listOf("Transfer-Encoding: $expected"), te, "$coding/$length: $head")
                assertFalse(head.any { it.startsWith("Content-Length:", ignoreCase = true) }, "$coding/$length: $head")
                assertEquals("5\r\nhello\r\n0\r\n\r\n", sent.substringAfter("\r\n\r\n"), "$coding/$length")
            }
        }

    /** A body of unknown length, written as it is produced (the client would chunk it to a server known to speak HTTP/1.1). */
    private fun streamed(text: String) =
        object : OutgoingContent.WriteChannelContent() {
            override suspend fun writeTo(channel: ByteWriteChannel) {
                channel.writeStringUtf8(text)
            }
        }

    /**
     * Reads a request head and its body (by Content-Length or chunked); returns the head's lines and the body. [beforeBody]
     * runs between the two (a 100 Continue).
     */
    private suspend fun readRequest(
        input: ByteReadChannel,
        beforeBody: suspend (List<String>) -> Unit = {},
    ): Pair<List<String>, String> {
        val head = ArrayList<String>()
        while (true) {
            val line = input.readLine(LineEnding.Lenient) ?: break
            if (line.isEmpty()) break
            head += line
        }
        if (head.isNotEmpty()) beforeBody(head)
        val length =
            head
                .firstOrNull { it.startsWith("Content-Length:", ignoreCase = true) }
                ?.substringAfter(':')
                ?.trim()
                ?.toInt()
        val body =
            when {
                length != null -> {
                    val b = ByteArray(length)
                    input.readFully(b)
                    b.decodeToString()
                }

                head.any { it.equals("Transfer-Encoding: chunked", ignoreCase = true) } -> {
                    buildString {
                        while (true) {
                            val size = input.readLine(LineEnding.Lenient)!!.trim().toInt(16)
                            if (size == 0) {
                                input.readLine(LineEnding.Lenient)
                                break
                            }
                            val b = ByteArray(size)
                            input.readFully(b)
                            append(b.decodeToString())
                            input.readLine(LineEnding.Lenient)
                        }
                    }
                }

                else -> {
                    ""
                }
            }
        return head to body
    }

    /**
     * RFC 9112 section 6.1: "A client MUST NOT send a request containing Transfer-Encoding unless it knows the server will
     * handle HTTP/1.1 requests (or later minor revisions); such knowledge might be in the form of specific user
     * configuration or by remembering the version of a prior received response." On first contact over cleartext an
     * OPTIONS on the same connection shows the version before a body of unknown length goes out chunked; the route is
     * remembered, so the next such request goes at once. Before, it went out chunked on first contact.
     *
     * The second POST may go on a new connection: a streamed body whose sender has not yet marked itself sent when the
     * response ends makes the engine close the connection after the upload (`AfterResponse.CloseAfterUpload`), which a
     * slow device (the API 24 emulator) hits. Before, the server read three requests from one connection and recorded the
     * empty head of that connection's end as a request (an IndexOutOfBoundsException in the assertion).
     */
    @Test fun firstContactProbesBeforeTransferEncoding() =
        clientTest {
            // connections run on Dispatchers.IO: the records are guarded; each is made before its response goes out, so the
            // client's call ending orders it before the assertions
            val lock = Mutex()
            val heads = ArrayList<List<String>>()
            val bodies = ArrayList<String>()
            val connections = ArrayList<Int>()
            rawServerPerConnection({ index, input, output ->
                while (true) {
                    val (head, body) = readRequest(input)
                    if (head.isEmpty()) return@rawServerPerConnection
                    lock.withLock {
                        heads += head
                        bodies += body
                        connections += index
                    }
                    output.writeStringUtf8(
                        if (head[0].startsWith(
                                "OPTIONS ",
                            )
                        ) {
                            "HTTP/1.1 204 No Content\r\n\r\n"
                        } else {
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                        },
                    )
                }
            }) { port ->
                testClient().use { c ->
                    repeat(2) { assertEquals("ok", c.post("http://127.0.0.1:$port/up") { setBody(streamed("hello")) }.bodyAsText()) }
                }
            }
            lock.withLock {
                assertEquals(listOf("OPTIONS /up HTTP/1.1", "POST /up HTTP/1.1", "POST /up HTTP/1.1"), heads.map { it[0] })
                assertTrue(heads.drop(1).all { "Transfer-Encoding: chunked" in it }, "$heads")
                assertEquals(listOf("", "hello", "hello"), bodies)
                // the probe's version is the knowledge for the request that follows it on the same connection
                assertEquals(connections[0], connections[1], "the first POST did not follow the probe on its connection: $connections")
            }
        }

    /**
     * RFC 9112 section 6.1, "specific user configuration": a server in `http1 { knownServers = KnownServers.Listed(...) }`,
     * or any server with `KnownServers.All`, gets a body of unknown length chunked at once, without the first-contact OPTIONS.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    @Test
    fun negative_configuredHttp11ServerGetsNoProbe() =
        clientTest {
            for (configure in listOf<KuicksilverEngineConfig.(Int) -> Unit>(
                { port -> http1 { knownServers = KnownServers.Listed(setOf(HostPort("127.0.0.1", port))) } },
                { _ -> http1 { knownServers = KnownServers.All } },
            )) {
                val heads = ArrayList<List<String>>()
                rawServerPerConnection({ _, input, output ->
                    val (head, _) = readRequest(input)
                    if (head.isEmpty()) return@rawServerPerConnection
                    heads += head
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                }) { port ->
                    testClient(engine = { configure(port) }).use { c ->
                        assertEquals("ok", c.post("http://127.0.0.1:$port/up") { setBody(streamed("hello")) }.bodyAsText())
                    }
                }
                assertEquals(listOf("POST /up HTTP/1.1"), heads.map { it[0] })
                assertTrue("Transfer-Encoding: chunked" in heads[0], "${heads[0]}")
            }
        }

    /** A hint for another port is no knowledge of this server: the probe still goes first. */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    @Test
    fun hintForAnotherServerStillProbes() =
        clientTest {
            val heads = ArrayList<String>()
            rawServerPerConnection({ _, input, output ->
                repeat(2) {
                    val (head, _) = readRequest(input)
                    if (head.isEmpty()) return@rawServerPerConnection
                    heads += head[0]
                    output.writeStringUtf8(
                        if (head[0].startsWith(
                                "OPTIONS ",
                            )
                        ) {
                            "HTTP/1.1 204 No Content\r\n\r\n"
                        } else {
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                        },
                    )
                }
            }) { port ->
                testClient(engine = { http1 { knownServers = KnownServers.Listed(setOf(HostPort("127.0.0.1", port + 1))) } }).use { c ->
                    assertEquals("ok", c.post("http://127.0.0.1:$port/") { setBody(streamed("hello")) }.bodyAsText())
                }
            }
            assertEquals(listOf("OPTIONS / HTTP/1.1", "POST / HTTP/1.1"), heads)
        }

    /**
     * A probe answer whose body the server cuts short (it closes inside its Content-Length) still shows the version, and
     * the request, never sent on that connection, goes on a new one (RFC 9112 section 9.3.1): the cut body's failed read
     * only keeps the connection from reuse. A non-idempotent POST is sent once, never failed with the probe's body.
     */
    @Test fun negative_aProbeBodyCutShortSendsTheRequestOnANewConnection() =
        clientTest {
            val lock = Mutex()
            val heads = ArrayList<Pair<Int, String>>()
            rawServerPerConnection({ index, input, output ->
                while (true) {
                    val (head, _) = readRequest(input)
                    if (head.isEmpty()) return@rawServerPerConnection
                    lock.withLock { heads += index to head[0] }
                    if (head[0].startsWith("OPTIONS ")) {
                        // 3 of the 10 announced bytes, then the close
                        output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")
                        output.flush()
                        return@rawServerPerConnection
                    }
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                }
            }) { port ->
                testClient().use { c ->
                    assertEquals("ok", c.post("http://127.0.0.1:$port/") { setBody(streamed("hello")) }.bodyAsText())
                }
            }
            lock.withLock {
                assertEquals(listOf("OPTIONS / HTTP/1.1", "POST / HTTP/1.1"), heads.map { it.second })
                assertTrue(heads[0].first != heads[1].first, "the POST went on the probe's cut connection: $heads")
            }
        }

    /**
     * An HTTP/1.0 answer is no knowledge of HTTP/1.1 (RFC 9112 section 6.1): the body is framed by Content-Length from a
     * buffer, on a new connection as the HTTP/1.0 server closed the probe's, and the route is not probed again.
     */
    @Test fun negative_http10ServerGetsContentLength() =
        clientTest {
            val heads = ArrayList<List<String>>()
            rawServerPerConnection({ _, input, output ->
                val (head, _) = readRequest(input)
                if (head.isEmpty()) return@rawServerPerConnection
                heads += head
                output.writeStringUtf8("HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")
            }) { port ->
                testClient().use { c ->
                    repeat(2) { assertEquals("ok", c.post("http://127.0.0.1:$port/") { setBody(streamed("hello")) }.bodyAsText()) }
                }
            }
            assertEquals(listOf("OPTIONS / HTTP/1.1", "POST / HTTP/1.1", "POST / HTTP/1.1"), heads.map { it[0] })
            for (h in heads.drop(1)) {
                assertTrue("Content-Length: 5" in h, "$h")
                assertFalse(h.any { it.startsWith("Transfer-Encoding", ignoreCase = true) }, "$h")
            }
        }

    /**
     * To a server not known to handle HTTP/1.1, a streamed body above the buffer bound, or a transfer coding the
     * application applied itself, cannot be sent without Transfer-Encoding: the request fails and nothing of it is sent
     * (RFC 9112 section 6.1 MUST NOT).
     */
    @Test fun negative_unknownServerGetsNoTransferEncoding() =
        clientTest {
            val received = ArrayList<String>()
            rawServerPerConnection({ _, input, output ->
                val (head, _) = readRequest(input)
                if (head.isEmpty()) return@rawServerPerConnection
                received += head[0]
                output.writeStringUtf8("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n")
            }) { port ->
                testClient().use { c ->
                    val big = "x".repeat(FIRST_CONTACT_BODY_LIMIT + 1)
                    val e1 = assertFailsWith<IllegalStateException> { c.post("http://127.0.0.1:$port/") { setBody(streamed(big)) } }
                    assertTrue("RFC 9112" in e1.message!!, e1.message)
                    val coded =
                        object : OutgoingContent.ByteArrayContent() {
                            override val headers: Headers = headersOf(HttpHeaders.TransferEncoding, "gzip")

                            override fun bytes() = "hello".encodeToByteArray()
                        }
                    val e2 = assertFailsWith<IllegalStateException> { c.post("http://127.0.0.1:$port/") { setBody(coded) } }
                    assertTrue("RFC 9112" in e2.message!!, e2.message)
                }
            }
            assertEquals(listOf("OPTIONS / HTTP/1.1"), received)
        }

    /**
     * A body that ends with a CancellationException of its own while it is buffered for an HTTP/1.0 server fails the
     * request with IllegalStateException: a `withTimeout` in its `writeTo`, or a channel its producer's cancellation
     * closed. Before, the first reached the caller as a CancellationException (the call's own cancellation to it), and with
     * the second the buffer's writer rethrew it without closing the buffer: the request waited for the rest of the body
     * for ever.
     */
    @Test fun negative_http10ServerBodyThatCancelsItselfFails() =
        clientTest {
            rawServerPerConnection({ _, input, output ->
                val (head, _) = readRequest(input)
                if (head.isEmpty()) return@rawServerPerConnection
                output.writeStringUtf8("HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")
            }) { port ->
                testClient().use { c ->
                    val timedOut =
                        object : OutgoingContent.WriteChannelContent() {
                            override suspend fun writeTo(channel: ByteWriteChannel) {
                                channel.writeStringUtf8("part")
                                withTimeout(10.milliseconds) { awaitCancellation() }
                            }
                        }
                    val producerCancelled =
                        object : OutgoingContent.ReadChannelContent() {
                            override fun readFrom(): ByteReadChannel =
                                ByteChannel().apply { cancel(CancellationException("the producer was cancelled")) }
                        }
                    for (body in listOf(timedOut, producerCancelled)) {
                        // well within the connect timeout (10 s), which also ends a body that does not end
                        val e =
                            assertFailsWith<Throwable> { withTimeout(5.seconds) { c.post("http://127.0.0.1:$port/") { setBody(body) } } }
                        assertFalse(e is CancellationException, "$e")
                        assertTrue(e is IllegalStateException && "cancelled" in e.message.orEmpty(), "$e")
                    }
                }
            }
        }

    /**
     * To an HTTP/1.0 server a body of unknown length must end before it is sent (framed by Content-Length): one that does
     * not end within the connect timeout fails the request with IllegalStateException naming the reason (RFC 9112 section
     * 6.1), nothing of it sent. Before, it waited until the request timeout, or for ever without one.
     */
    @Test fun negative_http10ServerSlowBodyFailsWithinTheConnectTimeout() =
        clientTest {
            val received = ArrayList<String>()
            rawServerPerConnection({ _, input, output ->
                val (head, _) = readRequest(input)
                if (head.isEmpty()) return@rawServerPerConnection
                received += head[0]
                output.writeStringUtf8("HTTP/1.0 204 No Content\r\n\r\n")
            }) { port ->
                testClient(engine = { connectTimeout = 500.milliseconds }).use { c ->
                    val never = CompletableDeferred<Unit>()
                    val body =
                        object : OutgoingContent.WriteChannelContent() {
                            override suspend fun writeTo(channel: ByteWriteChannel) {
                                channel.writeStringUtf8("part")
                                channel.flush()
                                never.await() // a duplex body: it would end after the response
                            }
                        }
                    val e = assertFailsWith<Throwable> { withTimeout(10.seconds) { c.post("http://127.0.0.1:$port/") { setBody(body) } } }
                    assertTrue(e is IllegalStateException && e !is CancellationException, "$e")
                    assertTrue("HTTP/1.0" in e.message!! && "RFC 9112 section 6.1" in e.message!!, e.message)
                }
            }
            assertEquals(listOf("OPTIONS / HTTP/1.1"), received)
        }

    /**
     * RFC 9112 section 6.1: "handle HTTP/1.1 requests (or later minor revisions)": an HTTP/1.2 answer to the probe is that
     * knowledge (RFC 9110 section 2.5: processed as the highest minor version the recipient is conformant to, 1.1), so
     * the request goes chunked on the same, kept connection. A regression guard: the status line already reads HTTP/1.x
     * above 1 as HTTP/1.1 (`statusLineOf`), and the version checks count any later minor revision as well.
     */
    @Test fun http12AnswerIsKnowledgeOfHttp11() =
        clientTest {
            val heads = ArrayList<List<String>>()
            val connections = ArrayList<Int>()
            rawServerPerConnection({ index, input, output ->
                repeat(2) {
                    val (head, _) = readRequest(input)
                    if (head.isEmpty()) return@rawServerPerConnection
                    heads += head
                    connections += index
                    output.writeStringUtf8(
                        if (head[0].startsWith("OPTIONS ")) {
                            "HTTP/1.2 204 No Content\r\n\r\n"
                        } else {
                            "HTTP/1.2 200 OK\r\nContent-Length: 2\r\n\r\nok"
                        },
                    )
                }
            }) { port ->
                testClient().use { c -> assertEquals("ok", c.post("http://127.0.0.1:$port/") { setBody(streamed("hello")) }.bodyAsText()) }
            }
            assertEquals(listOf("OPTIONS / HTTP/1.1", "POST / HTTP/1.1"), heads.map { it[0] })
            assertTrue("Transfer-Encoding: chunked" in heads[1], "${heads[1]}")
            assertEquals(listOf(0, 0), connections)
        }

    /** An answer to the probe with a body (by Content-Length, or chunked) is read to its end; the request follows it. */
    @Test fun probeAnswerWithABodyIsReadToItsEnd() =
        clientTest {
            for (answer in listOf(
                "HTTP/1.1 200 OK\r\nAllow: OPTIONS, POST\r\nContent-Length: 5\r\n\r\nallow",
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nallow\r\n0\r\n\r\n",
            )) {
                val heads = ArrayList<List<String>>()
                val bodies = ArrayList<String>()
                val connections = ArrayList<Int>()
                rawServerPerConnection({ index, input, output ->
                    repeat(2) {
                        val (head, body) = readRequest(input)
                        if (head.isEmpty()) return@rawServerPerConnection
                        heads += head
                        bodies += body
                        connections += index
                        output.writeStringUtf8(
                            if (head[0].startsWith("OPTIONS ")) answer else "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                        )
                    }
                }) { port ->
                    testClient().use { c ->
                        assertEquals("ok", c.post("http://127.0.0.1:$port/") { setBody(streamed("hello")) }.bodyAsText())
                    }
                }
                assertEquals(listOf("OPTIONS / HTTP/1.1", "POST / HTTP/1.1"), heads.map { it[0] }, answer)
                assertTrue("Transfer-Encoding: chunked" in heads[1], "${heads[1]}")
                assertEquals(listOf("", "hello"), bodies)
                assertEquals(listOf(0, 0), connections, answer)
            }
        }

    /**
     * An HTTP/1.1 answer to the probe with `Connection: close`: the request goes on a new connection, and the route is
     * known to handle HTTP/1.1 (the knowledge stays), so it goes chunked without a second probe.
     */
    @Test fun probeAnswerWithConnectionCloseKeepsTheKnowledge() =
        clientTest {
            val heads = ArrayList<List<String>>()
            val connections = ArrayList<Int>()
            rawServerPerConnection({ index, input, output ->
                val (head, _) = readRequest(input)
                if (head.isEmpty()) return@rawServerPerConnection
                heads += head
                connections += index
                output.writeStringUtf8(
                    if (head[0].startsWith("OPTIONS ")) {
                        "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                    },
                )
            }) { port ->
                testClient().use { c -> assertEquals("ok", c.post("http://127.0.0.1:$port/") { setBody(streamed("hello")) }.bodyAsText()) }
            }
            assertEquals(listOf("OPTIONS / HTTP/1.1", "POST / HTTP/1.1"), heads.map { it[0] })
            assertTrue("Transfer-Encoding: chunked" in heads[1], "${heads[1]}")
            assertEquals(listOf(0, 1), connections)
        }

    /**
     * Through an HTTP proxy the probe goes in absolute form (RFC 9112 section 3.2.2) like the request it precedes, and the
     * proxy's answer is the knowledge for the route through it.
     */
    @Test fun probeGoesInAbsoluteFormThroughAnHttpProxy() =
        clientTest {
            val heads = ArrayList<List<String>>()
            rawServerPerConnection({ _, input, output ->
                repeat(2) {
                    val (head, _) = readRequest(input)
                    if (head.isEmpty()) return@rawServerPerConnection
                    heads += head
                    output.writeStringUtf8(
                        if (head[0].startsWith("OPTIONS ")) {
                            "HTTP/1.1 204 No Content\r\n\r\n"
                        } else {
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                        },
                    )
                }
            }) { proxyPort ->
                testClient(engine = { proxy = ProxyBuilder.http(Url("http://127.0.0.1:$proxyPort")) }).use { c ->
                    assertEquals("ok", c.post("http://origin.test/up?q=1") { setBody(streamed("hello")) }.bodyAsText())
                }
            }
            assertEquals(
                listOf("OPTIONS http://origin.test/up?q=1 HTTP/1.1", "POST http://origin.test/up?q=1 HTTP/1.1"),
                heads.map { it[0] },
            )
            assertTrue("Transfer-Encoding: chunked" in heads[1], "${heads[1]}")
        }

    /**
     * The probe, then a request with `Expect: 100-continue` on the same connection: the probe carries no Expect, the
     * request waits for the 100 Continue and then sends its body chunked (RFC 9110 section 10.1.1).
     */
    @Test fun probeThenExpectContinue() =
        clientTest {
            val heads = ArrayList<List<String>>()
            val bodies = ArrayList<String>()
            rawServerPerConnection({ _, input, output ->
                repeat(2) {
                    val (head, body) =
                        readRequest(input) { head ->
                            if (head.any { it.equals("Expect: 100-continue", ignoreCase = true) }) {
                                output.writeStringUtf8("HTTP/1.1 100 Continue\r\n\r\n")
                            }
                        }
                    if (head.isEmpty()) return@rawServerPerConnection
                    heads += head
                    bodies += body
                    output.writeStringUtf8(
                        if (head[0].startsWith("OPTIONS ")) {
                            "HTTP/1.1 204 No Content\r\n\r\n"
                        } else {
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                        },
                    )
                }
            }) { port ->
                testClient().use { c ->
                    val response =
                        c.post("http://127.0.0.1:$port/") {
                            header(HttpHeaders.Expect, "100-continue")
                            setBody(streamed("hello"))
                        }
                    assertEquals("ok", response.bodyAsText())
                }
            }
            assertEquals(listOf("OPTIONS / HTTP/1.1", "POST / HTTP/1.1"), heads.map { it[0] })
            assertFalse(heads[0].any { it.startsWith("Expect", ignoreCase = true) }, "${heads[0]}")
            assertTrue("Expect: 100-continue" in heads[1] && "Transfer-Encoding: chunked" in heads[1], "${heads[1]}")
            assertEquals(listOf("", "hello"), bodies)
        }

    /** Reads a request head; returns its request line ("" at end of stream). */
    private suspend fun readHead(input: ByteReadChannel): String {
        val line = input.readLine(LineEnding.Lenient) ?: return ""
        while (input.readLine(LineEnding.Lenient)?.isNotEmpty() == true) continue
        return line
    }

    /** A plain TCP listener that runs [handler] once per accepted connection, with the connection's index, then closes it. */
    private suspend fun rawServerPerConnection(
        handler: suspend (index: Int, input: ByteReadChannel, output: ByteWriteChannel) -> Unit,
        block: suspend (Int) -> Unit,
    ) {
        val selector = SelectorManager(Dispatchers.IO)
        val listener = bindTcp(selector, "127.0.0.1", 0)
        try {
            coroutineScope {
                val server =
                    launch {
                        var index = 0
                        while (true) {
                            val s = listener.accept()
                            val i = index++
                            // ATOMIC: a socket accepted as the test stops its server is closed too; a plain launch cancelled before
                            // it started never ran, and the socket and its listener stayed open (seen on Kotlin/Native)
                            @OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class)
                            launch(start = CoroutineStart.ATOMIC) {
                                // the client may close first (a response it refused): the server side just ends
                                s.use { runCatching { handler(i, it.openReadChannel(), it.openWriteChannel(autoFlush = true)) } }
                            }
                        }
                    }
                block((listener.localAddress as InetSocketAddress).port)
                server.cancel()
            }
        } finally {
            listener.close()
            selector.close()
        }
    }
}
