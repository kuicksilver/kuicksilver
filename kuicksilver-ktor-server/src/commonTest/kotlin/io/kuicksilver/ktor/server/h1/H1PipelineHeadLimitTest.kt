// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.ktor.server.h1

import io.ktor.http.cio.Request
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.discard
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeStringUtf8
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runTest
import kotlinx.io.readString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The size limit of a request head (request line and header section): Ktor's parser bounds each line at 8 KiB but not
 * their number, so without a limit one connection could push any amount of header data into the heap.
 */
class H1PipelineHeadLimitTest {
    private class Conn(
        val toServer: ByteChannel,
        val fromServer: ByteChannel,
        val job: Job,
    )

    private fun TestScope.pipeline(
        maxHeadBytes: Int = MAX_REQUEST_HEAD_BYTES,
        maxLineBytes: Int = MAX_REQUEST_LINE_BYTES,
        maxFieldLines: Int = DEFAULT_MAX_FIELD_LINES,
        handler: suspend H1RequestScope.(Request) -> Unit = { respondOk(it) },
    ): Conn {
        val toServer = ByteChannel()
        val fromServer = ByteChannel()
        val job =
            backgroundScope.startH1Pipeline(
                H1Connection(toServer, fromServer, null, null),
                45.seconds,
                30.seconds,
                maxHeadBytes = maxHeadBytes,
                maxLineBytes = maxLineBytes,
                maxFieldLines = maxFieldLines,
                handler = handler,
            )
        return Conn(toServer, fromServer, job)
    }

    /** Sends [text] and then ends the client's side; returns what the server sent until it closed. */
    private suspend fun TestScope.exchange(
        c: Conn,
        text: String,
    ): String {
        backgroundScope.launch {
            c.toServer.writeStringUtf8(text)
            c.toServer.flushAndClose()
        }
        advanceTimeBy(1.seconds) // well inside the 30 s header deadline; backgroundScope work does not count for advanceUntilIdle
        assertTrue(c.job.isCompleted, "the connection is still open")
        return c.fromServer.readBuffer().readString()
    }

    /** A head one byte over the limit gets 431 and the connection closes (RFC 6585 section 5). */
    @Test fun negative_headOverTheLimitGets431() =
        runTest {
            val c = pipeline()
            val response = exchange(c, headOfSize(MAX_REQUEST_HEAD_BYTES + 1) + "GET /next HTTP/1.1\r\nHost: s\r\n\r\n")
            assertTrue(response.startsWith("HTTP/1.1 431 Request Header Fields Too Large\r\n"), response.take(200))
            assertTrue(response.contains("\r\nConnection: close\r\n"), response)
            assertEquals(1, Regex("HTTP/1.1 ").findAll(response).count(), "the request after the refused head was served: $response")
        }

    /** Megabytes of header fields are refused after the limit, not buffered. */
    @Test fun negative_hugeHeaderSectionGets431() =
        runTest {
            val c = pipeline(maxFieldLines = 1_000) // 525 lines of 8 KiB: the bytes are what refuses them
            val response = exchange(c, headOfSize(4 * 1024 * 1024))
            assertTrue(response.startsWith("HTTP/1.1 431 "), response.take(200))
        }

    /**
     * A request-target longer than the server parses (a request line over Ktor's 8 KiB line limit): the server MUST
     * respond with 414 (RFC 9112 section 3). Before, it answered 400.
     */
    @Test fun negative_longRequestTargetGets414() =
        runTest {
            val c = pipeline()
            val response = exchange(c, "GET /" + "a".repeat(9_000) + " HTTP/1.1\r\nHost: s\r\n\r\nGET /next HTTP/1.1\r\nHost: s\r\n\r\n")
            assertTrue(response.startsWith("HTTP/1.1 414 URI Too Long\r\n"), response.take(200))
            assertTrue(response.contains("\r\nConnection: close\r\n"), response)
            assertEquals(1, Regex("HTTP/1.1 ").findAll(response).count(), "the request after the refused head was served: $response")
        }

    /** A request line of exactly 8 KiB (Ktor's line limit) is served; one byte more is 414. */
    @Test fun requestLineAtTheLineLimitIsServed() =
        runTest {
            val line = "GET /" + "a".repeat(8_192 - "GET / HTTP/1.1".length) + " HTTP/1.1"
            assertEquals(8_192, line.length)
            assertEquals(OK, exchange(pipeline(), "$line\r\nHost: s\r\nConnection: close\r\n\r\n"))
            val response = exchange(pipeline(), "${line.replace("/a", "/aa")}\r\nHost: s\r\n\r\n")
            assertTrue(response.startsWith("HTTP/1.1 414 "), response.take(200))
        }

    /**
     * A method longer than any the server implements (a token over the whole 8 KiB line limit): 501 (RFC 9112 section 3:
     * the server SHOULD respond with 501). A line over the limit that starts with no token at all stays 400.
     */
    @Test fun negative_longMethodGets501() =
        runTest {
            val response = exchange(pipeline(), "G".repeat(9_000) + " / HTTP/1.1\r\nHost: s\r\n\r\n")
            assertTrue(response.startsWith("HTTP/1.1 501 Not Implemented\r\n"), response.take(200))
            val garbage = exchange(pipeline(), "\"" + "G".repeat(9_000) + " / HTTP/1.1\r\nHost: s\r\n\r\n")
            assertTrue(garbage.startsWith("HTTP/1.1 400 "), garbage.take(200))
        }

    /** A field line over the 8 KiB line limit is no request-target: it stays 400. */
    @Test fun negative_longFieldLineGets400() =
        runTest {
            val c = pipeline()
            val response = exchange(c, "GET / HTTP/1.1\r\nHost: s\r\nX-Long: " + "a".repeat(9_000) + "\r\n\r\n")
            assertTrue(response.startsWith("HTTP/1.1 400 "), response.take(200))
        }

    /** A head of exactly the limit is served. */
    @Test fun headAtTheLimitIsServed() =
        runTest {
            val c = pipeline()
            assertEquals(OK, exchange(c, headOfSize(MAX_REQUEST_HEAD_BYTES, close = true)))
        }

    /**
     * The number of field lines is bounded apart from their bytes (RFC 9110 section 5.4; 431, RFC 6585 section 5): a head
     * one line over the limit, well inside the byte limit, is refused when that line arrives: the handler never runs, and
     * the request after it is not served.
     */
    @Test fun negative_headWithTooManyFieldLinesGets431() =
        runTest {
            var handled = 0
            val c =
                pipeline {
                    handled++
                    respondOk(it)
                }
            val head = "GET / HTTP/1.1\r\nHost: s\r\n" + (1..DEFAULT_MAX_FIELD_LINES).joinToString("") { "X-$it: v\r\n" } + "\r\n"
            assertTrue(head.length <= MAX_REQUEST_HEAD_BYTES, "inside the byte limit: ${head.length}")
            val response = exchange(c, head + "GET /next HTTP/1.1\r\nHost: s\r\n\r\n")
            assertTrue(response.startsWith("HTTP/1.1 431 Request Header Fields Too Large\r\n"), response.take(200))
            assertTrue(response.contains("\r\nConnection: close\r\n"), response)
            assertEquals(1, Regex("HTTP/1.1 ").findAll(response).count(), "the request after the refused head was served: $response")
            assertEquals(0, handled, "no handler for a refused head")
        }

    /** Exactly the limit is served (Host counts as a line); one line more is 431, whatever the names and however short the head. */
    @Test fun fieldLinesAtTheLimitAreServed() =
        runTest {
            fun head(lines: Int) =
                "GET / HTTP/1.1\r\nHost: s\r\n" + (2..lines).joinToString("") { "X-$it: v\r\n" } + "Connection: close\r\n\r\n"
            // Host, X-2..X-99 and Connection: 100 lines
            assertEquals(OK, exchange(pipeline(), head(DEFAULT_MAX_FIELD_LINES - 1)))
            val over = exchange(pipeline(), head(DEFAULT_MAX_FIELD_LINES))
            assertTrue(over.startsWith("HTTP/1.1 431 "), over.take(200))
            // a configured limit: 3 lines pass, 4 do not; and 0 field lines are always fine
            assertEquals(OK, exchange(pipeline(maxFieldLines = 3), head(2)))
            assertTrue(exchange(pipeline(maxFieldLines = 3), head(3)).startsWith("HTTP/1.1 431 "))
            assertTrue(exchange(pipeline(maxFieldLines = 1), "GET / HTTP/1.0\r\n\r\n").startsWith("HTTP/1.1 200 "))
        }

    /** The refusal does not wait for the rest of the head: the line over the limit is enough, with the head still open. */
    @Test fun negative_tooManyFieldLinesAreRefusedBeforeTheHeadEnds() =
        runTest {
            val c = pipeline(maxFieldLines = 2)
            backgroundScope.launch {
                c.toServer.writeStringUtf8("GET / HTTP/1.1\r\nHost: s\r\nA: 1\r\nB: 2\r\n") // no empty line, and the client stays
                c.toServer.flush()
            }
            advanceTimeBy(1.seconds)
            val response = c.fromServer.readBuffer().readString()
            assertTrue(response.startsWith("HTTP/1.1 431 "), response.take(200))
        }

    /** An empty line before the request line, and the head's own empty line, are no field lines. */
    @Test fun emptyLinesDoNotCountAsFieldLines() =
        runTest {
            assertEquals(OK, exchange(pipeline(maxFieldLines = 2), "\r\n\r\nGET / HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n"))
        }

    /** The limit is per head: the lines of the request before do not count against the next one. */
    @Test fun fieldLinesDoNotCountAgainstTheNextHead() =
        runTest {
            val one = "GET / HTTP/1.1\r\nHost: s\r\nA: 1\r\n\r\n"
            val last = "GET / HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n"
            assertEquals(OK + OK + OK, exchange(pipeline(maxFieldLines = 2), one + one + last))
        }

    /** `http1 { maxRequestHeadSize }` and `maxRequestLineSize`: the configured limits decide, in both directions. */
    @Test fun configuredHeadAndLineLimitsDecide() =
        runTest {
            // a smaller head limit: 2 KiB pass, one byte more is 431
            assertEquals(OK, exchange(pipeline(maxHeadBytes = 2_048), headOfSize(2_048, close = true)))
            assertTrue(exchange(pipeline(maxHeadBytes = 2_048), headOfSize(2_049)).startsWith("HTTP/1.1 431 "))
            // a larger one: 128 KiB, in lines under 8 KiB each
            assertEquals(OK, exchange(pipeline(maxHeadBytes = 131_072), headOfSize(131_072, close = true)))
            assertTrue(exchange(pipeline(maxHeadBytes = 131_072), headOfSize(131_073)).startsWith("HTTP/1.1 431 "))
            // a shorter request line: 300 bytes pass, 301 are 414; a method that long is 501
            val line = "GET /" + "a".repeat(300 - "GET / HTTP/1.1".length) + " HTTP/1.1"
            assertEquals(300, line.length)
            assertEquals(OK, exchange(pipeline(maxLineBytes = 300), "$line\r\nHost: s\r\nConnection: close\r\n\r\n"))
            val long = exchange(pipeline(maxLineBytes = 300), "${line.replace("/a", "/aa")}\r\nHost: s\r\n\r\n")
            assertTrue(long.startsWith("HTTP/1.1 414 URI Too Long\r\n"), long.take(200))
            val method = exchange(pipeline(maxLineBytes = 300), "G".repeat(400) + " / HTTP/1.1\r\nHost: s\r\n\r\n")
            assertTrue(method.startsWith("HTTP/1.1 501 "), method.take(200))
            // the line limit is the request line's: a field line longer than it is served
            assertEquals(
                OK,
                exchange(pipeline(maxLineBytes = 300), "GET / HTTP/1.1\r\nHost: s\r\nX: ${"v".repeat(2_000)}\r\nConnection: close\r\n\r\n"),
            )
        }

    /** The limit is per head: a large body before the next head does not count against it. */
    @Test fun bodyDoesNotCountAgainstTheNextHead() =
        runTest {
            val c =
                pipeline { request ->
                    input.discard()
                    respondOk(request)
                }
            val body = "b".repeat(3 * MAX_REQUEST_HEAD_BYTES)
            val response =
                exchange(
                    c,
                    "POST / HTTP/1.1\r\nHost: s\r\nContent-Length: ${body.length}\r\n\r\n$body" +
                        headOfSize(MAX_REQUEST_HEAD_BYTES, close = true),
                )
            assertEquals(OK + OK, response)
        }

    private companion object {
        const val OK = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

        @OptIn(InternalAPI::class)
        suspend fun H1RequestScope.respondOk(request: Request) {
            request.release()
            output.writeStringUtf8(OK)
            output.flush()
        }

        /** A GET head of exactly [size] bytes (request line, fields, the empty line), padded with lines under 8 KiB. */
        fun headOfSize(
            size: Int,
            close: Boolean = false,
        ): String {
            val start = "GET / HTTP/1.1\r\nHost: s\r\n" + (if (close) "Connection: close\r\n" else "")
            val padding = size - start.length - 2
            val lines = (padding + 7_999) / 8_000
            val sb = StringBuilder(start)
            for (j in 0 until lines) {
                val length = padding / lines + (if (j < padding % lines) 1 else 0)
                val name = "X-P" + j.toString().padStart(4, '0') + ": " // 9 characters, then the value and CRLF
                sb.append(name).append("p".repeat(length - name.length - 2)).append("\r\n")
            }
            sb.append("\r\n")
            check(sb.length == size) { "head of ${sb.length} bytes, $size wanted" }
            return sb.toString()
        }
    }
}
