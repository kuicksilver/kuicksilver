// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.h1

import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.setBody
import io.ktor.client.request.url
import io.ktor.http.HttpMethod
import io.ktor.http.content.OutgoingContent
import io.ktor.util.date.GMTDate
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeStringUtf8
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CopyableThrowable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * An HTTP/1.1 body cut by its call's cancellation is never read as complete (RFC 9112 section 8, RFC 9110 section 6.1),
 * wherever the cancellation lands in the parser and whether or not the reader is waiting for content then; a body read to
 * its framed end stays complete. On virtual time: each cancellation lands where the test put the parser, and the reader
 * reads only after the call's job (and so the parser) has ended, the order in which a reader in another coroutine took a
 * failed body for a whole one (ktor-io's `readAvailable` answers -1 for a channel that failed before the read: CI 20,
 * API 24). Before, a cancellation inside ktor-io's `copyTo` (a Content-Length body, a close-delimited one, a chunk's data)
 * or before the parser ran ended the body with the job's own `JobCancellationException`, which ktor-io drops outside the
 * coroutines debug mode: run with `-Pkuicksilver.test.jvmArgs=-Dkotlinx.coroutines.debug=off` for that; in the debug mode
 * the cause survives as a copy, which [assertKept] refuses.
 */
@OptIn(ExperimentalCoroutinesApi::class, kotlinx.coroutines.InternalCoroutinesApi::class)
class H1CancelledBodyTest {
    /** [cause] reaches a reader on every runtime: a CancellationException ktor wraps, never re-creates through createCopy(). */
    private fun assertKept(
        cause: Throwable?,
        what: String,
    ) {
        assertIs<CancellationException>(cause, "$what: the body's cause")
        assertFalse(cause is CopyableThrowable<*>, "$what: a cause re-created through createCopy(), null outside the debug mode: $cause")
    }

    /** The response of [response] (a head and the part of the body the server sent) under the call [call]. */
    private suspend fun TestScope.body(
        response: String,
        call: Job,
        closeAfter: Boolean = false,
        onBodyDone: (AfterResponse) -> Unit = {},
    ): ByteReadChannel {
        val input = ByteChannel()
        input.writeStringUtf8(response)
        input.flush()
        if (closeAfter) input.flushAndClose()
        val request = HttpRequestBuilder().apply { url("http://127.0.0.1:8080/") }.build()
        val r = readResponse(GMTDate(), request, input, ByteChannel(), coroutineContext + call, onBodyDone = onBodyDone)
        return r.body as ByteReadChannel
    }

    /** Reads [n] bytes of [body], the part the server sent. */
    private suspend fun readSent(
        body: ByteReadChannel,
        n: Int,
    ): String {
        val b = ByteArray(n)
        var at = 0
        while (at < n) {
            val k = body.readAvailable(b, at, n - at)
            if (k < 0) break
            at += k
        }
        return b.decodeToString(0, at)
    }

    /** [response]'s body is read in part, then its call is cancelled where the parser waits: the next read fails. */
    private fun cutByTheCall(
        response: String,
        what: String,
    ) = runTest {
        val call = Job()
        val body = body(response, call)
        assertEquals("hello", readSent(body, 5), "$what: the part sent")
        testScheduler.runCurrent() // the parser waits for more of the body
        call.cancel()
        call.join() // the parser has ended: the reader reads after it, not while it waits
        val b = ByteArray(16)
        val read = runCatching { body.readAvailable(b, 0, b.size) }
        assertTrue(read.isFailure, "$what: a cut body read on as ${read.getOrNull()} (-1: complete), its cause ${body.closedCause}")
        assertKept(body.closedCause, what)
    }

    /** RFC 9112 section 6.3 item 6: a Content-Length body cut inside its length by the call's cancellation. */
    @Test fun negative_aContentLengthBodyCutByItsCallFails() =
        cutByTheCall("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello", "a Content-Length body")

    /** RFC 9112 section 6.3 item 8: a close-delimited body is complete only at the connection's close, never at a cancellation. */
    @Test fun negative_aCloseDelimitedBodyCutByItsCallFails() = cutByTheCall("HTTP/1.1 200 OK\r\n\r\nhello", "a close-delimited body")

    /** RFC 9112 section 7.1: a chunked body cut inside a chunk's data. */
    @Test fun negative_aChunkedBodyCutInsideAChunkFails() =
        cutByTheCall("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\nhello", "inside a chunk")

    /** RFC 9112 section 7.1: a chunked body cut between two chunks, the cut of CI 20 (API 24). */
    @Test fun negative_aChunkedBodyCutBetweenChunksFails() =
        cutByTheCall("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n", "between chunks")

    /** RFC 9112 section 7.1: a chunked body cut after its last chunk, inside the trailer section. */
    @Test fun negative_aChunkedBodyCutAtItsLastChunkFails() =
        cutByTheCall("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n", "at the last chunk")

    /** A call cancelled once the head was read, before its body's parser ran: the body fails, it never ends empty. */
    @Test fun negative_aBodyWhoseCallWasCancelledBeforeItsParserRanFails() =
        runTest {
            val call = Job()
            val body = body("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello", call)
            call.cancel() // the parser was launched, and has not run on this (the test's) thread yet
            call.join()
            val b = ByteArray(16)
            val read = runCatching { body.readAvailable(b, 0, b.size) }
            assertTrue(read.isFailure, "a body cancelled before its parser ran read as ${read.getOrNull()}, its cause ${body.closedCause}")
            assertKept(body.closedCause, "before the parser ran")
        }

    /**
     * A Content-Length body read to its exact end stays complete when its call is cancelled right after, before the parser
     * closed the body: the bytes are kept and the body ends cleanly. Before, ktor's writer {} cancelled the body with the
     * job's own cancellation there, which dropped the bytes the reader had not taken yet.
     */
    @Test fun aContentLengthBodyReadToItsEndStaysCompleteWhenItsCallEnds() =
        runTest {
            val call = Job()
            // the call's cancellation lands as the parser settles the connection, after the whole body and before its close
            val body = body("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", call, onBodyDone = { call.cancel() })
            call.join()
            assertEquals("hello", readSent(body, 5), "a complete body's bytes")
            val b = ByteArray(16)
            assertEquals(-1, body.readAvailable(b, 0, b.size), "a complete body's end")
            assertNull(body.closedCause, "a complete body's cause")
        }

    /** A close-delimited body that the connection's close ended stays complete when its call is cancelled after. */
    @Test fun aCloseDelimitedBodyEndedByTheCloseStaysCompleteWhenItsCallEnds() =
        runTest {
            val call = Job()
            val body = body("HTTP/1.1 200 OK\r\n\r\nhello", call, closeAfter = true)
            testScheduler.advanceUntilIdle() // the parser read the close
            call.cancel()
            call.join()
            assertEquals("hello", readSent(body, 5), "a complete body's bytes")
            val b = ByteArray(16)
            assertEquals(-1, body.readAvailable(b, 0, b.size), "a complete body's end")
            assertNull(body.closedCause, "a complete body's cause")
        }

    /**
     * The application's cancel of a body with a job's own cancellation (Ktor's `use`, an SSE session closed by its
     * cancelled scope) keeps the cause: the body fails every read with it, never ends cleanly, and the parser's next write
     * fails (the connection is not reused).
     */
    @Test fun negative_aBodyCancelledWithAJobsCancellationKeepsTheCause() =
        runTest {
            val inner = ByteChannel()
            inner.writeStringUtf8("hello")
            inner.flush()
            val body = H1ResponseBody(inner)
            body.cancel(Job().apply { cancel() }.getCancellationException())
            val b = ByteArray(16)
            val read = runCatching { body.readAvailable(b, 0, b.size) }
            assertTrue(read.isFailure, "a cancelled body read as ${read.getOrNull()}")
            assertKept(body.closedCause, "the cancelled body")
            assertKept(inner.closedCause, "the parser's side of the cancelled body")
        }

    /**
     * RFC 9112 section 6.2: a streamed upload with a Content-Length cut by its call's cancellation fails the connection's
     * output with the kept cause. Before, ktor-io's copyTo ended the output with the job's own cancellation, dropped
     * outside the debug mode: the output read as ended cleanly after a part of the declared length.
     */
    @Test fun negative_anUploadCutByItsCallFailsTheConnectionsOutput() =
        runTest {
            val source = ByteChannel()
            source.writeStringUtf8("hello")
            source.flush()
            val content =
                object : OutgoingContent.ReadChannelContent() {
                    override val contentLength: Long = 10

                    override fun readFrom(): ByteReadChannel = source
                }
            val request =
                HttpRequestBuilder()
                    .apply {
                        url("http://127.0.0.1:8080/")
                        method = HttpMethod.Post
                        setBody(content)
                    }.build()
            val wire = ByteChannel()
            val call = Job()
            CoroutineScope(coroutineContext + call).async { writeBody(request, wire, coroutineContext) }
            assertEquals("hello", readSent(wire, 5), "the part sent")
            testScheduler.runCurrent() // the copy waits for more of the body
            call.cancel()
            call.join()
            assertKept(wire.closedCause, "the connection's output")
            assertKept(source.closedCause, "the application's body channel")
        }
}
