// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server.h1

import io.ktor.http.cio.parseRequest
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.server.copyContentFrom
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CopyableThrowable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull

/**
 * A body the HTTP/1.1 server copies, cut by the cancellation of the coroutine that copies it, ends failed with a cause
 * every runtime keeps: a request body the handler reads (RFC 9112 section 8: an incomplete message is never taken for a
 * whole one) and a response's content (a response cut short, never ended by the close as complete). Before, ktor-io's
 * `copyTo` ended its output with the job's own `JobCancellationException`, which ktor-io drops outside the coroutines
 * debug mode: run with `-Pkuicksilver.test.jvmArgs=-Dkotlinx.coroutines.debug=off` for that; in the debug mode the copy
 * of the cause that ktor-io hands on is refused by its type.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class H1CancelledBodyCopyTest {
    private fun assertKept(
        cause: Throwable?,
        what: String,
    ) {
        assertIs<CancellationException>(cause, "$what: the cause")
        assertFalse(cause is CopyableThrowable<*>, "$what: a cause re-created through createCopy(), null outside the debug mode: $cause")
    }

    /**
     * Runs [copy] from a source that gave "hello" into a fresh channel under a job of its own; once the five bytes went
     * through and the copy waits for more, the job is cancelled. Returns the copy's output.
     */
    private suspend fun TestScope.cutCopy(
        source: ByteReadChannel,
        copy: suspend (ByteReadChannel, ByteWriteChannel) -> Unit,
    ): ByteChannel {
        val out = ByteChannel()
        val job = Job()
        CoroutineScope(coroutineContext + job).launch { copy(source, out) }
        val b = ByteArray(5)
        var at = 0
        while (at < 5) at += out.readAvailable(b, at, 5 - at)
        assertEquals("hello", b.decodeToString(), "the part sent")
        testScheduler.runCurrent() // the copy waits for more
        job.cancel()
        job.join()
        return out
    }

    private suspend fun framing(head: String): RequestFraming {
        val h = ByteChannel()
        h.writeStringUtf8(head)
        h.flush()
        return RequestFraming.of(assertNotNull(parseRequest(h), "the request head"))
    }

    private suspend fun sent(text: String): ByteChannel =
        ByteChannel().apply {
            writeStringUtf8(text)
            flush()
        }

    /** RFC 9112 section 6.3 item 6: a request body cut inside its Content-Length by the pipeline's cancellation. */
    @Test fun negative_aContentLengthRequestBodyCutByACancellationFailsForTheHandler() =
        runTest {
            val framing = framing("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n")
            val out = cutCopy(sent("hello")) { input, body -> framing.readBody(input, body) }
            assertKept(out.closedCause, "a Content-Length request body")
        }

    /** RFC 9112 section 7.1: a chunked request body cut inside a chunk's data by the pipeline's cancellation. */
    @Test fun negative_aChunkedRequestBodyCutInsideAChunkFailsForTheHandler() =
        runTest {
            val framing = framing("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n")
            val out = cutCopy(sent("a\r\nhello")) { input, body -> framing.readBody(input, body) }
            assertKept(out.closedCause, "a chunked request body")
        }

    /**
     * RFC 9112 section 8: a response's content copied from the application's channel ([copyContentFrom]) into a response
     * channel that is not KeptCauseWriteChannel (content without the chunked coding) and cut by the call's cancellation
     * fails that channel, which is never ended as if the content were complete.
     */
    @Test fun negative_aResponsesContentCutByItsCallsCancellationFailsTheResponseChannel() =
        runTest {
            val out = cutCopy(sent("hello")) { content, response -> response.copyContentFrom(content, null) }
            assertKept(out.closedCause, "the response channel")
        }
}
