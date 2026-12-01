// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.ktor.server.h1

import io.ktor.http.cio.Request
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeStringUtf8
import kotlinx.coroutines.Job
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A request body whose read fails otherwise than with an IOException (the pipeline's "malformed" outcome) while its handler
 * runs. The body reader wrote a 400 into the handler's response channel and closed it, while the handler, that channel's
 * writer, could be writing it: two writers of one ktor channel, and a close beside a write, race on its write buffer. The
 * pipeline now stops the handler first and then ends the response itself: a 400 when the handler had written nothing, and
 * a failed response (a reset on the socket) when part of the handler's response was written, never a 400 appended to it,
 * which a client would read as the rest of that response. In-memory channels, virtual time; the failure comes through
 * [bodyReadStartForTest].
 */
class H1PipelineMalformedBodyTest {
    @AfterTest fun resetHooks() {
        bodyReadStartForTest = null
        responseMovedForTest = null
    }

    private class Seen(
        val text: String,
        val failure: Throwable?,
    )

    /** Runs [handler] for a POST whose body read fails once [beforeTheFault] (given what the client received) returns. */
    private fun TestScope.malformedUnder(
        beforeTheFault: suspend (received: StringBuilder) -> Unit,
        afterTheFault: () -> Unit = {},
        handler: suspend H1RequestScope.(Request) -> Unit,
    ): Seen {
        val toServer = ByteChannel()
        val fromServer = ByteChannel()
        val text = StringBuilder()
        var failure: Throwable? = null
        var ended = false
        bodyReadStartForTest = {
            beforeTheFault(text)
            throw IllegalStateException("the body read failed")
        }
        backgroundScope.startH1Pipeline(H1Connection(toServer, fromServer, null, null), 45.seconds, 30.seconds, handler = handler)
        backgroundScope.launch {
            toServer.writeStringUtf8("POST /up HTTP/1.1\r\nHost: s\r\nContent-Length: 5\r\n\r\nhello")
            toServer.flush()
            toServer.close() // the client's FIN ends the linger after the refusal
        }
        backgroundScope.launch {
            val buf = ByteArray(4096)
            try {
                while (true) {
                    val n = fromServer.readAvailable(buf, 0, buf.size)
                    if (n < 0) break
                    text.append(buf.decodeToString(0, n))
                }
            } catch (e: Throwable) {
                failure = e
            }
            ended = true
        }
        runCurrent()
        afterTheFault()
        runCurrent()
        advanceTimeBy(10.seconds) // past the linger after the refusal, well inside the idle and body deadlines
        runCurrent()
        assertTrue(ended, "the connection did not end: '$text'")
        return Seen(text.toString(), failure)
    }

    /** The handler wrote the head and part of a body, then waits: the response is cut with a failure, no 400 after it. */
    @Test fun negative_aMalformedBodyUnderAStartedResponseCutsItWithoutA400() =
        runTest {
            val partial = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial"
            val wrote = Job()
            val seen =
                // the fault comes once the partial response is on the client's side: it has started on the wire
                malformedUnder({ received ->
                    wrote.join()
                    while (received.length < partial.length) yield()
                }) { request ->
                    request.release()
                    output.writeStringUtf8(partial)
                    output.flush()
                    wrote.complete()
                    awaitCancellation()
                }
            assertEquals(partial, seen.text, "the client got something after the handler's partial response")
            assertFalse("400" in seen.text, "a 400 was appended to a started response")
            assertNotNull(seen.failure, "the cut response ended cleanly, as if whole")
        }

    /**
     * The window between the writer's move of a response's first bytes and their flush: the pipeline's decision comes while
     * the writer holds the handler's bytes. Before, the pipeline looked at the response's reader side (nothing queued: the
     * writer had moved it) and at the writer's first-byte mark (not set yet), wrote its 400 after the partial 2xx, and the
     * client read the 400 as the rest of that response. The pipeline now decides from the handler's own count and a claim
     * the writer makes before its first byte: the response is cut, no 400 follows it.
     */
    @Test fun negative_aMalformedBodyInTheWritersFirstByteWindowGetsNo400() =
        runTest {
            val partial = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial"
            val moved = Job()
            val release = Job()
            responseMovedForTest = {
                moved.complete()
                release.join() // the writer holds the moved bytes, not flushed yet
            }
            val seen =
                malformedUnder({ moved.join() }, afterTheFault = { release.complete() }) { request ->
                    request.release()
                    output.writeStringUtf8(partial)
                    output.flush()
                    awaitCancellation()
                }
            assertFalse("400" in seen.text, "a 400 followed the partial response: '${seen.text}'")
            assertTrue(partial.startsWith(seen.text), "the client got something else than a prefix of the response: '${seen.text}'")
            assertNotNull(seen.failure, "the cut response ended cleanly, as if whole")
        }

    /** The handler wrote nothing yet (it neither read the body nor answered): the 400 is the answer, then a clean end. */
    @Test fun negative_aMalformedBodyBeforeAnyResponseGets400() =
        runTest {
            val seen =
                malformedUnder({ }) { request ->
                    request.release()
                    awaitCancellation()
                }
            assertTrue(seen.text.startsWith("HTTP/1.1 400 "), "no 400 for the malformed body: '${seen.text}'")
            assertNull(seen.failure, "the 400 did not end cleanly")
        }
}
