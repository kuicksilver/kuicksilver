// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class, io.ktor.utils.io.InternalAPI::class)

package io.kuicksilver.ktor.server.h1

import io.ktor.http.cio.Request
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.close
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeStringUtf8
import kotlinx.coroutines.Job
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield
import kotlinx.io.IOException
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

    /**
     * Runs [handler] for a POST whose body read fails once [fault] (given what the client received) returns; null: the
     * [request] itself is what fails it.
     */
    private fun TestScope.malformedUnder(
        fault: (suspend (received: StringBuilder) -> Unit)?,
        afterTheFault: () -> Unit = {},
        request: String = "POST /up HTTP/1.1\r\nHost: s\r\nContent-Length: 5\r\n\r\nhello",
        handler: suspend H1RequestScope.(Request) -> Unit,
    ): Seen {
        val toServer = ByteChannel()
        val fromServer = ByteChannel()
        val text = StringBuilder()
        var failure: Throwable? = null
        var ended = false
        bodyReadStartForTest =
            fault?.let {
                {
                    it(text)
                    throw IllegalStateException("the body read failed")
                }
            }
        backgroundScope.startH1Pipeline(H1Connection(toServer, fromServer, null, null), 45.seconds, 30.seconds, handler = handler)
        backgroundScope.launch {
            toServer.writeStringUtf8(request)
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

    /**
     * The handler wrote and flushed its head while its response still waits behind an earlier pipelined one (the writer is
     * held on that one), and then its body fails: nothing of its response is on the wire yet, but its bytes are in the
     * response channel, so a 400 put after them would follow them out as the rest of that response. Only the count of what
     * the handler handed sees them; the response fails instead, before its first byte, and the connection ends after the
     * earlier response, whole.
     */
    @Test fun negative_aMalformedBodyUnderAQueuedResponseGetsNo400AfterItsBytes() =
        runTest {
            val first = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            val wrote = Job()
            val release = Job()
            var held = false
            responseMovedForTest = {
                if (!held) {
                    held = true
                    release.join() // the writer stays on the first response
                }
            }
            bodyReadStartForTest = {
                wrote.join()
                throw IllegalStateException("the body read failed")
            }
            val toServer = ByteChannel()
            val fromServer = ByteChannel()
            val text = StringBuilder()
            var ended = false
            backgroundScope.startH1Pipeline(H1Connection(toServer, fromServer, null, null), 45.seconds, 30.seconds) { request ->
                val path = request.uri.toString()
                request.release()
                if (path == "/first") {
                    output.writeStringUtf8(first)
                    output.flush()
                } else {
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhead")
                    output.flush()
                    wrote.complete()
                    awaitCancellation()
                }
            }
            backgroundScope.launch {
                toServer.writeStringUtf8(
                    "GET /first HTTP/1.1\r\nHost: s\r\n\r\nPOST /up HTTP/1.1\r\nHost: s\r\nContent-Length: 5\r\n\r\nhello",
                )
                toServer.flush()
                toServer.close()
            }
            backgroundScope.launch {
                val buf = ByteArray(4096)
                runCatching {
                    while (true) {
                        val n = fromServer.readAvailable(buf, 0, buf.size)
                        if (n < 0) break
                        text.append(buf.decodeToString(0, n))
                    }
                }
                ended = true
            }
            runCurrent()
            assertTrue(wrote.isCompleted, "the second handler did not write its head")
            release.complete()
            runCurrent()
            advanceTimeBy(10.seconds)
            runCurrent()
            assertTrue(ended, "the connection did not end: '$text'")
            assertFalse("400" in text, "a 400 followed the handler's bytes: '$text'")
            assertEquals(first, text.toString(), "the earlier response, whole, and nothing of the cut one")
        }

    /**
     * With `Expect: 100-continue` the engine sends `100 Continue` through the handler's output before the content comes
     * (RFC 9110 section 10.1.1). An interim response is not the handler's final one: when the content then proves malformed
     * and the handler wrote nothing else, the 400 still follows the 100 (RFC 9110 section 15.2), instead of a reset.
     */
    @Test fun negative_aMalformedBodyAfterA100ContinueStillGets400() =
        runTest {
            val seen =
                malformedUnder(
                    { },
                    request = "POST /up HTTP/1.1\r\nHost: s\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello",
                ) { request ->
                    request.release()
                    // as TcpListener does for the engine's handler
                    (output as CountedOutput).writeInterim("HTTP/1.1 100 Continue\r\n\r\n".encodeToByteArray())
                    continueSent?.complete()
                    awaitCancellation()
                }
            assertTrue(seen.text.startsWith("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 400 "), "no 400 after the 100: '${seen.text}'")
            assertNull(seen.failure, "the 400 did not end cleanly")
        }

    /** What the client gets of a chunked POST that breaks after its first chunk, whose [handler] sees that through its read. */
    private fun TestScope.brokenChunkUnder(handler: suspend H1RequestScope.(Request) -> Unit): Seen =
        malformedUnder(
            request = "POST /up HTTP/1.1\r\nHost: s\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nno size\r\n",
            fault = null,
            handler = handler,
        )

    /** Reads the request's body to the failure that ends it. */
    private suspend fun H1RequestScope.readToTheFault(): Throwable =
        assertNotNull(runCatching { input.readBuffer() }.exceptionOrNull(), "the body read as if whole")

    /**
     * RFC 9112 section 2.2: a server "SHOULD respond with a 400 (Bad Request) response and close the connection". The
     * handler learns of the broken body from its read, ahead of the pipeline's own turn, and may answer it (Ktor maps the
     * failure to a 400 of its own), give up, or do nothing. Whatever it does from then on, the client gets one whole answer,
     * the pipeline's 400, and a clean end; a handler's answer begun there was cut before it was whole, and nothing went out.
     */
    @Test fun negative_theAnswerToABrokenBodyIsThe400WhateverItsHandlerDoesAboutIt() =
        runTest {
            val own = "HTTP/1.1 422 Unprocessable Content\r\nContent-Length: 4\r\n\r\nmine"
            val handlers =
                mapOf<String, suspend H1RequestScope.(Throwable) -> Unit>(
                    "answers and stays at work" to {
                        output.writeStringUtf8(own)
                        output.flush()
                        awaitCancellation()
                    },
                    "answers and returns" to {
                        output.writeStringUtf8(own)
                        output.flushAndClose()
                    },
                    "answers without a flush" to { output.writeStringUtf8(own.dropLast(1)) },
                    "answers, whatever its writes throw" to {
                        repeat(3) { runCatching { output.writeStringUtf8(own) } }
                        runCatching { output.flush() }
                    },
                    "fails its answer" to { output.close(IOException("the application gave up")) },
                    "returns" to { },
                    "throws what it read" to { throw it },
                    "throws something else" to { error("the application failed") },
                    "waits first" to {
                        yield()
                        output.writeStringUtf8(own)
                        output.flushAndClose()
                    },
                    "never ends its wait" to { awaitCancellation() },
                )
            for ((what, reaction) in handlers) {
                val seen =
                    brokenChunkUnder { request ->
                        request.release()
                        reaction(readToTheFault())
                    }
                assertTrue(seen.text.startsWith("HTTP/1.1 400 "), "$what: no 400 but '${seen.text}'")
                assertEquals(1, seen.text.split("HTTP/1.1 ").size - 1, "$what: more than one answer: '${seen.text}'")
                assertNull(seen.failure, "$what: the 400 did not end cleanly")
            }
        }

    /** A response that was whole when the body broke is the answer, also when its handler ends only later. */
    @Test fun aResponseCompleteBeforeTheBodyBrokeStaysWhole() =
        runTest {
            val whole = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            for (flushed in listOf(true, false)) {
                val seen =
                    brokenChunkUnder { request ->
                        request.release()
                        output.writeBuffer.write(whole.encodeToByteArray())
                        if (flushed) output.flush()
                        readToTheFault()
                    }
                assertEquals(whole, seen.text, "flushed: $flushed")
                assertNull(seen.failure, "flushed: $flushed: the response did not end cleanly")
            }
        }

    /** One that was not whole, and went on after the body broke, is cut: neither a 400 nor the handler's end completes it. */
    @Test fun negative_aResponseBegunBeforeTheBodyBrokeIsCutWhereItStood() =
        runTest {
            val begun = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nbegun"
            for (end in listOf<suspend H1RequestScope.() -> Unit>(
                { runCatching { output.writeStringUtf8(" and ended") } },
                { output.writeBuffer.write(" and ended".encodeToByteArray()) },
                { awaitCancellation() },
            )) {
                val seen =
                    brokenChunkUnder { request ->
                        request.release()
                        output.writeStringUtf8(begun)
                        output.flush()
                        readToTheFault()
                        end()
                    }
                assertTrue(begun.startsWith(seen.text), "the client got something else than a prefix of the response: '${seen.text}'")
                // a response that the connection's close delimits: only a failure says that it is not whole
                if (seen.text.isNotEmpty()) assertNotNull(seen.failure, "the cut response ended cleanly, as if whole")
            }
        }

    /**
     * A handler that fails its begun response over the failure of its read, and returns, has said that the response is not
     * whole: it is cut, as if the body had not broken. With the close as its only end (RFC 9112 section 6.3 item 8) a clean end
     * would pass it for complete (section 8), and a declared length would be left short.
     */
    @Test fun negative_aBegunResponseItsHandlerFailsIsCutWhenTheHandlerReturns() =
        runTest {
            val toTheClose = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
            val declared = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"
            val cases =
                listOf<Triple<String, String, suspend H1RequestScope.(DeclaredLengthOutput, Throwable) -> Unit>>(
                    Triple("closes it with a cause", toTheClose) { _, read -> output.close(read) },
                    Triple("cancels it", toTheClose) { _, _ -> output.cancel(IOException("the application gave up")) },
                    Triple("cancels it, then ends it", toTheClose) { _, read ->
                        output.cancel(read)
                        output.flushAndClose()
                    },
                    Triple("ends it short of its length", declared) { content, _ -> runCatching { content.flushAndClose() } },
                    Triple("closes its content with a cause", declared) { content, read -> content.close(read) },
                    Triple("writes past its length", declared) { content, _ ->
                        runCatching {
                            content.writeStringUtf8("x".repeat(100))
                            content.flush()
                        }
                    },
                )
            for ((what, head, reaction) in cases) {
                val received = Job()
                val seen =
                    malformedUnder(
                        // the fault comes once the client has what was begun
                        fault = { text ->
                            while (text.length < head.length + 5) yield()
                            received.complete()
                        },
                    ) { request ->
                        request.release()
                        output.writeStringUtf8(head)
                        val content = DeclaredLengthOutput(output, 100)
                        content.writeStringUtf8("begun")
                        content.flush()
                        reaction(content, readToTheFault())
                    }
                assertTrue(received.isCompleted, "$what: the response did not begin: '${seen.text}'")
                assertEquals(head + "begun", seen.text, what)
                assertNotNull(seen.failure, "$what: the cut response ended cleanly, as if whole")
            }
        }

    /** What a handler does to a response it has ended changes nothing: one ended before or after the body broke is whole. */
    @Test fun aResponseItsHandlerEndedStaysWholeWhateverFollows() =
        runTest {
            val whole = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            for (endedFirst in listOf(true, false)) {
                val seen =
                    brokenChunkUnder { request ->
                        request.release()
                        output.writeStringUtf8(whole)
                        output.flush()
                        if (endedFirst) output.flushAndClose()
                        readToTheFault()
                        if (!endedFirst) output.flushAndClose()
                        output.cancel(IOException("a cleanup after the end"))
                    }
                assertEquals(whole, seen.text, "ended first: $endedFirst")
                assertNull(seen.failure, "ended first: $endedFirst: the response did not end cleanly")
            }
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
