// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.ktor.server.h1

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.copyTo
import io.ktor.utils.io.discard
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readByte
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.server.failureIsNoEnd
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * A request body its handler does not read to the end: left alone, or given up (`receiveStream().use { }`, a cancelled
 * `receiveChannel()`, a timed-out copy). Giving a body up says nothing about the client: the connection goes on after a
 * rest of at most [MAX_UNREAD_BODY_BYTES], and otherwise the response says `Connection: close` and the close is staged
 * (RFC 9112 section 9.6). What the response said is what happens. In-memory channels, virtual time.
 */
class H1PipelineUnreadBodyTest {
    private val outcomes = mutableListOf<String>()

    /** `target close=<what the response said>`, in the order of the responses. */
    private val answered = mutableListOf<String>()
    private var failure: Throwable? = null

    init {
        bodyOutcomeForTest = { outcomes += it }
    }

    @AfterTest fun hooks() {
        bodyOutcomeForTest = null
    }

    private class Conn(
        val toServer: ByteChannel,
        val fromServer: ByteChannel,
        val job: Job,
    ) {
        suspend fun send(text: String) {
            toServer.writeStringUtf8(text)
            toServer.flush()
        }
    }

    /** A pipeline whose handler runs [onBody] for a request with a body, then answers as the engine does. */
    private fun TestScope.pipeline(
        afterwards: suspend H1RequestScope.() -> Unit = {},
        onBody: suspend H1RequestScope.() -> Unit,
    ): Conn {
        val toServer = ByteChannel()
        val fromServer = ByteChannel()
        val connection = H1Connection(toServer, fromServer, null, null)
        val job =
            backgroundScope.startH1Pipeline(connection, 45.seconds, 30.seconds) { request ->
                val target = request.uri.toString()
                request.release()
                try {
                    // as the engine: on a dispatcher of the application's (the pipeline's own has no virtual time)
                    withContext(StandardTestDispatcher(testScheduler)) {
                        if (target != "/next") onBody()
                        respond(target)
                        if (target != "/next") afterwards()
                    }
                } catch (e: Throwable) {
                    failure = e
                    throw e
                }
            }
        backgroundScope.launch { runCatching { fromServer.discard() } } // a client that reads its responses
        runCurrent()
        return Conn(toServer, fromServer, job)
    }

    private suspend fun H1RequestScope.respond(target: String) {
        val close = closing()
        answered += "$target close=$close"
        output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n" + (if (close) "Connection: close\r\n" else "") + "\r\n")
        endsConnection?.complete(close)
        output.flushAndClose()
    }

    private fun post(length: Int) = "POST /up HTTP/1.1\r\nHost: s\r\nContent-Length: $length\r\n\r\n"

    private val chunkedPost = "POST /up HTTP/1.1\r\nHost: s\r\nTransfer-Encoding: chunked\r\n\r\n"

    private val next = "GET /next HTTP/1.1\r\nHost: s\r\n\r\n"

    /** The ways a handler gives a body up: with a failure, with none, and through the channel the engine hands Ktor. */
    private val waysToGiveUp: List<suspend H1RequestScope.() -> Unit> =
        listOf(
            { input.cancel(IOException("done")) },
            { input.cancel(null) },
            { input.failureIsNoEnd().cancel() },
            { input.failureIsNoEnd().cancel(CancellationException("done")) },
        )

    /** A small rest behind a body given up is read and dropped, before the response or after it: the next request is served. */
    @Test fun negative_aBodyGivenUpKeepsTheConnection() =
        runTest {
            for (giveUp in waysToGiveUp) {
                for (restFirst in listOf(true, false)) {
                    answered.clear()
                    outcomes.clear()
                    val go = CompletableDeferred<Unit>()
                    val c =
                        pipeline {
                            input.readByte()
                            giveUp()
                            go.await()
                        }
                    c.send(post(10) + "abcd")
                    runCurrent()
                    if (!restFirst) go.complete(Unit)
                    runCurrent()
                    c.send("efghij$next")
                    runCurrent()
                    go.complete(Unit)
                    runCurrent()
                    assertEquals(listOf("/up close=false", "/next close=false"), answered, "restFirst=$restFirst: $failure")
                    assertEquals(listOf("Complete"), outcomes)
                    assertTrue(c.job.isActive)
                    c.job.cancel()
                }
            }
        }

    /** The same for a chunked body that ends before the handler answers: its end is found, and the connection goes on. */
    @Test fun negative_aChunkedBodyGivenUpAndCompleteKeepsTheConnection() =
        runTest {
            val go = CompletableDeferred<Unit>()
            val c =
                pipeline {
                    input.cancel(IOException("done"))
                    go.await()
                }
            c.send(chunkedPost + "4\r\nabcd\r\n")
            runCurrent()
            c.send("3\r\nefg\r\n0\r\n\r\n$next")
            runCurrent()
            go.complete(Unit)
            runCurrent()
            assertEquals(listOf("/up close=false", "/next close=false"), answered)
            assertEquals(listOf("Complete"), outcomes)
        }

    /**
     * A large body given up: the response says `Connection: close`, and the client, still sending, is read for a while
     * after it, so the response is not lost to a reset. No more than the cap is read before the handler answers.
     */
    @Test fun negative_aLargeBodyGivenUpIsAnnouncedAndStaged() =
        runTest {
            for (head in listOf(post(64 * MIB), chunkedPost + "${(64 * MIB).toString(16)}\r\n")) {
                answered.clear()
                outcomes.clear()
                val go = CompletableDeferred<Unit>()
                val c =
                    pipeline {
                        input.cancel(IOException("done"))
                        go.await()
                    }
                var sent = 0
                backgroundScope.launch {
                    c.send(head)
                    // part of the body only: in virtual time a client that never pauses would leave the server no pause either
                    repeat(128) {
                        c.send("x".repeat(64 * 1024))
                        sent += 64 * 1024
                    }
                }
                runCurrent()
                assertTrue(sent < 4 * MIB, "$sent bytes of a body nobody wants were read before the answer")
                assertEquals(emptyList(), answered)
                go.complete(Unit)
                runCurrent()
                assertEquals(listOf("/up close=true"), answered, "$failure")
                assertEquals(listOf("Abandoned"), outcomes)
                assertEquals(8 * MIB, sent, "what the client still sends is not read after the answer")
                assertTrue(c.job.isActive, "closed without a stage")
                advanceTimeBy(2.seconds + 1.milliseconds)
                assertTrue(c.job.isCompleted, "the connection is still open after the linger")
                assertNull(failure)
            }
        }

    /**
     * A handler that gives a large body up and answers later than the send-stall deadline (5 minutes): the close is staged
     * from its answer on, not from the moment it gave the body up, so what the client still sends is read then.
     */
    @Test fun negative_aLateAnswerBehindABodyGivenUpIsStagedToo() =
        runTest {
            val c =
                pipeline {
                    input.cancel(IOException("done"))
                    delay(6.minutes)
                }
            c.send(post(64 * MIB))
            val more = backgroundScope.launch { repeat(128) { c.send("x".repeat(64 * 1024)) } }
            advanceTimeBy(6.minutes - 1.milliseconds)
            assertEquals(listOf("Abandoned"), outcomes)
            assertEquals(emptyList(), answered)
            assertFalse(more.isCompleted, "the client's bytes are read before the answer")
            advanceTimeBy(2.milliseconds)
            assertEquals(listOf("/up close=true"), answered, "$failure")
            assertTrue(more.isCompleted, "what the client still sends is not read after the answer")
            assertTrue(c.job.isActive, "closed without a stage")
            advanceTimeBy(2.seconds)
            assertTrue(c.job.isCompleted, "the connection is still open after the linger")
        }

    /**
     * A connection whose input ends with a cancellation, not its reader's own, inside a body is a client that is gone: the
     * handler is cancelled with that cause, and the pipeline ends in order, not cancelled itself.
     */
    @Test fun negative_anInputCancelledInsideABodyIsAClientThatIsGone() =
        runTest {
            val c = pipeline { awaitCancellation() }
            c.send(post(10) + "abcd")
            runCurrent()
            c.toServer.cancel(CancellationException("the selector closed"))
            runCurrent()
            assertTrue(outcomes.single().startsWith("ClientGone"), "$outcomes")
            assertTrue(failure is CancellationException && "the client is gone" in "${failure?.message}", "$failure")
            assertTrue(c.job.isCompleted)
            assertFalse(c.job.isCancelled, "the client's end cancelled the pipeline")
        }

    /** A copy that times out inside ktor gives the body up with a cancellation: the handler still answers. */
    @Test fun negative_aTimedOutCopyOfTheBodyLeavesTheHandlerItsAnswer() =
        runTest {
            val c =
                pipeline {
                    val copied = withTimeoutOrNull(1.seconds) { input.failureIsNoEnd().copyTo(ByteChannel(autoFlush = true)) }
                    assertNull(copied)
                    delay(1.seconds)
                }
            c.send(post(20) + "0123456789")
            advanceTimeBy(1500.milliseconds)
            c.send("0123456789$next")
            advanceTimeBy(1.seconds)
            assertEquals(listOf("/up close=false", "/next close=false"), answered, "$failure")
            assertNull(c.fromServer.closedCause)
            assertTrue(c.job.isActive)
        }

    /** The same while the reader waits for room in the handler's channel (more than it holds has arrived). */
    @Test fun negative_aCopyTimedOutUnderAFullChannelLeavesTheHandlerItsAnswer() =
        runTest {
            val c =
                pipeline {
                    withTimeoutOrNull(1.seconds) { delay(2.seconds) }
                    input.failureIsNoEnd().cancel(CancellationException("timed out"))
                    delay(1.seconds)
                }
            backgroundScope.launch {
                c.send(post(64 * MIB))
                repeat(128) { c.send("x".repeat(64 * 1024)) }
            }
            advanceTimeBy(2.seconds + 1.milliseconds)
            assertEquals(listOf("/up close=true"), answered, "$failure")
            advanceTimeBy(3.seconds)
            assertNull(c.fromServer.closedCause)
            assertTrue(c.job.isCompleted)
        }

    /** A client that ends inside a body its handler gave up is gone, as with any other body cut short. */
    @Test fun negative_aClientThatEndsInsideABodyGivenUpIsGone() =
        runTest {
            val c =
                pipeline {
                    input.cancel(IOException("done"))
                    delay(1.seconds)
                }
            c.send(post(10) + "abcd")
            runCurrent()
            c.toServer.flushAndClose()
            runCurrent()
            assertTrue(outcomes.single().startsWith("ClientGone"), "$outcomes")
            assertTrue(failure is CancellationException, "$failure")
            assertTrue(c.job.isCompleted)
        }

    /** Broken chunked grammar behind a body given up is still refused: where the next request starts is unknown. */
    @Test fun negative_aMalformedBodyGivenUpEndsTheConnection() =
        runTest {
            val c =
                pipeline {
                    input.cancel(IOException("done"))
                    delay(1.seconds)
                }
            c.send(chunkedPost + "4\r\nabcd\r\n")
            runCurrent()
            c.send("zz\r\n$next")
            runCurrent()
            assertEquals(listOf("Malformed"), outcomes)
            assertEquals(emptyList(), answered)
            advanceTimeBy(3.seconds)
            assertTrue(c.job.isCompleted)
        }

    /** A stop of the server while a given-up body is read and dropped ends the pipeline. */
    @Test fun theStopEndsABodyGivenUp() =
        runTest {
            val c =
                pipeline {
                    input.cancel(IOException("done"))
                    delay(10.seconds)
                }
            c.send(post(10) + "abcd")
            runCurrent()
            c.job.cancel()
            runCurrent()
            assertTrue(c.job.isCompleted)
            assertTrue(failure is CancellationException)
        }

    /**
     * One measure at the head and at the drain: what is still to come. 400,000 bytes that arrived unread cost nothing to
     * drop; the 200,000 still to come are under the cap, so the head promises a kept connection, and it is kept.
     */
    @Test fun negative_aKeptConnectionIsKeptWhateverArrivedUnread() =
        runTest {
            val go = CompletableDeferred<Unit>()
            val c = pipeline { go.await() }
            c.send(post(600_000) + "x".repeat(400_000))
            runCurrent()
            go.complete(Unit)
            runCurrent()
            assertEquals(listOf("/up close=false"), answered)
            c.send("x".repeat(200_000) + next)
            runCurrent()
            assertEquals(listOf("/up close=false", "/next close=false"), answered)
            assertEquals(listOf("Complete"), outcomes)
        }

    /** The bounds of the cap: that many bytes still to come keep the connection, one more ends it, and the head says so. */
    @Test fun theCapIsOnTheBytesStillToCome() =
        runTest {
            for ((rest, kept) in listOf(MAX_UNREAD_BODY_BYTES.toInt() to true, MAX_UNREAD_BODY_BYTES.toInt() + 1 to false)) {
                for (arrived in listOf(0, 1000, 500_000)) {
                    for (giveUp in listOf(false, true)) {
                        answered.clear()
                        val go = CompletableDeferred<Unit>()
                        val c =
                            pipeline {
                                go.await()
                                if (giveUp) input.cancel(IOException("done"))
                            }
                        c.send(post(arrived + rest) + "x".repeat(arrived))
                        runCurrent()
                        go.complete(Unit)
                        runCurrent()
                        val case = "rest=$rest arrived=$arrived giveUp=$giveUp"
                        assertEquals(listOf("/up close=${!kept}"), answered, case)
                        c.send("x".repeat(rest) + next)
                        runCurrent()
                        assertEquals(kept, "/next close=false" in answered, case)
                        c.job.cancel()
                        runCurrent()
                    }
                }
            }
        }

    /**
     * A body given up that shrinks under the cap while the handler still works: once the response promised to keep the
     * connection, the rest is read to its end, whatever was dropped before the response.
     */
    @Test fun aPromiseMadeAfterPartOfTheBodyWasDroppedIsKept() =
        runTest {
            val go = CompletableDeferred<Unit>()
            val c =
                pipeline {
                    input.cancel(IOException("done"))
                    go.await()
                }
            c.send(post(400_000) + "x".repeat(200_000))
            runCurrent()
            go.complete(Unit)
            runCurrent()
            assertEquals(listOf("/up close=false"), answered)
            c.send("x".repeat(200_000) + next)
            runCurrent()
            assertEquals(listOf("/up close=false", "/next close=false"), answered)
        }

    /** A handler that gives the body up after its response: what the response said still holds. */
    @Test fun negative_aBodyGivenUpAfterTheResponseKeepsItsPromise() =
        runTest {
            for ((rest, kept) in listOf(6 to true, 64 * MIB to false)) {
                answered.clear()
                outcomes.clear()
                val go = CompletableDeferred<Unit>()
                val c =
                    pipeline(afterwards = {
                        input.cancel(IOException("done"))
                        go.await()
                    }) { input.readByte() }
                c.send(post(4 + rest) + "abcd")
                runCurrent()
                assertEquals(listOf("/up close=${!kept}"), answered)
                val more = backgroundScope.launch { c.send("x".repeat(minOf(rest, MIB)) + next) }
                runCurrent()
                go.complete(Unit)
                runCurrent()
                assertEquals(kept, "/next close=false" in answered, "rest=$rest $outcomes")
                assertEquals(listOf(if (kept) "Complete" else "Abandoned"), outcomes)
                assertTrue(more.isCompleted, "the rest is read, also before a close")
                assertTrue(c.job.isActive)
                c.job.cancel()
            }
        }

    /**
     * Something the handler left behind (a copy in a scope of the application's) that still has the body when the handler has
     * ended: whether it lets go of it, with a cancellation or a failure, or reads on, the small rest is read and dropped and
     * the next request is served.
     */
    @Test fun negative_whatOutlivesTheHandlerDoesNotHoldTheRestOfItsBody() =
        runTest {
            val leftBehind =
                listOf<suspend (ByteReadChannel) -> Unit>(
                    {
                        delay(1.seconds)
                        it.cancel(CancellationException("late"))
                    },
                    {
                        delay(1.seconds)
                        it.cancel(IOException("late"))
                    },
                    {
                        delay(1.seconds)
                        it.readBuffer()
                    },
                    { it.readBuffer() },
                    { withTimeout(1.seconds) { it.copyTo(ByteChannel(autoFlush = true)) } },
                )
            for ((i, work) in leftBehind.withIndex()) {
                answered.clear()
                outcomes.clear()
                val c =
                    pipeline {
                        val body = input
                        backgroundScope.launch { runCatching { work(body) } }
                    }
                c.send(post(10) + "ab")
                advanceTimeBy(2.seconds)
                c.send("cdefghij$next")
                runCurrent()
                assertEquals(listOf("/up close=false", "/next close=false"), answered, "case $i: $failure ${c.job}")
                assertEquals(listOf("Complete"), outcomes, "case $i")
                assertTrue(c.job.isActive, "case $i")
                c.job.cancel()
                runCurrent()
            }
        }

    private companion object {
        const val MIB = 1024 * 1024
    }
}
