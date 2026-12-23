// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.ktor.server.h1

import io.ktor.http.cio.Request
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.availableForRead
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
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
import kotlinx.io.IOException
import kotlinx.io.readString
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * A handler that goes on working after its response ended in full. The connection's end concerns responses: it stops the
 * handlers whose responses nobody will get, never one that has given its whole response (HTTP/2 and HTTP/3 leave such a
 * handler alone too), and a connection with a running handler is not idle. Whatever ends the connection, every response
 * the pipeline queued is ended with it, one whose handler has not started yet included. In-memory channels, virtual time.
 */
class H1PipelineHandlerAfterResponseTest {
    private val idle = 45.seconds

    @AfterTest fun hooks() {
        pipelineResponseTakenForTest = null
        lastBytesFlushedForTest = null
    }

    private class Conn(
        val toServer: ByteChannel,
        val fromServer: ByteChannel,
        val job: Job,
        val served: Job,
    ) {
        suspend fun send(text: String) {
            toServer.writeStringUtf8(text)
            toServer.flush()
        }
    }

    /** What became of a handler, by its request's target. */
    private val finished = mutableListOf<String>()
    private val cancelled = mutableMapOf<String, CancellationException>()

    private fun TestScope.pipeline(
        headerTimeout: kotlin.time.Duration = 24.hours,
        handler: suspend H1RequestScope.(String) -> Unit,
    ): Conn {
        val toServer = ByteChannel()
        val fromServer = ByteChannel()
        val tracked: suspend H1RequestScope.(Request) -> Unit = { request ->
            val target = request.uri.toString()
            request.release()
            try {
                // as the engine: on a dispatcher of the application's (the pipeline's own is unconfined, without virtual time)
                withContext(StandardTestDispatcher(testScheduler)) { handler(target) }
                finished += target
            } catch (e: CancellationException) {
                cancelled[target] = e
                throw e
            }
        }
        val connection = H1Connection(toServer, fromServer, null, null)
        val job = backgroundScope.startH1Pipeline(connection, idle, headerTimeout, handler = tracked)
        runCurrent()
        return Conn(toServer, fromServer, job, connection.served)
    }

    /** The whole response, ended as the engine's response ends it. */
    private suspend fun H1RequestScope.respondInFull(body: String = "ok") {
        output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n\r\n$body")
        endsConnection?.complete(false)
        output.flushAndClose()
    }

    private val post = "POST /post HTTP/1.1\r\nHost: s\r\nContent-Length: 0\r\n\r\n"

    /**
     * An unsafe request waits for the safe handler before it, its response queued already, when the client is gone: the
     * queued response ends with the connection, so the pipeline ends as soon as the running handler does.
     */
    @Test fun negative_aQueuedResponseWithoutAHandlerEndsWithTheConnection() =
        runTest {
            val c =
                pipeline { target ->
                    respondInFull()
                    if (target == "/get") delay(1.minutes)
                }
            c.send("GET /get HTTP/1.1\r\nHost: s\r\n\r\n$post")
            runCurrent()
            c.toServer.cancel(IOException("reset"))
            advanceTimeBy(1.minutes + 1.milliseconds)
            assertTrue(c.job.isCompleted, "the connection is held by a response that has no handler")
            assertEquals(listOf("/get"), finished, "the queued request is not processed")
        }

    /** The same when the server's stop cancels the pipeline while the request waits. */
    @Test fun aQueuedResponseWithoutAHandlerEndsWithTheStop() =
        runTest {
            val c =
                pipeline {
                    respondInFull()
                    awaitCancellation()
                }
            c.send("GET /get HTTP/1.1\r\nHost: s\r\n\r\n$post")
            runCurrent()
            c.job.cancel()
            runCurrent()
            assertTrue(c.job.isCompleted)
            assertEquals(setOf("/get"), cancelled.keys)
        }

    /** A handler that works on for longer than the idle timeout: the connection is not idle, and the handler ends its work. */
    @Test fun negative_aConnectionWithARunningHandlerIsNotIdle() =
        runTest {
            val c =
                pipeline {
                    respondInFull()
                    delay(60.seconds)
                }
            c.send(post)
            advanceTimeBy(60.seconds + 1.milliseconds)
            assertEquals(listOf("/post"), finished, "cancelled: $cancelled")
            assertTrue(c.job.isActive, "the connection is kept: it is idle only from now on")
        }

    /** The idle timeout counts from the end of the last handler, in full, and then ends the connection. */
    @Test fun negative_theIdleTimeoutCountsFromTheEndOfTheHandler() =
        runTest {
            val c =
                pipeline {
                    respondInFull()
                    delay(44.seconds)
                }
            c.send(post)
            advanceTimeBy(44.seconds + idle - 1.milliseconds)
            assertTrue(c.job.isActive, "closed before the idle timeout ran out")
            advanceTimeBy(2.milliseconds)
            assertTrue(c.job.isCompleted, "an idle connection is still open")
        }

    /** A handler that ended with its response leaves the timeout where it was: it counts from the response. */
    @Test fun theIdleTimeoutCountsFromTheResponse() =
        runTest {
            val c = pipeline { respondInFull() }
            c.send(post)
            advanceTimeBy(idle - 1.milliseconds)
            assertTrue(c.job.isActive)
            advanceTimeBy(2.milliseconds)
            assertTrue(c.job.isCompleted)
        }

    /** A response the writer took is written, however late: the idle timeout is on the wait for one, not on what follows. */
    @Test fun negative_aResponseTakenAsTheIdleTimeoutFiresIsWritten() =
        runTest {
            val fired = CompletableDeferred<Unit>()
            pipelineResponseTakenForTest = {
                pipelineResponseTakenForTest = null
                fired.await()
            }
            val c = pipeline { respondInFull() }
            advanceTimeBy(idle - 1.milliseconds)
            c.send(post)
            advanceTimeBy(idle)
            fired.complete(Unit)
            runCurrent()
            assertTrue(c.fromServer.availableForRead > 0, "the response taken off the queue was dropped")
            assertTrue(c.job.isActive)
        }

    /** An upload whose handler answered at its start and reads on: moving bytes are read to the end, however long they take. */
    @Test fun anUploadAnsweredEarlyIsReadInFull() =
        runTest {
            var body: String? = null
            val c =
                pipeline {
                    respondInFull()
                    body = input.readBuffer().readString()
                }
            c.send("POST /up HTTP/1.1\r\nHost: s\r\nContent-Length: 10\r\n\r\n")
            repeat(10) {
                advanceTimeBy(30.seconds)
                c.send("$it")
            }
            runCurrent()
            assertEquals("0123456789", body, "cancelled: $cancelled")
        }

    /** The client reads the response and resets: the handler that gave it runs to its end, after a POST as after a GET. */
    @Test fun negative_aHandlerThatAnsweredRunsOnWhenTheClientIsGone() =
        runTest {
            for (request in listOf(post, "GET /get HTTP/1.1\r\nHost: s\r\n\r\n")) {
                finished.clear()
                val c =
                    pipeline {
                        respondInFull()
                        delay(1.minutes)
                    }
                c.send(request)
                runCurrent()
                assertTrue(c.fromServer.availableForRead > 0, "the response is out")
                c.toServer.cancel(IOException("reset"))
                runCurrent()
                assertTrue(c.served.isCompleted, "the socket can close while the handler works on")
                assertTrue(c.job.isActive)
                advanceTimeBy(1.minutes + 1.milliseconds)
                assertEquals(1, finished.size, "$request: cancelled: $cancelled")
                assertTrue(c.job.isCompleted, "the connection ends with its last handler")
            }
        }

    private suspend fun H1RequestScope.head(framing: String) {
        output.writeStringUtf8("HTTP/1.1 200 OK\r\n$framing\r\n\r\n")
        output.flush()
        endsConnection?.complete(false)
    }

    /** The ways a response tells its end, each with what the client reads last. */
    private val endings: Map<String, suspend H1RequestScope.() -> Unit> =
        mapOf(
            "ended channel" to { respondInFull() },
            "declared length" to {
                head("Content-Length: 2")
                val content = DeclaredLengthOutput(output, 2)
                content.writeStringUtf8("ok")
                content.flush()
                content.flushAndClose()
            },
            "last chunk" to {
                head("Transfer-Encoding: chunked")
                val encoder = encodeChunkedResponse(output)
                encoder.channel.writeStringUtf8("ok")
                encoder.channel.flushAndClose()
                encoder.job.join()
                output.flushAndClose()
            },
        )

    /** The client has the last bytes and leaves before the response's channel is ended: the handler runs on. */
    @Test fun negative_aClientThatLeavesWithTheLastBytesCancelsNoHandler() =
        runTest {
            for ((ending, respond) in endings) {
                finished.clear()
                val ended = CompletableDeferred<Unit>()
                lastBytesFlushedForTest = { ended.await() }
                val c =
                    pipeline {
                        respond()
                        delay(1.minutes)
                    }
                c.send(post)
                runCurrent()
                val response = c.fromServer.readAvailableText()
                assertTrue(response.endsWith(if (ending == "last chunk") "0\r\n\r\n" else "ok"), "$ending: $response")
                c.toServer.cancel(IOException("reset"))
                runCurrent()
                assertEquals(emptyMap(), cancelled, ending)
                ended.complete(Unit)
                runCurrent()
                assertTrue(c.served.isCompleted, "$ending: the socket can close while the handler works on")
                advanceTimeBy(1.minutes + 1.milliseconds)
                assertEquals(listOf("/post"), finished, ending)
                assertTrue(c.job.isCompleted, ending)
            }
        }

    /**
     * The response ends with the last byte of its declared length, not with what its writer does next: the connection goes on
     * to the next response, and a client that leaves neither cancels the writer nor waits for it.
     */
    @Test fun negative_aWriterThatWorksOnAfterTheDeclaredLengthHasAnswered() =
        runTest {
            val c =
                pipeline { target ->
                    head("Content-Length: 2")
                    val content = DeclaredLengthOutput(output, 2)
                    content.writeStringUtf8("ok")
                    content.flush()
                    if (target == "/works") delay(1.minutes)
                    content.flushAndClose()
                }
            c.send("GET /works HTTP/1.1\r\nHost: s\r\n\r\nGET /next HTTP/1.1\r\nHost: s\r\n\r\n")
            runCurrent()
            assertEquals(2, Regex("200 OK").findAll(c.fromServer.readAvailableText()).count(), "the next response waits for the writer")
            c.toServer.cancel(IOException("reset"))
            runCurrent()
            assertTrue(c.served.isCompleted, "the socket waits for the writer")
            advanceTimeBy(1.minutes + 1.milliseconds)
            assertEquals(listOf("/next", "/works"), finished, "cancelled: $cancelled")
        }

    /**
     * The last bytes were given, but the connection's writer still waits for room: the flush ends with the response, at once
     * when the client is gone both ways, else at the send stall, and holds neither its handler nor the connection longer.
     */
    @Test fun negative_aLastFlushThatWaitsEndsWithTheClient() =
        runTest {
            val half = "x".repeat(4 * 1024 * 1024) // the writer takes the first half and waits; the second waits for the writer
            val waiting: Map<String, suspend H1RequestScope.() -> Unit> =
                mapOf(
                    "declared length" to {
                        head("Content-Length: ${2 * half.length}")
                        val content = DeclaredLengthOutput(output, 2L * half.length)
                        repeat(2) {
                            content.writeStringUtf8(half)
                            content.flush()
                        }
                        content.flushAndClose()
                    },
                    "last chunk" to {
                        head("Transfer-Encoding: chunked")
                        val encoder = encodeChunkedResponse(output)
                        repeat(2) {
                            encoder.channel.writeStringUtf8(half)
                            encoder.channel.flush()
                        }
                        encoder.channel.flushAndClose()
                        encoder.job.join()
                        output.flushAndClose()
                    },
                )
            for (client in listOf("reset", "input lost", "stalled")) {
                for ((ending, respond) in waiting) {
                    val case = "$ending, $client"
                    val over = CompletableDeferred<Unit>()
                    val c =
                        pipeline {
                            try {
                                respond()
                            } finally {
                                over.complete(Unit)
                            }
                        }
                    c.send(post)
                    runCurrent()
                    assertFalse(over.isCompleted, "$case: the response does not wait for its client")
                    if (client != "stalled") c.toServer.cancel(IOException(client))
                    if (client == "reset") c.fromServer.cancel(IOException(client)) else advanceTimeBy(5.minutes + 1.milliseconds)
                    runCurrent()
                    assertTrue(over.isCompleted, "$case: the last flush holds its handler")
                    assertTrue(c.served.isCompleted, "$case: the connection is held")
                    assertTrue(c.job.isCompleted, "$case: the pipeline is held")
                }
            }
        }

    /**
     * Chunked content that failed has no last chunk, whether the encoder waits for more content or for room in the response
     * then: the response is cut, no other follows it, and its handler, which has not answered, is cancelled when the client is
     * gone.
     */
    @Test fun negative_aHandlerWhoseContentFailedHasNotAnswered() =
        runTest {
            for ((waitsFor, content) in mapOf("content" to "ok", "room" to "x".repeat(8 * 1024 * 1024))) {
                cancelled.clear()
                val breaks = CompletableDeferred<Unit>()
                val c =
                    pipeline { target ->
                        if (target == "/next") return@pipeline respondInFull("next")
                        head("Transfer-Encoding: chunked")
                        val encoder = encodeChunkedResponse(output)
                        encoder.channel.writeStringUtf8(content)
                        encoder.channel.flush()
                        breaks.await()
                        encoder.channel.cancel(IOException("the source broke"))
                        encoder.job.join()
                        awaitCancellation()
                    }
                c.send("GET /cut HTTP/1.1\r\nHost: s\r\n\r\nGET /next HTTP/1.1\r\nHost: s\r\n\r\n")
                runCurrent()
                breaks.complete(Unit)
                runCurrent()
                // the client reads on only now; the connection's end is a failure, so what it did not read by then is lost to it
                val response = StringBuilder()
                while (c.fromServer.closedCause == null && c.fromServer.availableForRead > 0) {
                    response.append(c.fromServer.readAvailableText())
                    runCurrent()
                }
                assertNotNull(c.fromServer.closedCause, "$waitsFor: the cut response did not end the connection with a failure")
                assertFalse(response.endsWith("0\r\n\r\n"), "$waitsFor: the cut response has a last chunk")
                assertFalse("next" in response, "$waitsFor: a response follows the cut one")
                c.toServer.cancel(IOException("reset"))
                runCurrent()
                assertEquals(setOf("/cut"), cancelled.keys, waitsFor)
                assertTrue(c.job.isCompleted, waitsFor)
            }
        }

    /** The body breaks between a response's last bytes and the end of its channel: the response stays whole, the handler runs on. */
    @Test fun negative_aBodyThatBreaksAfterTheLastBytesLeavesTheResponseWhole() =
        runTest {
            for ((ending, respond) in endings) {
                finished.clear()
                val ended = CompletableDeferred<Unit>()
                lastBytesFlushedForTest = { ended.await() }
                val c =
                    pipeline {
                        respond()
                        delay(1.minutes)
                    }
                c.send("POST /up HTTP/1.1\r\nHost: s\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n")
                runCurrent()
                c.send("zz\r\n")
                runCurrent()
                ended.complete(Unit)
                advanceTimeBy(1.minutes + 1.milliseconds)
                val response = c.fromServer.readBuffer().readString()
                assertTrue(response.endsWith(if (ending == "last chunk") "0\r\n\r\n" else "ok"), "$ending: $response")
                assertFalse("400" in response, "$ending: $response")
                assertNull(c.fromServer.closedCause, "$ending: the response was cut")
                assertEquals(emptyMap(), cancelled, ending)
                assertEquals(listOf("/up"), finished, ending)
            }
        }

    /** What has arrived by now. */
    private suspend fun ByteChannel.readAvailableText(): String {
        val b = ByteArray(availableForRead)
        var n = 0
        while (n < b.size) n += readAvailable(b, n, b.size - n)
        return b.decodeToString()
    }

    /**
     * The rest of a body breaks the chunked grammar after its handler has answered in full: there is no 400 left to write
     * and no response to cut, so the response goes out as it is, the connection ends after it, and the handler runs on. One
     * that still reads the body gets the failure from its read.
     */
    @Test fun negative_aHandlerThatAnsweredRunsOnWhenItsBodyIsMalformed() =
        runTest {
            for (reads in listOf(false, true)) {
                for (queued in listOf(false, true)) {
                    finished.clear()
                    val case = "reads=$reads queued=$queued"
                    val first = CompletableDeferred<Unit>()
                    var read: Throwable? = null
                    val c =
                        pipeline { target ->
                            if (target == "/first") {
                                // the next request is read once this head is out, and its response waits for the rest of this one
                                output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no")
                                output.flush()
                                endsConnection?.complete(false)
                                first.await()
                                output.writeStringUtf8("k")
                                output.flushAndClose()
                            } else {
                                respondInFull()
                            }
                            if (target == "/up") {
                                if (reads) read = runCatching { input.readBuffer() }.exceptionOrNull()
                                delay(1.minutes)
                            }
                        }
                    if (queued) c.send("GET /first HTTP/1.1\r\nHost: s\r\n\r\n") else first.complete(Unit)
                    c.send("GET /up HTTP/1.1\r\nHost: s\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n")
                    runCurrent()
                    c.send("zz\r\n")
                    runCurrent()
                    if (queued) assertEquals(emptyList(), finished, "$case: the first response is still going out")
                    first.complete(Unit)
                    advanceTimeBy(30.seconds)
                    val responses = c.fromServer.readBuffer().readString()
                    assertEquals(if (queued) 2 else 1, Regex("HTTP/1.1 200 OK").findAll(responses).count(), "$case: $responses")
                    assertFalse("400" in responses, "$case: $responses")
                    assertTrue(responses.endsWith("ok"), "$case: $responses")
                    assertEquals(emptyMap(), cancelled, case)
                    if (reads) assertTrue(read != null, "$case: the broken body read as whole")
                    advanceTimeBy(30.seconds + 1.milliseconds)
                    assertTrue("/up" in finished, case)
                    assertTrue(c.job.isCompleted, case)
                }
            }
        }

    /** Next to one that answered, a handler that has not is still cancelled at once. */
    @Test fun negative_onlyTheAnsweredHandlerRunsOn() =
        runTest {
            val c =
                pipeline { target ->
                    if (target == "/answered") respondInFull() else awaitCancellation()
                    delay(1.minutes)
                }
            c.send("GET /answered HTTP/1.1\r\nHost: s\r\n\r\nGET /waits HTTP/1.1\r\nHost: s\r\n\r\n")
            runCurrent()
            c.toServer.cancel(IOException("reset"))
            runCurrent()
            assertEquals(setOf("/waits"), cancelled.keys)
            advanceTimeBy(1.minutes + 1.milliseconds)
            assertEquals(listOf("/answered"), finished)
            assertTrue(c.job.isCompleted)
        }

    /** Part of a response is no answer: its handler is cancelled when the client is gone. */
    @Test fun negative_aHandlerInsideItsResponseIsCancelledWhenTheClientIsGone() =
        runTest {
            val c =
                pipeline {
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no")
                    output.flush()
                    endsConnection?.complete(false)
                    awaitCancellation()
                }
            c.send(post)
            runCurrent()
            c.toServer.cancel(IOException("reset"))
            runCurrent()
            assertEquals(setOf("/post"), cancelled.keys)
            assertTrue(c.job.isCompleted)
        }

    /**
     * A client that takes nothing of a later response ends the connection at the send-stall deadline: the handler of that
     * response is cancelled, the one whose response the client had long before runs on.
     */
    @Test fun negative_aStalledResponseLeavesTheAnsweredHandlerAlone() =
        runTest {
            val stalled = CompletableDeferred<Unit>()
            val c =
                pipeline { target ->
                    if (target == "/answered") {
                        respondInFull()
                        delay(10.minutes)
                    } else {
                        output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 16777216\r\n\r\n")
                        endsConnection?.complete(false)
                        try {
                            repeat(256) {
                                output.writeFully(ByteArray(64 * 1024))
                                output.flush()
                            }
                        } finally {
                            stalled.complete(Unit)
                        }
                    }
                }
            c.send("GET /answered HTTP/1.1\r\nHost: s\r\n\r\nGET /large HTTP/1.1\r\nHost: s\r\n\r\n")
            advanceTimeBy(5.minutes + 1.milliseconds)
            assertTrue(stalled.isCompleted, "the stalled response still holds its handler")
            assertNull(cancelled["/answered"])
            assertTrue(c.served.isCompleted)
            advanceTimeBy(5.minutes + 1.milliseconds)
            assertEquals(listOf("/answered"), finished)
            assertTrue(c.job.isCompleted)
        }

    /** The output of a closing connection ends after the last response, not after what its handler does then. */
    @Test fun negative_theOutputEndsWithTheLastResponse() =
        runTest {
            val c =
                pipeline {
                    respondInFull()
                    delay(1.minutes)
                }
            c.send("GET /last HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n")
            runCurrent()
            assertTrue(c.fromServer.isClosedForWrite, "the client waits for the handler to see the end")
            assertNull(c.fromServer.closedCause)
            c.toServer.flushAndClose() // the client closes too
            advanceTimeBy(1.minutes + 1.milliseconds)
            assertEquals(listOf("/last"), finished)
            assertTrue(c.job.isCompleted)
        }

    /** The server's stop cancels every handler, the ones that answered too. */
    @Test fun theStopCancelsAnAnsweredHandler() =
        runTest {
            val c =
                pipeline {
                    respondInFull()
                    awaitCancellation()
                }
            c.send(post)
            runCurrent()
            assertFalse(c.job.isCompleted)
            c.job.cancel()
            runCurrent()
            assertEquals(setOf("/post"), cancelled.keys)
            assertTrue(c.job.isCompleted)
        }

    /**
     * An upgraded connection whose handler is over closes in stages (RFC 9112 section 9.6; RFC 6455 section 7.1.1): the
     * output ends first, then what the client still sends is read and dropped for a while, so no reset overtakes the
     * protocol's last bytes. The client's own end finishes it at once.
     */
    @Test fun negative_anUpgradedConnectionIsReadBeforeItsClose() =
        runTest {
            for (clientEnds in listOf(true, false)) {
                val c =
                    pipeline {
                        output.writeStringUtf8("HTTP/1.1 101 Switching Protocols\r\nUpgrade: test\r\nConnection: Upgrade\r\n\r\n")
                        output.flush()
                        upgraded!!.complete(true)
                        upgradeInput!!.readAvailable(ByteArray(1))
                        output.writeStringUtf8("bye")
                        output.flushAndClose()
                    }
                c.send("GET /ws HTTP/1.1\r\nHost: s\r\nUpgrade: test\r\nConnection: Upgrade\r\n\r\n")
                runCurrent()
                c.send("x")
                runCurrent()
                assertTrue(c.fromServer.isClosedForWrite, "the output ends before the input is read out")
                val more = backgroundScope.launch { repeat(8) { c.send("y".repeat(1024 * 1024)) } }
                runCurrent()
                assertTrue(more.isCompleted, "what the client still sends is not read")
                assertTrue(c.job.isActive, "closed while the client is sending")
                if (clientEnds) c.toServer.flushAndClose() else advanceTimeBy(2.seconds + 1.milliseconds)
                runCurrent()
                assertTrue(c.job.isCompleted, "clientEnds=$clientEnds: the connection is still open")
                assertTrue(
                    c.fromServer
                        .readBuffer()
                        .readString()
                        .endsWith("bye"),
                )
            }
        }

    /** A refused request behind a handler that has not answered: the client's loss is still seen while the refusal waits. */
    @Test fun negative_aHandlerBeforeARefusedRequestIsCancelledWhenTheClientIsGone() =
        runTest {
            val c =
                pipeline {
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n")
                    output.flush()
                    endsConnection?.complete(false)
                    awaitCancellation()
                }
            c.send("GET /quiet HTTP/1.1\r\nHost: s\r\n\r\nGET / HTTP/1.1\r\n\r\n")
            runCurrent()
            c.toServer.cancel(IOException("reset"))
            runCurrent()
            assertEquals(setOf("/quiet"), cancelled.keys)
            assertTrue(c.job.isCompleted)
        }

    /**
     * A client that closes its side in order: every call still at work on its response is told, however late it sets its hook,
     * once; one that has answered in full is not, and by itself the close cancels nothing.
     */
    @Test fun negative_aCallAtWorkIsToldOfTheClientsCloseOnce() =
        runTest {
            val told = mutableListOf<String>()
            val c =
                pipeline { target ->
                    if (target == "/late") delay(10.seconds)
                    clientClosed.tell = { told.add(target) }
                    if (target == "/answered") respondInFull() else endsConnection?.complete(false)
                    delay(1.minutes)
                    if (target != "/answered") respondInFull()
                }
            for (target in listOf("/answered", "/early", "/late")) c.send("GET $target HTTP/1.1\r\nHost: s\r\n\r\n")
            c.toServer.flushAndClose()
            advanceTimeBy(9.seconds)
            assertEquals(listOf("/early"), told)
            advanceTimeBy(3.minutes)
            assertEquals(listOf("/early", "/late"), told)
            assertEquals(setOf("/answered", "/early", "/late"), finished.toSet(), "cancelled: $cancelled")
            assertTrue(c.job.isCompleted)
        }

    /** Nobody listens: the handler runs to its end, and the connection ends with it, not with the next look for a hook. */
    @Test fun aCallWithoutACloseHookEndsTheConnectionAtOnce() =
        runTest {
            val c =
                pipeline {
                    delay(10.seconds)
                    respondInFull()
                }
            c.send("GET /quiet HTTP/1.1\r\nHost: s\r\n\r\n")
            c.toServer.flushAndClose()
            advanceTimeBy(10.seconds + 1.milliseconds)
            assertEquals(listOf("/quiet"), finished)
            assertTrue(c.job.isCompleted)
        }

    /** A client that goes away before an upgrade it offered is decided ends the handler, as for any other request. */
    @Test
    fun negative_aHandlerThatHasNotDecidedAnUpgradeIsCancelledWhenTheClientIsGone() =
        runTest {
            val c = pipeline { awaitCancellation() }
            c.send("GET /ws HTTP/1.1\r\nHost: s\r\nUpgrade: test\r\nConnection: Upgrade\r\n\r\n")
            runCurrent()
            c.toServer.cancel(IOException("reset"))
            runCurrent()
            assertEquals(setOf("/ws"), cancelled.keys)
            assertTrue(c.job.isCompleted)
        }
}
