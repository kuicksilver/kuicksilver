// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.ktor.server.h1

import io.ktor.http.cio.Request
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.availableForRead
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeStringUtf8
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.io.readString
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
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
        return Conn(toServer, fromServer, job)
    }

    /** The whole response, ended as the engine's response ends it. */
    private suspend fun H1RequestScope.respondInFull(body: String = "ok") {
        output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n\r\n$body")
        endsConnection?.complete(false)
        output.flushAndClose()
    }

    private val post = "POST /post HTTP/1.1\r\nHost: s\r\nContent-Length: 0\r\n\r\n"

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
}
