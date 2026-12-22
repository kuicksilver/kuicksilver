// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.ktor.server.h1

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.discard
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.server.failureIsNoEnd
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.io.IOException
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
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

    private companion object {
        const val MIB = 1024 * 1024
    }
}
