// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, ExperimentalKuicksilverApi::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteChannel
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration

/**
 * The order in which a client stream learns of its answer (8d85e9806): a body waiting for an answer to
 * `Expect: 100-continue` (RFC 9110 section 10.1.1) wakes on `answered` and then asks [H2ClientStream.hasResponse] whether
 * a final response came, which it must not be sent after. The final head is therefore set before `answered`; set after
 * it, a waiter woken between the two saw no response and sent a body the server had refused (on a coalesced connection a
 * 421 then found the body consumed instead of repeating it). Each test reads `hasResponse` inside the completion of
 * `answered` itself, the instant the waiter wakes, so no dispatch order or timing decides the outcome.
 */
class H2AnswerOrderTest {
    private fun TestScope.clock(): () -> Long = { testScheduler.currentTime * 1_000_000 }

    private suspend fun TestScope.pair(): Pair<H2ClientConnection, H2ServerConnection> {
        val toServer = ByteChannel()
        val toClient = ByteChannel()
        val close = {
            toServer.close()
            toClient.close()
        }
        val server = H2ServerConnection.start(toServer, toClient, Http2Settings.Default, backgroundScope, { close() }, clock())
        val client =
            H2ClientConnection.start(
                toClient,
                toServer,
                Http2Settings.Default,
                backgroundScope,
                Duration.INFINITE,
                { close() },
                clock = clock(),
            )
        return client to server
    }

    private fun H2ClientConnection.post(): H2ClientStream {
        assertTrue(tryReserve())
        return open("POST", "https", "example.com", "/", listOf("expect" to "100-continue"), endStream = false)
    }

    /** What `hasResponse` said at each completion of `answered`, and the completion's cause. */
    private fun H2ClientStream.watchAnswer(into: MutableList<String>) =
        onAnsweredForTest { cause -> into += "answered hasResponse=$hasResponse cause=${cause?.let { it::class.simpleName }}" }

    @Test fun negative_aFinalResponseIsThereWhenTheAnswerWakesAWaiter() =
        runTest {
            val (client, server) = pair()
            backgroundScope.launch {
                val r = server.requests.receive()
                r.respond(417, endStream = true)
            }
            val s = client.post()
            val seen = ArrayList<String>()
            s.watchAnswer(seen)
            assertEquals(417, s.response().status)
            runCurrent()
            assertEquals(listOf("answered hasResponse=true cause=null"), seen)
        }

    /**
     * A reset before any answer: the failure reaches the head before `answered` too, so the waiter woken by it sees the
     * stream answered (`hasResponse`: its head is done, with the failure) and sends no body into a stream that is gone.
     */
    @Test fun negative_aResetBeforeAnyAnswerWakesTheWaiterWithItsFailure() =
        runTest {
            val (client, server) = pair()
            backgroundScope.launch { server.requests.receive().reset(Http2ErrorCode.REFUSED_STREAM) }
            val s = client.post()
            val seen = ArrayList<String>()
            s.watchAnswer(seen)
            assertFailsWith<Http2Exception> { s.response() }
            runCurrent()
            assertEquals(1, seen.size, "$seen")
            assertTrue(seen.single().startsWith("answered hasResponse=true cause="), "$seen")
            assertTrue(!seen.single().endsWith("cause=null"), "$seen")
        }

    /** The other order of the same rule: an interim 100 answers without a final response, so the body goes. */
    @Test fun anInterimAnswerWakesTheWaiterWithoutAResponse() =
        runTest {
            val (client, server) = pair()
            val interim = CompletableDeferred<Unit>()
            backgroundScope.launch {
                val r = server.requests.receive()
                r.respond(100)
                interim.await()
                r.respond(200, endStream = true)
            }
            val s = client.post()
            val seen = ArrayList<String>()
            s.watchAnswer(seen)
            s.awaitAnswer(Long.MAX_VALUE)
            assertEquals(listOf("answered hasResponse=false cause=null"), seen, "the 100 came alone")
            interim.complete(Unit)
            assertEquals(200, s.response().status)
            assertEquals(1, seen.size, "the final response after the 100 completes nothing twice")
        }
}
