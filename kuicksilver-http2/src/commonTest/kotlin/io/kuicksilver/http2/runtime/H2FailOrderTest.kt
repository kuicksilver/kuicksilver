// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteChannel
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http2.Http2Settings
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration

/**
 * A request stream this side gives up (its body failed, or the application cancelled it) is reset in the core before its
 * failure wakes anyone. The call that failure ends returns to the application, which goes on (another request on the
 * connection, a held writer let go in a test, a slow device's writer coming late): by then a request whose HEADERS the
 * writer had not taken must be dropped from the queue, so nothing of it reaches the server (RFC 9113 section 5.1: the
 * stream stays idle to the peer; section 6.4: no RST_STREAM on it). Before, the runtime failed the stream first and reset
 * it after, from the same thread; a writer that ran in between wrote the HEADERS, and the reset went out behind them
 * (ClientH2Test.negative_aBodyOfAnotherLengthThatFailsBeforeItsHeadersAreWrittenSendsNothing on an API 24 emulator: the
 * server saw the failed request's stream, reset with CANCEL). Each test looks at the core's queue inside the completion
 * of `answered` itself, the instant a waiter wakes, so no dispatch order or timing decides the outcome.
 */
class H2FailOrderTest {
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

    /**
     * A POST whose HEADERS wait in the queue behind a held writer; [giveUp] fails it. Inside the completion of `answered`
     * the stream's queue is already empty, and once the writer goes on the server sees no stream at all.
     */
    private fun headersQueuedAtTheFailure(giveUp: suspend (H2ClientStream) -> Unit) =
        runTest {
            val (client, server) = pair()
            runCurrent() // the prefaces both ways: the writer now waits for work
            assertTrue(client.checkHealth(1_000), "the connection is up")
            val held = CompletableDeferred<Unit>()
            client.writerPassForTest = { held.await() }
            assertTrue(client.tryReserve())
            val s = client.open("POST", "https", "example.com", "/", emptyList(), endStream = false)
            val queuedAtTheFailure = ArrayList<Boolean>()
            s.onAnsweredForTest {
                queuedAtTheFailure +=
                    client.rt.lock.withLock {
                        client.rt.core.streams[s.id]
                            ?.out
                            ?.isNotEmpty() == true
                    }
            }
            giveUp(s)
            assertEquals(listOf(false), queuedAtTheFailure, "the HEADERS were dropped before the failure woke anyone")
            client.writerPassForTest = null
            held.complete(Unit)
            runCurrent()
            assertNull(server.requests.tryReceive().getOrNull(), "the server saw no stream")
            assertTrue(client.isUsable, "no connection error")
            assertTrue(client.checkHealth(1_000), "the connection goes on")
            s.release()
        }

    /** The body's source fails before the writer took the HEADERS (ClientH2Test's declared-length check). */
    @Test fun negative_aBodyThatFailsIsResetBeforeItsFailureWakesTheCall() =
        headersQueuedAtTheFailure { s ->
            val source = ByteChannel().apply { cancel(IllegalStateException("the body failed")) }
            val e = assertFailsWith<Throwable> { s.sendBody(source, stallMillis = null) { error("no stall") } }
            assertEquals("the body failed", e.message, "the body's own failure")
        }

    /** The application cancels the stream (the engine's own budget, a preface wait) before the writer took the HEADERS. */
    @Test fun negative_aCancelledStreamIsResetBeforeItsFailureWakesTheCall() = headersQueuedAtTheFailure { s -> s.cancel() }
}
