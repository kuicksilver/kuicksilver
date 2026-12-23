// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.writeFully
import io.kuicksilver.ktor.network.WebSocketPongs
import io.kuicksilver.ktor.network.guardWebSocketInput
import io.kuicksilver.ktor.network.guardWebSocketOutput
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** What the server engine waits for before it ends the transport of a WebSocket itself ([awaitWebSocketHeldEnd]). */
@OptIn(ExperimentalCoroutinesApi::class)
class WebSocketHeldEndTest {
    /**
     * A session that ended without a held end (its writer left no Close, or an application's own upgrade never ended its
     * channel) while a Pong waits for room: the Pong's write is over when the engine goes on to end the transport, on
     * every path (with and without a stop to wait for), and the wait takes no time.
     */
    @Test
    fun negative_noPongIsWrittenBesideTheEnginesEnd() =
        runTest {
            for (stopping in listOf(null, Job(), Job().also { it.complete() })) {
                val client = ByteChannel()
                val output = TakesNothing(ByteChannel())
                val pongs = WebSocketPongs()
                val session = Job()
                guardWebSocketInput(client, 0, false, peerMasks = true, context = coroutineContext + session, pongs = pongs)
                val out = guardWebSocketOutput(output, masking = false, pongs = pongs)
                client.writeFully(byteArrayOf(0x89.toByte(), 0x81.toByte(), 0, 0, 0, 0, 1)) // a Ping, its key all zero
                client.flush()
                runCurrent()
                assertTrue(output.waiting, "the Pong waits for room")
                awaitWebSocketHeldEnd(out, stopping)
                assertTrue(!output.waiting, "the Pong's write is over")
                assertEquals(0L, currentTime)
                session.cancel()
                client.flushAndClose()
            }
        }

    /** An output whose flush waits for good: what was written stays written, and a Pong's flush keeps the guard's lock. */
    private class TakesNothing(
        private val wire: ByteChannel,
    ) : ByteWriteChannel by wire {
        var waiting = false

        override suspend fun flush() {
            wire.flush()
            waiting = true
            try {
                awaitCancellation()
            } finally {
                waiting = false
            }
        }
    }
}
