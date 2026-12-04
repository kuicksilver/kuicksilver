// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeFully
import io.kuicksilver.ktor.network.websocket.WebSocketInflate
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.io.IOException
import kotlinx.io.readByteArray
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertTrue

/** The engines' frame guard (RFC 6455 section 5.2) on its own, with and without permessage-deflate. */
class WebSocketFrameGuardTest {
    private fun bytes(vararg b: Int) = ByteArray(b.size) { b[it].toByte() }

    private fun guarded(
        input: ByteArray,
        inflate: WebSocketInflate?,
    ): ByteArray =
        runBlocking {
            val raw = ByteChannel()
            launch {
                raw.writeFully(input)
                raw.flushAndClose()
            }
            guardWebSocketInput(raw, WS_RSV1, untilClose = false, peerMasks = false, context = coroutineContext, inflate = inflate)
                .readBuffer()
                .readByteArray()
        }

    /**
     * A session that ended before its guard's copy ran (its job cancelled already): the guard still reports its end, so an
     * engine that waits for it (the HTTP/3 server, before it reads the client's direction to its FIN) does not wait its
     * whole close wait. Before, the copy never started and [guardWebSocketInput]'s `onEnd` never came.
     */
    @Test fun negative_aGuardWhoseSessionEndedBeforeItRanStillReportsItsEnd() =
        runBlocking {
            val ended = kotlinx.coroutines.CompletableDeferred<Unit>()
            val session = kotlinx.coroutines.Job().also { it.cancel() }
            guardWebSocketInput(
                ByteChannel(),
                0,
                untilClose = false,
                peerMasks = false,
                context = session + kotlinx.coroutines.Dispatchers.Default,
                onEnd = { ended.complete(Unit) },
            )
            kotlinx.coroutines.withTimeout(5_000) { ended.await() }
        }

    /** RFC 6455 section 5.2: the most significant bit of a 64-bit payload length MUST be 0; such a frame fails with 1002. */
    @Test fun negative_lengthWithTopBitClosesWith1002() {
        val frame = bytes(0x81, 0x7f, 0x80, 0, 0, 0, 0, 0, 0, 1, 0x61)
        for (inflate in listOf(null, WebSocketInflate(noContextTakeover = false, maxMessageSize = 1024))) {
            val out = guarded(bytes(0x81, 0x01, 0x62) + frame, inflate)
            assertEquals(listOf(0x81, 0x01, 0x62, 0x88), out.take(4).map { it.toInt() and 0xff }, "the frame before passes, then a Close")
            assertEquals(1002, ((out[5].toInt() and 0xff) shl 8) or (out[6].toInt() and 0xff))
        }
    }

    /**
     * A failed input fails the guarded channel with its cause, also when the failure comes while the guard waits for room
     * in its output in the middle of a frame's payload. ktor-io's `copyTo` stopped there as at the end of the input (a
     * channel failed with a cause is "closed for read"), and the guard ended its output cleanly: the session saw the end
     * of the stream instead of the connection's failure.
     */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    @Test
    fun negative_aFailureInsideAPayloadFailsTheOutput() =
        runTest {
            val raw = ByteChannel()
            // a binary frame of 2 MiB, 1.5 MiB of it sent: more than the guard's output holds
            launch {
                raw.writeFully(bytes(0x82, 0x7f, 0, 0, 0, 0, 0, 0x20, 0, 0))
                raw.writeFully(ByteArray(1536 * 1024))
                raw.flush()
            }
            val out = guardWebSocketInput(raw, 0, untilClose = false, peerMasks = false, context = coroutineContext)
            runCurrent() // the guard waits for room in its output, inside the payload
            raw.cancel(IOException("connection reset"))
            val e = assertFails { out.readBuffer() }
            assertTrue(generateSequence(e) { it.cause }.any { it.message == "connection reset" }, e.stackTraceToString())
        }

    /**
     * A guard stopped by the end of its session (the engine cancels it once the session is over) leaves the transport's
     * input as it is, whether it waited for the rest of a frame's payload or for room in its output there: the input is
     * the engine's, which stops the peer with its own code (RFC 9220 section 3: H3_REQUEST_CANCELLED for a cancelled call)
     * or reads it to its end after the close (RFC 6455 section 7.1.1). Before, ktor-io's `copyTo` cancelled the input as it
     * was cancelled, and over HTTP/3 that sent STOP_SENDING with H3_NO_ERROR, which could go out ahead of the engine's
     * H3_REQUEST_CANCELLED (release gate, Android) or right after the server's FIN of an orderly close.
     */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    @Test
    fun negative_aStoppedGuardLeavesItsInputToTheEngine() =
        runTest {
            // 1 KiB of a 2 KiB frame: the guard waits for the rest; 1.5 MiB of a 2 MiB one: it waits for room in its output
            val frames =
                listOf(
                    bytes(0x82, 0x7e, 0x08, 0x00) to 1024,
                    bytes(0x82, 0x7f, 0, 0, 0, 0, 0, 0x20, 0, 0) to 1536 * 1024,
                )
            for ((length, sent) in frames) {
                val raw = ByteChannel()
                launch {
                    raw.writeFully(length)
                    raw.writeFully(ByteArray(sent))
                    raw.flush()
                }
                val session = kotlinx.coroutines.Job()
                val ended = kotlinx.coroutines.CompletableDeferred<Unit>()
                val out =
                    guardWebSocketInput(
                        raw,
                        0,
                        untilClose = false,
                        peerMasks = false,
                        context = coroutineContext + session,
                        onEnd = { ended.complete(Unit) },
                    )
                runCurrent() // the guard is inside the payload
                assertTrue(!ended.isCompleted, "the guard is still copying the frame of $sent bytes sent")
                session.cancel()
                runCurrent()
                assertTrue(ended.isCompleted, "the guard stopped")
                assertTrue(raw.closedCause == null && !raw.isClosedForWrite, "the input was cancelled: ${raw.closedCause}")
                out.cancel(null)
                raw.cancel(null)
            }
        }
}
