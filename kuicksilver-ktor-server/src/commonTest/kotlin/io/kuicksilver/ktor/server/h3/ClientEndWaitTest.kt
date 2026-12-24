// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server.h3

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.close
import io.ktor.utils.io.writeFully
import io.kuicksilver.ktor.server.StopRequest
import io.kuicksilver.ktor.server.h2.WebSocketOverH2
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * [awaitClientEnd], the wait for the client's end of a WebSocket's stream after the server's: a client whose direction has
 * ended, however it did, is not asked to stop sending (RFC 9000 section 3.5: "unnecessary").
 */
class ClientEndWaitTest {
    private val guardStopped = CompletableDeferred(Unit)

    /** In order, by a reset, or by a cancellation that is not the waiting coroutine's: before the wait and during it. */
    @Test fun negative_anInputThatEndsHoweverItDoesIsTheClientsEnd() =
        runTest {
            val ends =
                mapOf<String, suspend (ByteChannel) -> Unit>(
                    "in order" to { it.flushAndClose() },
                    "reset" to { it.close(IOException("reset")) },
                    "cancelled by somebody else" to { it.cancel(CancellationException("the reader was cancelled")) },
                )
            for ((how, end) in ends) {
                for (before in listOf(true, false)) {
                    val input = ByteChannel()
                    input.writeFully(ByteArray(100))
                    if (before) end(input)
                    val ended = async { awaitClientEnd(input, guardStopped, null) }
                    runCurrent()
                    if (!before) end(input)
                    assertTrue(ended.await(), "$how, before the wait: $before")
                }
            }
            assertEquals(0, currentTime)
        }

    /** A client that sends on ends the wait at its bound, or with the server's stop. */
    @Test fun negative_aClientThatDoesNotEndIsWaitedForNoLongerThanTheCloseWait() =
        runTest {
            assertFalse(awaitClientEnd(ByteChannel(), guardStopped, null))
            assertEquals(WebSocketOverH2.CLOSE_WAIT.inWholeMilliseconds, currentTime)
            val from = currentTime
            val stopping = CompletableDeferred<StopRequest>()
            val waiting = async { awaitClientEnd(ByteChannel(), guardStopped, stopping) }
            runCurrent()
            assertFalse(waiting.isCompleted)
            stopping.completeExceptionally(IOException("the engine is gone"))
            assertFalse(waiting.await())
            assertEquals(from, currentTime)
        }

    /** The call's own cancellation ends the wait as one, also when the input is cancelled with it; the guard's last read comes first. */
    @Test fun negative_theCallsOwnCancellationIsNotTheClientsEnd() =
        runTest {
            for (inputToo in listOf(false, true)) {
                for (guardReads in listOf(false, true)) {
                    val input = ByteChannel()
                    var result: Boolean? = null
                    val waiting =
                        async { result = awaitClientEnd(input, if (guardReads) CompletableDeferred() else guardStopped, null) }
                    runCurrent()
                    waiting.cancel()
                    if (inputToo) input.cancel(CancellationException("the call was cancelled"))
                    waiting.join()
                    assertTrue(waiting.isCancelled)
                    assertEquals(null, result, "the input too: $inputToo, while the guard reads: $guardReads")
                }
            }
        }
}
