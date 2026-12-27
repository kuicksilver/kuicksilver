// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.ktor.client

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.close
import io.kuicksilver.ktor.client.h1.H1Connection
import io.kuicksilver.ktor.client.h1.NoSocket
import io.kuicksilver.ktor.client.h1.Wire
import io.kuicksilver.ktor.network.discardToEnd
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** Reading a stream's rest away before its end ([discardToEnd]): whose cancellation ends the wait, and whose is the input's end. */
class DiscardToEndTest {
    /**
     * The connection's input fails with a cancellation that is not the closing coroutine's (its socket's reader was
     * cancelled) while the close waits for the server's end: it has ended, so the WebSocket's close goes on as at any
     * failed input, this side's end included.
     */
    @Test fun negative_anInputSomebodyElseCancelsEndsTheWaitOfAWebSocketsClose() =
        runTest {
            val wire = Wire()
            val conn = H1Connection(NoSocket(wire), null, wire.fromServer, wire.toServer, "r")
            val events = mutableListOf<String>()
            val closing =
                launch { conn.closeAfterWebSocket(waitMillis = 5_000, inputDone = CompletableDeferred(Unit)) { events += it } }
            runCurrent()
            assertEquals(listOf("waiting", "in T2"), events, "the close waits for the server's end")
            wire.fromServer.cancel(CancellationException("the reader was cancelled"))
            closing.join()
            assertEquals(listOf("waiting", "in T2", "server closed"), events)
            assertNull(wire.toServer.closedCause, "the output ended in order")
        }

    /** The same failure while the input is read, for every transport's close: false as at a reset, true only at a clean end. */
    @Test fun negative_somebodyElsesCancellationIsTheInputsFailure() =
        runTest {
            val cancelled = ByteChannel()
            val waiting = async { discardToEnd(cancelled) }
            runCurrent()
            cancelled.cancel(CancellationException("the reader was cancelled"))
            assertEquals(false, waiting.await())
            val failed = ByteChannel()
            val reading = async { discardToEnd(failed) }
            runCurrent()
            failed.close(IOException("reset"))
            assertEquals(false, reading.await())
            assertEquals(true, discardToEnd(ByteReadChannel(ByteArray(100))))
        }

    /** The caller's own cancellation ends the wait as a cancellation, also when the input is cancelled after it. */
    @Test fun negative_theCallersOwnCancellationIsNotTheInputsEnd() =
        runTest {
            for (inputToo in listOf(false, true)) {
                val input = ByteChannel()
                var returned = false
                val waiting =
                    launch {
                        discardToEnd(input)
                        returned = true
                    }
                runCurrent()
                waiting.cancel()
                if (inputToo) input.cancel(CancellationException("the reader was cancelled"))
                waiting.join()
                assertEquals(false, returned, "the input cancelled too: $inputToo")
            }
        }

    /** A deadline of the caller's stays that deadline when the input's cancellation comes with it. */
    @Test fun negative_aDeadlineThatFiresWithTheInputsCancellationIsTheDeadline() =
        runTest {
            val input = ByteChannel()
            val waiting = async { withTimeoutOrNull(100) { discardToEnd(input) } }
            advanceTimeBy(100) // the deadline is due and has not run
            input.cancel(CancellationException("the reader was cancelled"))
            assertEquals(null, waiting.await())
        }
}
