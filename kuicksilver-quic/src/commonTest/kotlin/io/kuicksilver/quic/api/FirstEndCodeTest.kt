// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.quic.api

import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.awaitSendStopped
import io.kuicksilver.quic.runtime.StreamRuntime
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.time.Duration.Companion.seconds

/**
 * The code that ends a half of a stream is the one of the call that ended it. A coroutine that waits on the stream learns of
 * the end from its channel and may end the stream too, with a code of its own (HTTP/3 abandons a response whose write
 * failed): the peer still gets the first code (RFC 9000 section 3.1: one RESET_STREAM ends the sending part). The
 * waiters here are unconfined, so theirs is the earliest reaction there can be: it runs as the channel ends, inside the call.
 * The loop is held until the call returned: its own turn at the same end never comes first and hides the order.
 */
class FirstEndCodeTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * Ends our stream with [end], on this thread or [onLoop] as the peer's frames and the connection's end do, while a waiter
     * for each thing an end of the stream wakes ends both halves with [REACTION] as soon as it is told, and gives the two
     * sides to [check].
     */
    private fun ended(
        end: (StreamRuntime) -> Unit,
        onLoop: Boolean = false,
        check: suspend (ours: StreamRuntime, peers: QuicStream) -> Unit,
    ) = runBlocking {
        ApiPair.open().use { p ->
            withTimeout(20.seconds) {
                val (c, s) = p.connect()
                val ours = c.openBidi() as StreamRuntime
                ours.output.writeFully(byteArrayOf(1))
                val peers = s.acceptStream()
                assertEquals(1, peers.input.readAvailable(ByteArray(1)))
                val reacted = CompletableDeferred<Unit>()

                fun react() {
                    ours.stopSendingAndReset(REACTION)
                    reacted.complete(Unit)
                }
                for (signal in listOf(ours.ticker, ours.readable)) while (signal.tryReceive().isSuccess) { } // what earlier events left
                val waiters =
                    listOf<suspend () -> Unit>(
                        { ours.ticker.receive() },
                        { ours.readable.receive() },
                        { ours.awaitSendStopped() },
                        { ours.receiveAborted.await() },
                    ).map { wait ->
                        launch(Dispatchers.Unconfined, CoroutineStart.UNDISPATCHED) {
                            runCatching { wait() }
                            react()
                        }
                    }
                withContext(ours.loop.dispatcher) { } // the waiters' first looks at the stream, queued there, are over
                if (onLoop) withContext(ours.loop.dispatcher) { end(ours) } else withLoopHeld(ours) { end(ours) }
                assertNotNull(withTimeoutOrNull(5.seconds) { reacted.await() }, "nothing learned of the end")
                waiters.forEach { it.cancel() }
                check(ours, peers)
                c.close()
                s.close()
            }
        }
    }

    /** Runs [block] here while the loop of [of] is in a task that ends after it. */
    private suspend fun withLoopHeld(
        of: StreamRuntime,
        block: () -> Unit,
    ) {
        val held = Job()
        val over = Job()
        of.loop.scope.launch {
            held.complete()
            runBlocking { over.join() }
        }
        held.join()
        try {
            block()
        } finally {
            over.complete()
        }
    }

    private suspend fun assertResetWith(
        code: Long,
        peers: QuicStream,
    ) {
        val e = assertFailsWith<QuicException.StreamError.Reset> { while (peers.input.readAvailable(ByteArray(16)) >= 0) { } }
        assertEquals(code to Initiator.Peer, e.code to e.initiator)
    }

    private fun assertWritesFailWith(
        code: Long,
        ours: StreamRuntime,
    ) {
        val e = ours.output.closedCause as QuicException.StreamError.Reset
        assertEquals(code to Initiator.Local, e.code to e.initiator)
    }

    private fun assertReadsFailWith(
        code: Long,
        ours: StreamRuntime,
    ) {
        val e = ours.input.closedCause as QuicException.StreamError.Stopped
        assertEquals(code to Initiator.Local, e.code to e.initiator)
    }

    @Test fun negative_aResetKeepsItsCodeWhenItsWriterResetsTheStreamToo() =
        ended({ it.reset(OWN) }) { ours, peers ->
            assertResetWith(OWN, peers)
            assertWritesFailWith(OWN, ours)
        }

    @Test fun negative_aReliableResetKeepsItsCodeWhenItsWriterResetsTheStreamToo() =
        ended({ it.resetAt(OWN, 1) }) { ours, peers ->
            assertResetWith(OWN, peers)
            assertWritesFailWith(OWN, ours)
        }

    @Test fun negative_aStopSendingKeepsItsCodeWhenItsReaderStopsTheStreamToo() =
        ended({ it.stopSending(OWN) }) { ours, peers ->
            assertEquals(OWN, peers.awaitSendStopped())
            assertReadsFailWith(OWN, ours)
        }

    @Test fun negative_anAbortOfBothHalvesKeepsItsCodeOnBoth() =
        ended({ it.stopSendingAndReset(OWN) }) { ours, peers ->
            assertResetWith(OWN, peers)
            assertEquals(OWN, peers.awaitSendStopped())
            assertReadsFailWith(OWN, ours)
            assertWritesFailWith(OWN, ours)
        }

    /** Once the peer or the connection ended the output, a write fails with that end, not with a later one of the application's own. */
    @Test fun negative_anEndFromOutsideIsWhatTheOutputTells() {
        ended({ it.peerStopped(OWN) }, onLoop = true) { ours, _ ->
            val e = assertIs<QuicException.StreamError.Stopped>(ours.output.closedCause)
            assertEquals(OWN to Initiator.Peer, e.code to e.initiator)
        }
        val lost = QuicException.ConnectionLost.Internal("the connection is gone", null)
        ended({ it.connectionLost(lost) }, onLoop = true) { ours, _ -> assertSame(lost, ours.output.closedCause) }
        ended({ it.earlyDataRejected() }, onLoop = true) { ours, _ ->
            assertIs<QuicException.StreamError.EarlyDataRejected>(ours.output.closedCause)
            assertIs<QuicException.StreamError.EarlyDataRejected>(ours.input.closedCause)
        }
    }

    /** A cancelled channel ends its half with the connection's default code, ahead of any other. */
    @Test fun negative_aCancelledChannelKeepsTheDefaultCode() {
        ended({ it.output.cancel(null) }) { ours, peers -> assertResetWith(ours.conn.defaultCode(), peers) }
        ended({ it.input.cancel(null) }) { ours, peers -> assertEquals(ours.conn.defaultCode(), peers.awaitSendStopped()) }
    }

    private companion object {
        const val OWN = 0x102L
        const val REACTION = 0x10cL
    }
}
