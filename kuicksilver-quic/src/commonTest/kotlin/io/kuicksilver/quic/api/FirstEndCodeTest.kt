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
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.time.Duration.Companion.seconds

/**
 * The code that ends a half of a stream is the one of the call that ended it. A coroutine that waits on the stream learns of
 * the end from its channel and may end the stream too, with a code of its own (HTTP/3 abandons a response whose write
 * failed): the peer still gets the first code (RFC 9000 section 3.1: one RESET_STREAM ends the sending part). The
 * waiters here are unconfined, so theirs is the earliest reaction there can be: it runs as the channel ends, inside the call.
 */
class FirstEndCodeTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * Ends our stream with [end] while a waiter for the writer's or the reader's wake-up ends both halves with [REACTION]
     * as soon as it is told, and gives the two sides to [check].
     */
    private fun ended(
        end: (StreamRuntime) -> Unit,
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
                val waiters =
                    listOf(ours.ticker, ours.readable).map { signal ->
                        while (signal.tryReceive().isSuccess) { } // what earlier events left
                        launch(Dispatchers.Unconfined, CoroutineStart.UNDISPATCHED) {
                            runCatching { signal.receive() }
                            react()
                        }
                    }
                end(ours)
                assertNotNull(withTimeoutOrNull(5.seconds) { reacted.await() }, "nothing learned of the end")
                waiters.forEach { it.cancel() }
                check(ours, peers)
                c.close()
                s.close()
            }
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
            val e = ours.input.closedCause as QuicException.StreamError.Stopped
            assertEquals(OWN to Initiator.Local, e.code to e.initiator)
        }

    @Test fun negative_anAbortOfBothHalvesKeepsItsCodeOnBoth() =
        ended({ it.stopSendingAndReset(OWN) }) { ours, peers ->
            assertResetWith(OWN, peers)
            assertEquals(OWN, peers.awaitSendStopped())
            assertWritesFailWith(OWN, ours)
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
