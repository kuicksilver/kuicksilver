// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.quic.api

import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeFully
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.core.drainStreamEvents
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.runtime.flush
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.readByteArray
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * `QuicStream.sentFinalSize` and `receivedFinalSize` (RFC 9000 section 4.5): both sides learn the same final size of a half,
 * also when it was reset or stopped before its bytes were read, which a protocol counting data across streams needs
 * (draft-ietf-webtrans-http3-16 section 5.4).
 */
class FinalSizeTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun finFixesTheFinalSizeOnBothSidesWithoutReading() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openUni()
                    st.output.writeFully(ByteArray(1234), 0, 1234)
                    st.output.flushAndClose()
                    val ss = s.acceptStream()
                    // nothing read: the FIN alone tells the receiver
                    assertEquals(1234L, assertNotNull(ss.receivedFinalSize).await())
                    assertEquals(1234L, assertNotNull(st.sentFinalSize).await())
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun resetGivesBothSidesTheSameFinalSize() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    st.output.writeFully(ByteArray(3000), 0, 3000)
                    st.output.flush()
                    val ss = s.acceptStream()
                    ss.input.readFully(3000) // every byte went out: the reset's final size is 3000
                    st.reset(9)
                    assertEquals(3000L, assertNotNull(st.sentFinalSize).await())
                    assertEquals(3000L, assertNotNull(ss.receivedFinalSize).await())
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun stopSendingStillTellsTheReceiverTheFinalSize() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    st.output.writeFully(ByteArray(5000), 0, 5000)
                    st.output.flush()
                    val ss = s.acceptStream()
                    ss.input.readFully(5000)
                    // the receiver stops reading: the answering RESET_STREAM still tells it how much the sender used
                    ss.stopSending(3)
                    assertEquals(5000L, assertNotNull(ss.receivedFinalSize).await())
                    assertEquals(5000L, assertNotNull(st.sentFinalSize).await())
                    c.close()
                    s.close()
                }
            }
        }

    /**
     * The peer's STOP_SENDING fixes our half's final size (its answering RESET_STREAM is queued) and ends our output with
     * [QuicException.StreamError.Stopped]. An observer woken by [io.kuicksilver.quic.QuicStream.sentFinalSize] finds the
     * output already ended, with the peer's code: the handler below runs inside the completion, on the runtime's thread,
     * so it sees the output exactly as the first observer could. (WebTransport's stream pump is woken by this Deferred and
     * then reads the output's cause; while the size completed first it found none, and the writer lost the peer's code.)
     */
    @Test fun negative_aStoppedOutputTellsWhyBeforeItsFinalSizeCompletes() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    for (bytes in listOf(0, 5000)) {
                        val st = c.openBidi()
                        // one byte at least, so the peer sees the stream
                        st.output.writeFully(ByteArray(bytes + 1), 0, bytes + 1)
                        st.output.flush()
                        val ss = s.acceptStream()
                        ss.input.readFully(bytes + 1) // every byte went out: the answering reset's final size is all of them
                        val atCompletion = CompletableDeferred<Pair<Boolean, Throwable?>>()
                        assertNotNull(st.sentFinalSize).invokeOnCompletion {
                            atCompletion.complete(st.output.isClosedForWrite to st.output.closedCause)
                        }
                        ss.stopSending(3)
                        val (closed, cause) = atCompletion.await()
                        val stopped = assertIs<QuicException.StreamError.Stopped>(cause, "bytes=$bytes: $cause")
                        assertEquals(3L, stopped.code)
                        assertEquals(Initiator.Peer, stopped.initiator)
                        assertTrue(closed, "bytes=$bytes: closed for write")
                        assertEquals(bytes + 1L, assertNotNull(st.sentFinalSize).await())
                    }
                    c.close()
                    s.close()
                }
            }
        }

    /**
     * The core answers the peer's STOP_SENDING when the frame arrives; the runtime ends the stream's output when it takes
     * the core's events, in a flush, which waits while another flush is in a socket's send. A write that reaches the core in
     * between is refused: it fails with [QuicException.StreamError.Stopped] and the peer's code, and the output keeps that
     * cause. (It failed with a reset of our own, `Reset(Local)` with the connection's default code, which the event could
     * no longer replace.) The frame is handed to the core on the loop's thread and the write follows in the same turn of
     * it, so no flush comes between them; [moved] also brings the event from the streams' queue to the connection's, where
     * a received packet leaves it.
     */
    private fun writeRefusedBeforeTheStopsEvent(moved: Boolean) =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openBidi() as io.kuicksilver.quic.runtime.StreamRuntime
                    st.output.writeFully(ByteArray(10), 0, 10)
                    st.output.flush()
                    val ss = s.acceptStream()
                    ss.input.readFully(10)
                    val core = st.conn.core
                    val failure =
                        withContext(st.loop.dispatcher) {
                            core.streams.onStopSending(st.id, 3)
                            if (moved) core.drainStreamEvents()
                            assertEquals(3L, core.pendingStopSending(st.id))
                            assertNull(st.output.closedCause, "the runtime has not been told")
                            // on the loop already: the write and its flush go to the core without leaving this turn
                            assertFailsWith<Throwable> {
                                st.output.writeFully(ByteArray(10), 0, 10)
                                st.output.flush()
                            }
                        }
                    val stopped =
                        generateSequence(failure) { it.cause }.filterIsInstance<QuicException.StreamError.Stopped>().firstOrNull()
                            ?: throw AssertionError("no Stopped in $failure", failure)
                    assertEquals(3L, stopped.code)
                    assertEquals(Initiator.Peer, stopped.initiator)
                    // the event, taken in the next flush, changes nothing of it and settles the rest
                    withContext(st.loop.dispatcher) { st.loop.flush(core) }
                    assertEquals(3L, st.awaitSendStopped())
                    assertEquals(10L, st.sentFinalSize.await())
                    assertEquals(3L, assertIs<QuicException.StreamError.Stopped>(st.output.closedCause).code)
                    assertEquals(-1L, withContext(st.loop.dispatcher) { core.pendingStopSending(st.id) })
                    // and the peer gets the answer the core queued, with its own code (RFC 9000 section 3.5)
                    assertEquals(10L, assertNotNull(ss.receivedFinalSize).await())
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun negative_aWriteRefusedBeforeTheStopsEventStillTellsThePeersCode() = writeRefusedBeforeTheStopsEvent(moved = false)

    @Test fun negative_aWriteRefusedForAStopInTheConnectionsQueueStillTellsThePeersCode() = writeRefusedBeforeTheStopsEvent(moved = true)

    /** No STOP_SENDING is pending for a stream the peer did not stop, or once its event was taken. */
    @Test fun negative_noStopIsPendingWithoutOneOrAfterItsEvent() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openBidi() as io.kuicksilver.quic.runtime.StreamRuntime
                    val other = c.openBidi() as io.kuicksilver.quic.runtime.StreamRuntime
                    for (o in listOf(st, other)) {
                        o.output.writeFully(ByteArray(1), 0, 1)
                        o.output.flush()
                    }
                    val first = s.acceptStream()
                    val ss = if (first.id == st.id) first else s.acceptStream()

                    suspend fun pending(of: io.kuicksilver.quic.runtime.StreamRuntime) =
                        withContext(of.loop.dispatcher) { of.conn.core.pendingStopSending(of.id) }
                    assertEquals(-1L, pending(st))
                    ss.stopSending(3)
                    assertEquals(3L, st.awaitSendStopped())
                    assertEquals(-1L, pending(st), "taken")
                    assertEquals(-1L, pending(other), "another stream")
                    assertNull(other.output.closedCause)
                    c.close()
                    s.close()
                }
            }
        }

    /** Our own reset ends the output before anything else: its final size finds the local reset as the cause. */
    @Test fun negative_aResetOutputTellsWhyBeforeItsFinalSizeCompletes() =
        runBlocking {
            val on = quicConfig { expert { resetStreamAt = true } }
            ApiPair.open(serverQuic = on).use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect(on)
                    for (at in listOf(false, true)) {
                        val st = c.openBidi()
                        st.output.writeFully(ByteArray(100), 0, 100)
                        st.output.flush()
                        s.acceptStream()
                        val atCompletion = CompletableDeferred<Throwable?>()
                        assertNotNull(st.sentFinalSize).invokeOnCompletion { atCompletion.complete(st.output.closedCause) }
                        if (at) st.resetAt(9, 10) else st.reset(9)
                        val reset = assertIs<QuicException.StreamError.Reset>(atCompletion.await(), "resetAt=$at")
                        assertEquals(9L, reset.code)
                        assertEquals(Initiator.Local, reset.initiator)
                    }
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun resetAtGivesBothSidesTheSameFinalSize() =
        runBlocking {
            val on = quicConfig { expert { resetStreamAt = true } }
            ApiPair.open(serverQuic = on).use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect(on)
                    val st = c.openUni()
                    st.output.writeFully(ByteArray(40_000), 0, 40_000)
                    st.output.flush()
                    val ss = s.acceptStream()
                    ss.input.readFully(40_000)
                    st.resetAt(5, 10)
                    assertEquals(40_000L, assertNotNull(st.sentFinalSize).await())
                    assertEquals(40_000L, assertNotNull(ss.receivedFinalSize).await())
                    c.close()
                    s.close()
                }
            }
        }

    /** receivedOffset follows what arrived, read or not, and ends at the final size. */
    @Test fun receivedOffsetFollowsUnreadData() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openUni()
                    st.output.writeFully(ByteArray(3000), 0, 3000)
                    st.output.flush()
                    val ss = s.acceptStream()
                    assertEquals(3000L, assertNotNull(ss.receivedOffset).first { it == 3000L }) // nothing read
                    st.reset(1)
                    assertEquals(3000L, assertNotNull(ss.receivedFinalSize).await())
                    assertEquals(3000L, ss.receivedOffset!!.value)
                    assertEquals(0L, assertNotNull(st.receivedOffset).value)
                    c.close()
                    s.close()
                }
            }
        }

    /**
     * A stream opened for a caller cancelled as it is handed back is never lost: it is reset, so the peer, which counts it
     * opened once a later stream arrives, sees it end (and its credit comes back).
     */
    @Test fun negative_streamOpenedForACancelledCallerIsReset() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val rt = c as io.kuicksilver.quic.runtime.ConnectionRuntime
                    val caller = CompletableDeferred<kotlinx.coroutines.Job>()
                    rt.openedForTest = { kotlinx.coroutines.runBlocking { caller.await() }.cancel() }
                    val opening = async { c.openUni() }
                    caller.complete(opening)
                    assertFailsWith<kotlinx.coroutines.CancellationException> { opening.await() }
                    rt.openedForTest = null
                    // a later stream reveals the first to the peer: the first arrives reset
                    val later = c.openUni()
                    later.output.writeFully(ByteArray(1), 0, 1)
                    later.output.flushAndClose()
                    val first = s.acceptStream()
                    assertFailsWith<QuicException.StreamError.Reset> {
                        try {
                            first.input.readAvailable(ByteArray(1), 0, 1)
                        } catch (e: Throwable) {
                            throw generateSequence(e) { it.cause }.filterIsInstance<QuicException.StreamError.Reset>().firstOrNull() ?: e
                        }
                    }
                    c.close()
                    s.close()
                }
            }
        }

    /**
     * Nothing observed a stream while it ran (its Deferreds and flows are made by the first reader), and the connections
     * ended while its other half was still open, so the loss reached it: read only after the end, a half whose final size
     * was fixed before still tells that size, not the loss that came after; the half still open tells the loss.
     */
    @Test fun aFirstReadAfterTheEndStillTellsWhatWasFixedBefore() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    st.output.writeFully(ByteArray(1234), 0, 1234)
                    st.output.flushAndClose()
                    val ss = s.acceptStream()
                    val read = ss.input.readBuffer()
                    assertEquals(1234, read.readByteArray().size)
                    // the server's sending half stays open: neither side's stream is finished when the connections end
                    c.close()
                    s.close()
                    // the loss reaches the wrappers before anything reads them: `closed` completes inside the loop's turn
                    // that then fails the streams, so a hop onto each loop after it waits for that turn to end
                    c.closed.await()
                    s.closed.await()
                    withContext((st as io.kuicksilver.quic.runtime.StreamRuntime).loop.dispatcher) {}
                    withContext((ss as io.kuicksilver.quic.runtime.StreamRuntime).loop.dispatcher) {}
                    assertEquals(1234L, assertNotNull(st.sentFinalSize).await())
                    assertEquals(1234L, assertNotNull(ss.receivedFinalSize).await())
                    assertEquals(1234L, assertNotNull(ss.receivedOffset).value)
                    assertFailsWith<QuicException.ConnectionLost> { assertNotNull(st.receivedFinalSize).await() }
                    assertFailsWith<QuicException.ConnectionLost> { assertNotNull(ss.sentFinalSize).await() }
                    Unit
                }
            }
        }

    @Test fun negative_aMissingHalfHasNoFinalSize() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openUni()
                    assertFailsWith<IllegalStateException> { assertNotNull(st.receivedFinalSize).await() }
                    st.output.writeFully(ByteArray(1), 0, 1)
                    st.output.flush()
                    val ss = s.acceptStream()
                    assertFailsWith<IllegalStateException> { assertNotNull(ss.sentFinalSize).await() }
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun negative_aLostConnectionFailsFinalSizesNeverKnown() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    st.output.writeFully(ByteArray(10), 0, 10)
                    st.output.flush()
                    s.acceptStream()
                    c.close()
                    assertFailsWith<QuicException.ConnectionLost> { assertNotNull(st.sentFinalSize).await() }
                    assertFailsWith<QuicException.ConnectionLost> { assertNotNull(st.receivedFinalSize).await() }
                    s.close()
                }
            }
        }
}

private suspend fun io.ktor.utils.io.ByteReadChannel.readFully(n: Int) {
    readByteArray(n)
}
