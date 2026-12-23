// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.stream

import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.flow.RecvFlowController
import io.kuicksilver.quic.flow.SendFlowController
import io.kuicksilver.quic.flow.StreamLimits
import io.kuicksilver.quic.forAllSeeded
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.recovery.SentFrames
import io.kuicksilver.quic.wire.WireWriter
import io.kuicksilver.tls.TlsRole
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * `flowControl { maxSendBuffer }` bounds the bytes written and not acknowledged of all streams; what the streams' ring buffers keep
 * allocated is bounded with it ([SendRingBudget]), however many streams took a turn at the buffer.
 */
class SendRingBudgetTest {
    private fun manager(maxSendBuffer: Long = QuicConfig.Default.maxSendBuffer): StreamManager =
        StreamManager(
            TlsRole.Client,
            quicConfig { flowControl { this.maxSendBuffer = maxSendBuffer } },
            RecvFlowController(786_432, 15_728_640),
            SendFlowController(1L shl 40),
            StreamLimits(TlsRole.Client, 100, 100),
        ).also { it.applyPeerParameters(1L shl 30, 1L shl 30, 1L shl 30, 100, 100) }

    private fun sendAll(m: StreamManager): List<SentFrames> {
        val out = ArrayList<SentFrames>()
        val b = PacketBuffer.allocate(16_384)
        try {
            while (true) {
                val f = SentFrames()
                if (!m.writeStreamFrame(WireWriter(b, 0, 16_384), f)) return out
                out += f
            }
        } finally {
            b.close()
        }
    }

    private fun write(
        m: StreamManager,
        id: Long,
        bytes: Int,
        fin: Boolean = false,
    ) = assertEquals(bytes, m.write(id, ByteArray(bytes), 0, bytes, fin))

    @Test fun negative_acknowledgedStreamsDoNotKeepTheirRingsPastTheSendBuffer() {
        val m = manager()
        val size = QuicConfig.Default.maxSendBuffer.toInt()
        repeat(50) {
            val id = m.open(bidi = true, StreamPriority.Default)
            write(m, id, size)
            sendAll(m).forEach(m::onFramesAcked)
            assertNull(m.invariantViolationForTest(), "stream $id")
        }
        assertEquals(0L, m.sendBufferedBytes)
        val held = m.sendCapacityForTest()
        assertTrue(held <= size, "${held / 1024} KiB of send rings held by 50 streams with nothing unacknowledged")
    }

    /** The same with one byte of each stream left unacknowledged. */
    @Test fun negative_streamsWithLittleUnacknowledgedDoNotKeepTheirRings() {
        val size = 1 shl 20
        val m = manager(size.toLong())
        repeat(100) {
            val id = m.open(bidi = true, StreamPriority.Default)
            write(m, id, size - it)
            val frames = sendAll(m)
            for (f in frames.dropLast(1)) m.onFramesAcked(f)
            val last = frames.last()
            m.onFramesAcked(SentFrames().also { a -> a.addStream(id, last.streamOffset[0], last.streamLength[0] - 1, false) })
            assertNull(m.invariantViolationForTest(), "stream $id")
        }
        assertEquals(100L, m.sendBufferedBytes)
        val held = m.sendCapacityForTest()
        assertTrue(held <= size + 100L * 2 * SendStream.MIN_RING, "$held bytes of send rings held by 100 streams with a byte each")
    }

    /** A stream whose sending half is done keeps no ring while the peer's half stays open. */
    @Test fun negative_aFinishedSendingHalfKeepsNoRing() {
        val m = manager()
        val fin = m.open(bidi = true, StreamPriority.Default)
        write(m, fin, 100_000, fin = true)
        sendAll(m).forEach(m::onFramesAcked)
        assertEquals("DataRecvd", m.sendStateForTest(fin))
        assertEquals(0L, m.sendCapacityForTest())
        val reset = m.open(bidi = true, StreamPriority.Default)
        write(m, reset, 100_000)
        m.reset(reset, 7)
        assertEquals("ResetSent", m.sendStateForTest(reset))
        assertEquals(0L, m.sendCapacityForTest())
        m.peerResetStreamAt = true
        val at = m.open(bidi = true, StreamPriority.Default)
        write(m, at, 100_000)
        val sent = sendAll(m)
        m.resetAt(at, 7, 50_000)
        assertTrue(m.sendCapacityForTest() >= 50_000, "the reliable bytes are still delivered")
        sent.forEach(m::onFramesAcked)
        assertEquals("ResetSent", m.sendStateForTest(at))
        assertEquals(0L, m.sendCapacityForTest())
        assertNull(m.invariantViolationForTest())
    }

    /** A late acknowledgement or loss of a finished or reset stream meets no ring and changes nothing. */
    @Test fun lateReportsOfADoneStreamChangeNothing() {
        for (how in 0..2) {
            val m = manager()
            m.peerResetStreamAt = true
            val id = m.open(bidi = true, StreamPriority.Default)
            write(m, id, 50_000, fin = how == 0)
            val sent = sendAll(m)
            when (how) {
                0 -> sent.forEach(m::onFramesAcked)
                1 -> m.reset(id, 7)
                else -> m.resetAt(id, 7, 0)
            }
            sent.forEach(m::onFramesLost)
            sent.forEach(m::onFramesAcked)
            assertEquals(0, sendAll(m).size)
            assertEquals(0L, m.sendBufferedBytes)
            assertEquals(0L, m.sendCapacityForTest())
            assertNull(m.invariantViolationForTest())
        }
    }

    /** Within the budget a stream that drains keeps its ring for the next burst. */
    @Test fun aDrainedStreamKeepsItsRingWithinTheBudget() {
        val m = manager()
        val id = m.open(bidi = true, StreamPriority.Default)
        write(m, id, 200_000)
        sendAll(m).forEach(m::onFramesAcked)
        assertTrue(m.sendCapacityForTest() >= 200_000)
    }

    /** Streams that end give back what they counted: also after many of them a drained one keeps its ring. */
    @Test fun finishedStreamsReturnTheirShareOfTheBudget() {
        val m = manager(1L shl 20)
        m.applyPeerParameters(1L shl 30, 1L shl 30, 1L shl 30, 1000, 1000)
        repeat(200) {
            val id = m.open(bidi = false, StreamPriority.Default)
            write(m, id, 100_000, fin = it % 2 == 0)
            if (it % 2 == 0) sendAll(m).forEach(m::onFramesAcked) else m.reset(id, 1)
            assertNull(m.invariantViolationForTest())
        }
        val id = m.open(bidi = false, StreamPriority.Default)
        write(m, id, 200_000)
        sendAll(m).forEach(m::onFramesAcked)
        assertTrue(m.sendCapacityForTest() >= 200_000, "the budget leaked: ${m.sendCapacityForTest()}")
    }

    /** A rejected 0-RTT drops the streams with their rings. */
    @Test fun negative_aRejectedZeroRttReturnsTheRings() {
        val m = manager()
        write(m, m.open(bidi = true, StreamPriority.Default), 100_000)
        m.resetForRejectedZeroRtt(1L shl 40, 100, 100)
        assertEquals(0L, m.sendCapacityForTest())
        assertNull(m.invariantViolationForTest())
    }

    /** Over the budget a stream that keeps a steady backlog does not copy it at every acknowledgement. */
    @Test fun negative_aBacklogOverTheBudgetIsNotCopiedAtEveryAcknowledgement() {
        val budget = SendRingBudget(1L shl 20)
        val streams = List(4) { SendStream(4L * it, StreamPriority.Default, budget) }
        val chunk = 16_384
        val data = ByteArray(chunk)
        val r = SendRange()
        var sent = 0L
        repeat(2000) { k ->
            for (s in streams) {
                s.enqueue(data, 0, chunk, false)
                assertTrue(s.nextRange(chunk, r))
                s.markSent(r.offset, r.length)
                sent += r.length
                if (k >= 40) assertEquals(chunk.toLong(), s.onAcked((k - 40L) * chunk, chunk))
            }
        }
        val moved = streams.sumOf { it.bytesMovedForTest }
        assertTrue(moved <= sent / 10, "$moved bytes copied for $sent sent")
        assertEquals(streams.sumOf { it.capacityForTest.toLong() }, budget.bytes)
        assertTrue(budget.bytes <= (1L shl 20) + 4 * 2 * 41L * chunk, "allocation ${budget.bytes}")
    }

    /** The bytes stay right through growth, shrinking and wrap-around, in any order of writes, sends, losses and acknowledgements. */
    @Test fun theBytesSurviveEveryResize() =
        forAllSeeded(300, seed = 71L) { rnd, _ ->
            val budget = SendRingBudget(4096L)
            val streams = List(3) { SendStream(4L * it, StreamPriority.Default, budget) }
            val written = List(3) { ArrayList<Byte>() }
            val inFlight = List(3) { ArrayList<Pair<Long, Int>>() }
            repeat(200) {
                val i = rnd.nextInt(3)
                val s = streams[i]
                when (rnd.nextInt(4)) {
                    0 -> {
                        val bytes = rnd.nextBytes(rnd.nextInt(1, 5000))
                        s.enqueue(bytes, 0, bytes.size, false)
                        written[i] += bytes.toList()
                    }

                    1, 2 -> {
                        val r = SendRange()
                        if (s.nextRange(rnd.nextInt(1, 1500), r)) {
                            val out = ByteArray(r.length)
                            s.copy(r.offset, out, 0, r.length)
                            assertContentEquals(written[i].subList(r.offset.toInt(), r.offset.toInt() + r.length).toByteArray(), out)
                            s.markSent(r.offset, r.length)
                            inFlight[i] += r.offset to r.length
                        }
                    }

                    else -> {
                        if (inFlight[i].isNotEmpty()) {
                            val (o, n) = inFlight[i].removeAt(rnd.nextInt(inFlight[i].size))
                            if (rnd.nextInt(3) == 0) s.onLost(o, n) else s.onAcked(o, n)
                        }
                    }
                }
                val held = streams.sumOf { it.capacityForTest.toLong() }
                assertEquals(held, budget.bytes)
                assertTrue(held <= 4096 + streams.sumOf { 2 * maxOf(it.buffered, SendStream.MIN_RING.toLong()) }, "allocation $held")
            }
        }
}
