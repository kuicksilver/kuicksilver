// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.stream

import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.flow.RecvFlowController
import io.kuicksilver.quic.flow.SendFlowController
import io.kuicksilver.quic.flow.StreamLimits
import io.kuicksilver.quic.recovery.SentFrames
import io.kuicksilver.quic.wire.WireWriter
import io.kuicksilver.tls.TlsRole
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A FIN that was sent and lost is a retransmission (RFC 9000 section 13.3: "Endpoints SHOULD prioritize retransmission of data over
 * sending new data, unless priorities specified by the application indicate otherwise"), and one that was acknowledged is never sent
 * again (section 3.3: "A sender MUST NOT send any of these frames from a terminal state ("Data Recvd" or "Reset Recvd")").
 */
class LostFinTest {
    private fun manager(): StreamManager =
        StreamManager(
            TlsRole.Client,
            QuicConfig.Default,
            RecvFlowController(786_432, 15_728_640),
            SendFlowController(1L shl 40),
            StreamLimits(TlsRole.Client, 100, 100),
        ).also { it.applyPeerParameters(1L shl 30, 1L shl 30, 1L shl 30, 100, 100) }

    private fun sendOnce(
        m: StreamManager,
        retransmitOnly: Boolean = false,
    ): SentFrames? {
        val b = PacketBuffer.allocate(1200)
        try {
            val f = SentFrames()
            return if (m.writeStreamFrame(WireWriter(b, 0, 1200), f, retransmitOnly = retransmitOnly)) f else null
        } finally {
            b.close()
        }
    }

    /** What the one STREAM frame of [this] carries: the stream, its offset, its length and the FIN. */
    private fun SentFrames.frame(): List<Any> {
        assertEquals(1, streamCount)
        return listOf(streamId[0], streamOffset[0], streamLength[0], streamFin[0])
    }

    private fun open(
        m: StreamManager,
        bytes: Int,
        fin: Boolean,
        bidi: Boolean = true,
        priority: StreamPriority = StreamPriority.Default,
    ): Long = m.open(bidi, priority).also { m.write(it, ByteArray(bytes), 0, bytes, fin) }

    @Test fun negative_anAcknowledgedFinIsNotSentAgain() {
        for (bytes in listOf(0, 10)) {
            val m = manager()
            val id = open(m, bytes, fin = true)
            val f = sendOnce(m)!!
            m.onFramesLost(f) // a PTO queues it again, or loss detection declares it lost
            m.onFramesAcked(f) // and the acknowledgment of the original comes after all
            assertEquals("DataRecvd", m.sendStateForTest(id))
            assertFalse(m.hasStreamData(), "$bytes bytes: nothing waits")
            assertNull(sendOnce(m), "$bytes bytes: no STREAM frame from a terminal state")
        }
    }

    /** One ACK frame: loss detection reports the original lost before the acknowledged copy. */
    @Test fun negative_aFinWhoseCopyWasAcknowledgedIsNotSentAgain() {
        val m = manager()
        val id = open(m, 10, fin = true)
        val original = sendOnce(m)!!
        m.onFramesLost(original)
        val bytes = sendOnce(m)!!
        val fin = sendOnce(m)!!
        assertEquals(listOf<Any>(id, 0L, 10, false), bytes.frame())
        assertEquals(listOf<Any>(id, 10L, 0, true), fin.frame())
        m.onFramesLost(original)
        m.onFramesAcked(bytes)
        m.onFramesAcked(fin)
        assertEquals("DataRecvd", m.sendStateForTest(id))
        assertNull(sendOnce(m))
        m.onFramesLost(fin) // and a copy declared lost later changes nothing
        assertNull(sendOnce(m))
    }

    /** The FIN was acknowledged, the bytes before it were not: they go again, alone. */
    @Test fun negative_lostBytesOfAStreamWhoseFinArrivedGoWithoutIt() {
        val m = manager()
        val id = open(m, 10, fin = false)
        val bytes = sendOnce(m)!!
        m.write(id, ByteArray(0), 0, 0, fin = true)
        val fin = sendOnce(m)!!
        m.onFramesLost(fin)
        m.onFramesLost(bytes)
        m.onFramesAcked(fin)
        val again = sendOnce(m)!!
        assertEquals(listOf<Any>(id, 0L, 10, false), again.frame())
        assertNull(sendOnce(m), "the FIN is not repeated")
        m.onFramesAcked(again)
        assertEquals("DataRecvd", m.sendStateForTest(id))
    }

    @Test fun negative_aLostFinGoesBeforeNewDataOfTheSameUrgency() {
        for (incremental in listOf(false, true)) {
            for (bytes in listOf(0, 10)) {
                val m = manager()
                val p = StreamPriority(3, incremental)
                val first = m.open(bidi = true, p)
                val second = open(m, bytes, fin = true, priority = p)
                val f = sendOnce(m)!!
                assertEquals(listOf<Any>(second, 0L, bytes, true), f.frame())
                m.write(first, ByteArray(100_000), 0, 100_000, fin = false)
                m.onFramesLost(f)
                if (bytes > 0) assertEquals(listOf<Any>(second, 0L, bytes, false), sendOnce(m)!!.frame())
                assertEquals(listOf<Any>(second, bytes.toLong(), 0, true), sendOnce(m)!!.frame(), "incremental $incremental, $bytes bytes")
                assertEquals(first, sendOnce(m)!!.streamId[0])
            }
        }
    }

    /** Priorities the application set still come first (section 13.3, "unless priorities specified by the application ..."). */
    @Test fun aLostFinWaitsForMoreUrgentData() {
        val m = manager()
        val urgent = m.open(bidi = true, StreamPriority(1))
        val other = open(m, 0, fin = true, priority = StreamPriority(5))
        val f = sendOnce(m)!!
        m.write(urgent, ByteArray(10), 0, 10, fin = false)
        m.onFramesLost(f)
        assertEquals(urgent, sendOnce(m)!!.streamId[0])
        assertEquals(other, sendOnce(m)!!.streamId[0])
    }

    /** The probe's pass over retransmissions takes a FIN that has to go again, and never one that was not sent yet. */
    @Test fun negative_theRetransmissionPassTakesALostFinOnly() {
        val m = manager()
        val id = open(m, 0, fin = true)
        assertNull(sendOnce(m, retransmitOnly = true), "a first FIN is new")
        val f = sendOnce(m)!!
        assertNull(sendOnce(m, retransmitOnly = true), "in flight")
        m.onFramesLost(f)
        assertEquals(listOf<Any>(id, 0L, 0, true), sendOnce(m, retransmitOnly = true)!!.frame())
        assertNull(sendOnce(m, retransmitOnly = true), "once")
        m.onFramesLost(f)
        m.onFramesAcked(f)
        assertNull(sendOnce(m, retransmitOnly = true), "acknowledged")
    }

    /** A FIN needs no credit: it goes again with the stream's and the connection's credit used up. */
    @Test fun aLostFinNeedsNoCredit() {
        val m =
            StreamManager(
                TlsRole.Client,
                QuicConfig.Default,
                RecvFlowController(786_432, 15_728_640),
                SendFlowController(10),
                StreamLimits(TlsRole.Client, 100, 100),
            ).also { it.applyPeerParameters(10, 10, 10, 100, 100) }
        val id = open(m, 10, fin = true)
        val f = sendOnce(m)!!
        m.onFramesLost(f)
        assertEquals(listOf<Any>(id, 0L, 10, false), sendOnce(m)!!.frame())
        assertEquals(listOf<Any>(id, 10L, 0, true), sendOnce(m)!!.frame())
    }

    /** A reset after the loss takes the FIN with it: neither RESET_STREAM nor RESET_STREAM_AT is followed by one. */
    @Test fun negative_aResetDropsALostFin() {
        for (at in listOf(false, true)) {
            val m = manager()
            m.peerResetStreamAt = true
            val id = open(m, 10, fin = true)
            val f = sendOnce(m)!!
            m.onFramesLost(f)
            if (at) m.resetAt(id, 7, 0) else m.reset(id, 7)
            assertNull(sendOnce(m), "at=$at")
            m.onFramesLost(f)
            assertNull(sendOnce(m), "at=$at: lost again")
            assertNull(sendOnce(m, retransmitOnly = true), "at=$at")
        }
    }

    /** The stream leaves the schedule with its FIN acknowledged, also as a tunnel or a group's only member. */
    @Test fun negative_anAcknowledgedFinLeavesNoScheduledStream() {
        val m = manager()
        val tunnel = open(m, 5, fin = true)
        m.markTunnel(tunnel)
        val f = sendOnce(m)!!
        m.onFramesLost(f)
        m.onFramesAcked(f)
        val other = open(m, 5, fin = false)
        assertEquals(other, sendOnce(m)!!.streamId[0])
        assertNull(sendOnce(m))
        assertTrue(!m.hasStreamData())
        assertNull(m.invariantViolationForTest())
    }
}
