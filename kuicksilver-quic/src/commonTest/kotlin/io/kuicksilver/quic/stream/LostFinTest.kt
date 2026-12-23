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
 * A FIN that was acknowledged is never sent again (RFC 9000 section 3.3: "A sender MUST NOT send any of these frames from a terminal
 * state ("Data Recvd" or "Reset Recvd")").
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

    private fun sendOnce(m: StreamManager): SentFrames? {
        val b = PacketBuffer.allocate(1200)
        try {
            val f = SentFrames()
            return if (m.writeStreamFrame(WireWriter(b, 0, 1200), f)) f else null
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
    ): Long = m.open(bidi, StreamPriority.Default).also { m.write(it, ByteArray(bytes), 0, bytes, fin) }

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
