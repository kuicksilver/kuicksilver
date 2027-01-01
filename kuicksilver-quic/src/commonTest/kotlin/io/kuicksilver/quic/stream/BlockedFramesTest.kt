// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.stream

import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.flow.RecvFlowController
import io.kuicksilver.quic.flow.SendFlowController
import io.kuicksilver.quic.flow.StreamLimits
import io.kuicksilver.quic.recovery.SentFrames
import io.kuicksilver.quic.wire.WireWriter
import io.kuicksilver.tls.TlsRole
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds

/**
 * DATA_BLOCKED / STREAM_DATA_BLOCKED / STREAMS_BLOCKED (RFC 9000 sections 4.1, 4.6, 19.12–19.14): a blocked sender reports each
 * limit once and again when that report is lost; a receiver that already granted more answers a stale report with the current
 * MAX_DATA / MAX_STREAM_DATA at once, at most once per RTT per connection or stream.
 */
class BlockedFramesTest {
    private fun manager(
        role: TlsRole = TlsRole.Client,
        peerMaxData: Long = 1L shl 40,
        streamWindow: Long = 1L shl 30,
        maxStreams: Long = 100,
    ): StreamManager {
        val m =
            StreamManager(
                role,
                QuicConfig.Default,
                RecvFlowController(786_432, 15_728_640),
                SendFlowController(peerMaxData),
                StreamLimits(role, maxStreams, maxStreams),
            )
        m.applyPeerParameters(streamWindow, streamWindow, streamWindow, maxStreams, maxStreams)
        m.now = TimeMark(1_000_000_000L)
        m.smoothedRtt = 40.milliseconds
        return m
    }

    private fun sendOnce(m: StreamManager): SentFrames? {
        val b = PacketBuffer.allocate(1200)
        try {
            val f = SentFrames()
            return if (m.writeStreamFrame(WireWriter(b, 0, 1200), f)) f else null
        } finally {
            b.close()
        }
    }

    private fun drain(m: StreamManager): List<ControlFrame> =
        generateSequence { m.takeControlFrame() }
            .map { c ->
                ControlFrame().also {
                    it.kind = c.kind
                    it.id = c.id
                    it.a = c.a
                }
            }.toList()

    private fun List<ControlFrame>.of(kind: ControlKind) = filter { it.kind == kind }

    /**
     * STREAMS_BLOCKED below the limit we granted is answered once per RTT however often it comes and whatever limits it names: the answer
     * is the same.
     */
    @Test fun repeatedStreamsBlockedIsAnsweredOncePerRtt() {
        val m = manager(TlsRole.Server)
        val t0 = TimeMark(1_000_000_000L)
        val srtt = 40.milliseconds

        fun answers(
            limit: Long,
            at: TimeMark,
            bidi: Boolean = true,
        ): Int {
            m.onStreamsBlocked(bidi, limit, at, srtt)
            return drain(m).of(if (bidi) ControlKind.MaxStreamsBidi else ControlKind.MaxStreamsUni).size
        }
        assertEquals(1, answers(5, t0))
        assertEquals(0, answers(5, t0 + 39.milliseconds), "a repeat within the RTT")
        assertEquals(0, answers(4, t0 + 39.milliseconds), "an older report within the RTT")
        assertEquals(1, answers(5, t0 + 39.milliseconds, bidi = false), "the other kind of stream has its own")
        assertEquals(0, (0L until 100).sumOf { answers(it, t0 + 39.milliseconds) }, "every limit below ours, in rising order")
        assertEquals(1, answers(6, t0 + 40.milliseconds), "an RTT after the last answer")
        assertEquals(0, answers(7, t0 + 79.milliseconds))
    }

    /**
     * The credit HTTP/3 sizes QPACK instructions by (RFC 9204 section 2.1.3): the smaller of the stream's and the
     * connection's, less what the stream holds unsent; it comes back with MAX_DATA.
     */
    @Test fun sendCreditIsTheSmallerCreditLessUnsentData() {
        val m = manager(peerMaxData = 500, streamWindow = 300)
        val id = m.open(bidi = false, StreamPriority.Default)
        assertEquals(300, m.sendCredit(id))
        m.write(id, ByteArray(100), 0, 100, false)
        assertEquals(200, m.sendCredit(id), "100 held unsent")
        sendOnce(m)
        assertEquals(200, m.sendCredit(id), "sent: 100 of the stream's 300")
        val other = m.open(bidi = false, StreamPriority.Default)
        m.write(other, ByteArray(300), 0, 300, false)
        repeat(3) { sendOnce(m) }
        assertEquals(100, m.sendCredit(id), "the connection's 500, 400 of them used")
        assertEquals(0, m.sendCredit(other))
        assertTrue(m.onMaxData(10_000) > 0)
        assertEquals(200, m.sendCredit(id))
        assertEquals(0, m.sendCredit(12_345), "no such stream")
    }

    @Test fun blockedSenderReportsDataBlockedOncePerLimit() {
        val m = manager(peerMaxData = 500)
        val id = m.open(bidi = true, StreamPriority.Default)
        m.write(id, ByteArray(3000), 0, 3000, false)
        assertEquals(500, sendOnce(m)!!.streamLength[0])
        repeat(3) { sendOnce(m) }
        assertEquals(listOf(500L), drain(m).of(ControlKind.DataBlocked).map { it.a }, "one DATA_BLOCKED at 500")
        assertTrue(m.onMaxData(1000) > 0)
        // the writer, woken, takes the new credit: no byte past it (RFC 9000 section 4.1)
        assertEquals(500, m.write(id, ByteArray(2500), 0, 2500, false))
        assertEquals(500, sendOnce(m)!!.streamLength[0])
        repeat(3) { sendOnce(m) }
        assertEquals(listOf(1000L), drain(m).of(ControlKind.DataBlocked).map { it.a }, "and one at the next limit")
    }

    @Test fun lostDataBlockedIsSentAgainWhileStillBlocked() {
        val m = manager(peerMaxData = 500)
        val id = m.open(bidi = true, StreamPriority.Default)
        m.write(id, ByteArray(3000), 0, 3000, false)
        sendOnce(m)
        sendOnce(m)
        drain(m)
        val lost = SentFrames().also { it.flags = SentFrames.DATA_BLOCKED }
        m.onFramesLost(lost)
        assertEquals(listOf(500L), drain(m).of(ControlKind.DataBlocked).map { it.a }, "the lost report goes out again")
        m.onFramesLost(lost)
        m.onFramesLost(lost)
        assertEquals(1, drain(m).of(ControlKind.DataBlocked).size, "one at a time")
        assertTrue(m.onMaxData(10_000) > 0)
        m.onFramesLost(lost)
        assertTrue(drain(m).of(ControlKind.DataBlocked).isEmpty(), "no longer blocked at 500: nothing to repeat")
    }

    @Test fun lostStreamDataBlockedIsSentAgainWhileStillBlocked() {
        val m = manager(streamWindow = 500)
        val id = m.open(bidi = true, StreamPriority.Default)
        m.write(id, ByteArray(3000), 0, 3000, false)
        sendOnce(m)
        sendOnce(m)
        sendOnce(m)
        val first = drain(m).of(ControlKind.StreamDataBlocked)
        assertEquals(listOf(id to 500L), first.map { it.id to it.a }, "one STREAM_DATA_BLOCKED at 500")
        val lost = SentFrames().also { it.addId(SentFrames.ID_STREAM_DATA_BLOCKED, id, 500) }
        m.onFramesLost(lost)
        assertEquals(listOf(id to 500L), drain(m).of(ControlKind.StreamDataBlocked).map { it.id to it.a }, "sent again")
        assertTrue(m.onMaxStreamData(id, 2000) > 0)
        m.onFramesLost(lost)
        assertTrue(drain(m).of(ControlKind.StreamDataBlocked).isEmpty(), "the limit moved on: the old report is not repeated")
    }

    @Test fun blockedReportsAreRepeatedOnlyWhileTheyHold() {
        val m = manager(peerMaxData = 400, streamWindow = 500)
        val a = m.open(bidi = true, StreamPriority.Default)
        m.write(a, ByteArray(3000), 0, 3000, false)
        repeat(3) { sendOnce(m) }
        drain(m)
        assertTrue(m.flowBlocked())
        m.repeatBlockedReports()
        assertEquals(listOf(400L), drain(m).of(ControlKind.DataBlocked).map { it.a }, "connection-blocked at 400")
        assertTrue(m.onMaxData(10_000) > 0)
        assertEquals(100, m.write(a, ByteArray(2600), 0, 2600, false), "the rest of the stream's 500")
        repeat(3) { sendOnce(m) }
        assertEquals(listOf(a to 500L), drain(m).of(ControlKind.StreamDataBlocked).map { it.id to it.a })
        m.repeatBlockedReports()
        val again = drain(m)
        assertEquals(listOf(a to 500L), again.of(ControlKind.StreamDataBlocked).map { it.id to it.a }, "stream-blocked at 500")
        assertTrue(again.of(ControlKind.DataBlocked).isEmpty(), "the connection is no longer blocked")
        assertTrue(m.onMaxStreamData(a, 5000) > 0)
        assertFalse(m.flowBlocked())
        m.repeatBlockedReports()
        assertTrue(drain(m).isEmpty())
    }

    @Test fun lostStreamsBlockedIsSentAgainWhileStillBlocked() {
        val m = manager(maxStreams = 1)
        assertTrue(m.open(bidi = true, StreamPriority.Default) >= 0)
        assertEquals(-1L, m.open(bidi = true, StreamPriority.Default))
        assertEquals(listOf(1L), drain(m).of(ControlKind.StreamsBlockedBidi).map { it.a })
        val lost = SentFrames().also { it.flags = SentFrames.STREAMS_BLOCKED_BIDI }
        m.onFramesLost(lost)
        assertEquals(listOf(1L), drain(m).of(ControlKind.StreamsBlockedBidi).map { it.a }, "sent again")
        assertTrue(m.onMaxStreams(true, 2))
        m.onFramesLost(lost)
        assertTrue(drain(m).of(ControlKind.StreamsBlockedBidi).isEmpty())
    }

    @Test fun lostUpdatesAreQueuedOncePerStream() {
        // a PTO probe requeues the frames of packets still in flight, which may be declared lost later: without merging, every
        // round multiplied the queued MAX_STREAM_DATA frames (a packet of 300 of them for one stream in the upload test)
        val m = manager(TlsRole.Server)
        recv(m, 0, ByteArray(300_000))
        m.read(0, ByteArray(300_000), 0, 300_000)
        drain(m)
        val lost =
            SentFrames().also {
                repeat(3) { _ -> it.addId(SentFrames.ID_MAX_STREAM_DATA, 0, 655_360) }
                it.flags = SentFrames.MAX_DATA
            }
        repeat(4) { m.onFramesLost(lost) }
        val queued = drain(m)
        assertEquals(1, queued.of(ControlKind.MaxStreamData).size, "one MAX_STREAM_DATA for stream 0: $queued")
        assertEquals(1, queued.of(ControlKind.MaxData).size)
    }

    @Test fun staleDataBlockedIsAnsweredWithTheCurrentMaxData() {
        val m = manager(TlsRole.Server)
        recv(m, 0, ByteArray(300_000))
        m.read(0, ByteArray(300_000), 0, 300_000)
        val limit = drain(m).of(ControlKind.MaxData).maxOf { it.a }
        assertTrue(limit > 786_432L)
        m.onDataBlocked(786_432, m.now, m.smoothedRtt)
        assertEquals(listOf(limit), drain(m).of(ControlKind.MaxData).map { it.a }, "the update the peer evidently lost, at once")
        m.now += 41.milliseconds
        m.onDataBlocked(limit, m.now, m.smoothedRtt)
        assertTrue(drain(m).isEmpty(), "blocked at what we granted: nothing to say, nothing wrong")
    }

    @Test fun staleStreamDataBlockedIsAnsweredWithTheCurrentMaxStreamData() {
        val m = manager(TlsRole.Server)
        recv(m, 0, ByteArray(300_000))
        m.read(0, ByteArray(300_000), 0, 300_000)
        val limit = drain(m).of(ControlKind.MaxStreamData).maxOf { it.a }
        m.onStreamDataBlocked(0, 524_288, m.now, m.smoothedRtt)
        assertEquals(listOf(0L to limit), drain(m).of(ControlKind.MaxStreamData).map { it.id to it.a })
        m.onStreamDataBlocked(4, 524_288, m.now, m.smoothedRtt)
        assertTrue(drain(m).of(ControlKind.MaxStreamData).isEmpty(), "another stream, not yet over its window")
    }

    @Test fun staleBlockedIsAnsweredOncePerRtt() {
        val m = manager(TlsRole.Server)
        recv(m, 0, ByteArray(300_000))
        m.read(0, ByteArray(300_000), 0, 300_000)
        drain(m)
        m.onDataBlocked(786_432, m.now, m.smoothedRtt)
        assertEquals(1, drain(m).of(ControlKind.MaxData).size)
        m.onDataBlocked(786_432, m.now, m.smoothedRtt)
        m.onDataBlocked(786_000, m.now, m.smoothedRtt)
        assertTrue(drain(m).isEmpty(), "again within the RTT: not answered")
        m.now += 41.milliseconds
        m.onDataBlocked(786_432, m.now, m.smoothedRtt)
        assertEquals(1, drain(m).of(ControlKind.MaxData).size, "an RTT later the peer may still lack the update")
        m.onStreamDataBlocked(0, 524_288, m.now, m.smoothedRtt)
        m.onStreamDataBlocked(0, 524_288, m.now, m.smoothedRtt)
        assertEquals(1, drain(m).of(ControlKind.MaxStreamData).size)
    }

    private fun recv(
        m: StreamManager,
        id: Long,
        bytes: ByteArray,
    ) {
        val b = PacketBuffer.of(bytes + ByteArray(1))
        try {
            m.onStream(id, 0, b, 0, bytes.size, false)
        } finally {
            b.close()
        }
    }

    /**
     * RFC 9000 section 3.1: "A sender MUST NOT send a STREAM or STREAM_DATA_BLOCKED frame for a stream in the "Reset Sent" state
     * or any terminal state". A stream reset while blocked by its own limit is not reported blocked again: not by the repeat
     * timer, not when the earlier STREAM_DATA_BLOCKED is lost, and a later MAX_STREAM_DATA wakes no writer of it.
     */
    @Test fun negative_resetStreamIsNeverReportedBlockedAgain() {
        val m = manager(streamWindow = 100)
        val id = m.open(bidi = true, StreamPriority.Default)
        m.write(id, ByteArray(150), 0, 150, false)
        sendOnce(m)
        sendOnce(m)
        assertEquals(listOf(100L), drain(m).of(ControlKind.StreamDataBlocked).map { it.a })
        m.reset(id, 1)
        assertEquals(1, drain(m).of(ControlKind.ResetStream).size)
        assertFalse(m.flowBlocked(), "nothing of a reset stream waits for credit")
        m.repeatBlockedReports()
        m.onFramesLost(SentFrames().also { it.addId(SentFrames.ID_STREAM_DATA_BLOCKED, id, 100) })
        assertTrue(drain(m).of(ControlKind.StreamDataBlocked).isEmpty(), "no STREAM_DATA_BLOCKED after RESET_STREAM")
        m.events.clear()
        assertTrue(m.onMaxStreamData(id, 1000) > 0)
        assertTrue(m.events.none { it is io.kuicksilver.quic.ConnectionEvent.StreamWritable }, "no data waits for the new credit")
        assertEquals(null, sendOnce(m), "no STREAM frame after RESET_STREAM")
    }

    /**
     * The same for the connection: a stream reset while it waited for MAX_DATA no longer waits, so DATA_BLOCKED is neither
     * repeated nor sent again when lost (RFC 9000 section 19.12: "A sender SHOULD send a DATA_BLOCKED frame (type=0x14) when it
     * wishes to send data but is unable to do so due to connection-level flow control"; a reset stream wishes to send nothing).
     */
    @Test fun negative_resetStreamLeavesNoDataBlockedBehind() {
        val m = manager(peerMaxData = 500)
        val id = m.open(bidi = true, StreamPriority.Default)
        m.write(id, ByteArray(3000), 0, 3000, false)
        sendOnce(m)
        sendOnce(m)
        assertEquals(listOf(500L), drain(m).of(ControlKind.DataBlocked).map { it.a })
        m.reset(id, 1)
        drain(m)
        assertFalse(m.flowBlocked())
        m.repeatBlockedReports()
        m.onFramesLost(SentFrames().also { it.flags = SentFrames.DATA_BLOCKED })
        assertTrue(drain(m).of(ControlKind.DataBlocked).isEmpty(), "nothing waits for MAX_DATA")
    }

    /** The same when the reset answers the peer's STOP_SENDING (RFC 9000 section 3.5): DATA_BLOCKED is not repeated for it. */
    @Test fun negative_stopSendingLeavesNoDataBlockedBehind() {
        val m = manager(peerMaxData = 500)
        val id = m.open(bidi = true, StreamPriority.Default)
        m.write(id, ByteArray(3000), 0, 3000, false)
        sendOnce(m)
        sendOnce(m)
        assertEquals(listOf(500L), drain(m).of(ControlKind.DataBlocked).map { it.a })
        m.onStopSending(id, 1)
        assertEquals(1, drain(m).of(ControlKind.ResetStream).size)
        assertFalse(m.flowBlocked(), "STOP_SENDING answered: nothing waits for MAX_DATA")
        m.repeatBlockedReports()
        m.onFramesLost(SentFrames().also { it.flags = SentFrames.DATA_BLOCKED })
        assertTrue(drain(m).of(ControlKind.DataBlocked).isEmpty())
    }

    /**
     * RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset section 3) whose reliable bytes were all sent: nothing of the stream
     * waits for MAX_DATA any more, so DATA_BLOCKED is not repeated for it. A write takes no byte past the connection's credit,
     * so a reliable size above it (700) is cut to the 500 bytes written, which were sent: nothing waits either.
     */
    @Test fun negative_resetAtWithEveryReliableByteSentLeavesNoDataBlocked() {
        for (reliable in listOf(500L, 700L)) {
            val m = manager(peerMaxData = 500)
            m.peerResetStreamAt = true
            val id = m.open(bidi = false, StreamPriority.Default)
            m.write(id, ByteArray(3000), 0, 3000, false)
            sendOnce(m)
            sendOnce(m)
            assertEquals(listOf(500L), drain(m).of(ControlKind.DataBlocked).map { it.a })
            m.resetAt(id, 5, reliable)
            drain(m)
            assertFalse(m.flowBlocked(), "reliable size $reliable, 500 bytes sent")
            m.repeatBlockedReports()
            assertTrue(drain(m).of(ControlKind.DataBlocked).isEmpty(), "reliable size $reliable")
        }
    }

    /** [StreamManager.sendCredit] is 0 for a stream that cannot send, a reset one included (no write is taken after a reset). */
    @Test fun negative_resetStreamHasNoSendCredit() {
        val m = manager(streamWindow = 1000)
        val id = m.open(bidi = true, StreamPriority.Default)
        m.write(id, ByteArray(150), 0, 150, false)
        sendOnce(m)
        m.reset(id, 1)
        assertEquals(0L, m.sendCredit(id))
    }
}
