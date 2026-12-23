// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.core

import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.SettingId
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * [H2ConnectionCore.sendMovedAt], from which a driver bounds its wait for a peer that holds a stream back: the stream's own
 * DATA frames, and its wait for its turn (RFC 9218 section 10) while the transport takes the frames that go first.
 */
class SendMovedAtTest {
    private fun peer(window: Long = 1 shl 30): RawH2Peer =
        RawH2Peer(Role.CLIENT).also {
            it.handshake(FrameEncoder.settings(intArrayOf(SettingId.INITIAL_WINDOW_SIZE), longArrayOf(window)))
            it.send(FrameEncoder.windowUpdate(0, 1 shl 30))
        }

    private fun RawH2Peer.post(): Int = core.openStream(GET, endStream = false)

    private fun RawH2Peer.offer(id: Int): Int = core.sendData(id, ByteArray(FRAME), 0, FRAME, endStream = false)

    private val out = ByteArray(FRAME + 9)

    @Test fun nothingMovedBeforeTheFirstFrameNorOnAStreamThatIsGone() {
        val p = peer()
        val id = p.post()
        p.read()
        assertEquals(Long.MIN_VALUE, p.core.sendMovedAt(id))
        assertEquals(Long.MIN_VALUE, p.core.sendMovedAt(99))
    }

    @Test fun anOwnFrameTakenMoves() {
        val p = peer()
        val id = p.post()
        p.read()
        assertEquals(FRAME, p.offer(id))
        p.now = 5 * MS
        assertEquals(out.size, p.core.poll(out, 0, p.now))
        assertEquals(5 * MS, p.core.sendMovedAt(id))
    }

    /** The turn of a frame behind another stream's moves with every output the transport took, not with one it holds. */
    @Test fun aFrameWaitingForItsTurnMovesWithTheTransport() {
        val p = peer()
        val first = p.post()
        val second = p.post()
        p.read()
        assertEquals(FRAME, p.offer(second))
        for (i in 1..3) {
            assertEquals(FRAME, p.offer(first))
            p.now = i * 10 * MS
            assertEquals(out.size, p.core.poll(out, 0, p.now)) // the first stream's frame
            // taken from the core; whether the transport took it is known only once it asks again
            assertEquals(if (i == 1) Long.MIN_VALUE else p.now, p.core.sendMovedAt(second))
        }
        p.now = 100 * MS
        p.core.onTimeout(p.now) // time alone, and a look at what to write, move nothing
        assertTrue(p.core.wantsWrite)
        assertEquals(30 * MS, p.core.sendMovedAt(second))
    }

    /**
     * A stream that waits for connection window others take first (RFC 9218 section 10) waits for its turn: it moves with their
     * DATA, as long as the peer gives window. Once the peer gives none, nothing moves; and a stream the peer gives no window
     * of its own does not move whatever the others do.
     */
    @Test fun negative_aStreamBehindOthersInTheConnectionWindowMovesWithThem() {
        val p =
            RawH2Peer(Role.CLIENT).also {
                it.handshake(FrameEncoder.settings(intArrayOf(SettingId.INITIAL_WINDOW_SIZE), longArrayOf(1L shl 24)))
            }
        val ahead = p.post()
        val behind = p.post()
        val closed = p.post()
        p.read()
        repeat(3) {
            assertEquals(FRAME, p.offer(ahead))
            p.read()
        }
        assertEquals(FRAME - 1, p.offer(ahead)) // the connection window is used up
        p.read()
        assertEquals(0, p.offer(ahead))
        assertEquals(0, p.offer(behind))
        p.core.streams
            .getValue(closed)
            .sendWindow = 0
        assertEquals(0, p.offer(closed))
        p.events()
        for (i in 1..3) {
            p.now = i * 10 * MS
            p.send(FrameEncoder.windowUpdate(0, FRAME))
            assertEquals(listOf(ahead), p.events().filterIsInstance<H2Event.WindowAvailable>().map { it.streamId })
            assertEquals(FRAME, p.offer(ahead))
            assertEquals(0, p.offer(ahead))
            p.read()
            assertEquals(p.now, p.core.sendMovedAt(behind))
            assertEquals(Long.MIN_VALUE, p.core.sendMovedAt(closed))
        }
        p.now = SECOND
        p.read()
        assertEquals(30 * MS, p.core.sendMovedAt(behind), "nothing went out since")
        // its own window closes: it no longer waits for a turn, and what it waited until then stays known
        p.send(FrameEncoder.settings(intArrayOf(SettingId.INITIAL_WINDOW_SIZE), longArrayOf(0)))
        assertEquals(0, p.offer(behind))
        assertEquals(30 * MS, p.core.sendMovedAt(behind))
    }

    /** A frame the peer gives no window does not move, however much the transport takes of the others. */
    @Test fun negative_aFrameWithoutWindowDoesNotMove() {
        val p = peer(window = FRAME.toLong())
        val first = p.post()
        val second = p.post()
        p.read()
        p.send(FrameEncoder.windowUpdate(first, 1 shl 30))
        assertEquals(FRAME, p.offer(second))
        p.send(FrameEncoder.settings(intArrayOf(SettingId.INITIAL_WINDOW_SIZE), longArrayOf(0)))
        for (i in 1..3) {
            assertEquals(FRAME, p.offer(first))
            p.now = i * 10 * MS
            p.read()
        }
        assertTrue(p.core.hasQueuedData(second))
        assertEquals(Long.MIN_VALUE, p.core.sendMovedAt(second))
        p.send(FrameEncoder.windowUpdate(second, FRAME))
        p.now = 50 * MS
        p.read()
        assertEquals(50 * MS, p.core.sendMovedAt(second), "written once the window came")
    }

    private companion object {
        const val FRAME = 16_384
    }
}
