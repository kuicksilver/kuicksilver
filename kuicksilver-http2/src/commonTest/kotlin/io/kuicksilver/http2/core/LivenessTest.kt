// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.core

import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.frame.Frame
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.SettingId
import io.kuicksilver.http2.http2Settings
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.seconds

/**
 * The two rules a driver's loops rest on ([io.kuicksilver.http2.runtime.H2Runtime]): its writer sleeps only while
 * [H2ConnectionCore.wantsWrite] is false, and its timer only while [H2ConnectionCore.nextTimeout] is ahead of the clock.
 * So the core must never want a write that [H2ConnectionCore.poll] does not make ([assertWriterCanSleep]), and never
 * report a deadline that [H2ConnectionCore.onTimeout] leaves in the past ([assertTimerCanSleep]).
 */
class LivenessTest {
    private val frame = 16_384

    /** A server core with one request open and answered, its windows large. */
    private fun serverWithResponse(): RawH2Peer {
        val peer = RawH2Peer(Role.SERVER)
        peer.handshake(FrameEncoder.settings(intArrayOf(SettingId.INITIAL_WINDOW_SIZE), longArrayOf(1L shl 24)))
        peer.send(FrameEncoder.windowUpdate(0, (1 shl 24) - 65_535))
        peer.send(peer.headers(1))
        peer.events()
        peer.core.sendHeaders(1, OK, endStream = false)
        return peer
    }

    /** Stream 1's writer was told to hand over its next frame and has not yet: the other streams wait for it a moment. */
    private fun RawH2Peer.inRefillGrace() {
        assertEquals(frame, core.sendData(1, ByteArray(2 * frame), 0, 2 * frame, endStream = false))
        assertEquals(0, core.sendData(1, ByteArray(frame), 0, frame, endStream = false), "one frame at a time")
        assertEquals(1, read().filterIsInstance<Frame.Data>().size)
        assertEquals(listOf(1), events().filterIsInstance<H2Event.WindowAvailable>().map { it.streamId })
        assertEquals(now + H2ConnectionCore.REFILL_GRACE_NANOS, core.nextTimeout(), "the grace is a deadline")
    }

    @Test fun aRefillGraceThatPassedIsOverAfterOnTimeout() {
        val peer = serverWithResponse()
        peer.inRefillGrace()
        peer.now += H2ConnectionCore.REFILL_GRACE_NANOS + 1
        peer.core.onTimeout(peer.now)
        peer.core.assertTimerCanSleep(peer.now)
    }

    /** As above with other output queued, which is all a look at what to write finds before it reaches the DATA. */
    @Test fun aRefillGraceThatPassedIsOverAfterOnTimeoutWithControlFramesQueued() {
        val peer = serverWithResponse()
        peer.inRefillGrace()
        peer.send(FrameEncoder.ping(false, 7)) // its answer is queued and not written
        assertTrue(peer.core.wantsWrite)
        peer.now += H2ConnectionCore.REFILL_GRACE_NANOS + 1
        peer.core.onTimeout(peer.now)
        peer.core.assertTimerCanSleep(peer.now)
        // and again, as a timer that is not told of anything new does
        peer.now += 10 * MS
        peer.core.onTimeout(peer.now)
        peer.core.assertTimerCanSleep(peer.now)
    }

    /** The streams that waited for the writer go on once its grace is over, whoever notices it: here the timer. */
    @Test fun theStreamsBehindAGraceGoOnWhenTheTimerEndsIt() {
        val peer = serverWithResponse()
        peer.send(peer.headers(3))
        peer.events()
        peer.core.sendHeaders(3, OK, endStream = false)
        peer.core.setPriority(1, urgency = 0, incremental = false)
        peer.core.setPriority(3, urgency = 7, incremental = false)
        assertEquals(frame, peer.core.sendData(3, ByteArray(frame), 0, frame, endStream = true))
        peer.inRefillGrace() // stream 3's frame waits behind stream 1's writer
        peer.now += H2ConnectionCore.REFILL_GRACE_NANOS + 1
        peer.core.onTimeout(peer.now)
        assertTrue(peer.core.wantsWrite, "stream 3's DATA is due")
        assertEquals(listOf(3), peer.read().filterIsInstance<Frame.Data>().map { it.streamId })
        peer.core.assertWriterCanSleep()
        peer.core.assertTimerCanSleep(peer.now)
    }

    /** A response head queued for a stream the client reset, then the connection's graceful end: nothing is left to write. */
    @Test fun aFinishedConnectionWantsNoWriteForAResetStreamsHead() {
        val peer = RawH2Peer(Role.SERVER)
        peer.handshake()
        peer.send(peer.headers(1))
        peer.events()
        peer.core.sendHeaders(1, OK, endStream = true) // queued, not written
        peer.send(FrameEncoder.goAway(1, Http2ErrorCode.NO_ERROR.code, ByteArray(0)), FrameEncoder.rstStream(1, Http2ErrorCode.CANCEL.code))
        peer.events()
        peer.core.release(1)
        assertTrue(peer.core.isClosed, "GOAWAY and no streams left")
        peer.read()
        peer.core.assertWriterCanSleep()
    }

    /** Stream credit queued for a response that then ended, and the server's GOAWAY: nothing is left to write (a client). */
    @Test fun aFinishedConnectionWantsNoWriteForAnEndedStreamsCredit() {
        val peer = RawH2Peer(Role.CLIENT)
        peer.handshake()
        val id = peer.core.openStream(GET, endStream = true)
        peer.read()
        peer.send(peer.headers(id, OK, endStream = false))
        // content read until a quarter of the stream window is used: a WINDOW_UPDATE for the stream is due
        var frames = 0
        while (peer.core.creditReady.isEmpty() && frames++ < 64) {
            peer.send(peer.data(id, frame))
            peer.events()
            peer.core.consumed(id, frame.toLong(), peer.now)
        }
        assertEquals(1, peer.core.creditReady.size, "stream credit is queued")
        peer.send(peer.data(id, 1, endStream = true))
        peer.events()
        peer.core.release(id)
        peer.send(FrameEncoder.goAway(id, Http2ErrorCode.NO_ERROR.code, ByteArray(0)))
        peer.events()
        assertTrue(peer.core.isClosed, "GOAWAY and no streams left")
        peer.read()
        peer.core.assertWriterCanSleep()
    }

    /** What a finished connection still had to write (the GOAWAY of its own shutdown) goes out; then it is quiet. */
    @Test fun aFinishedConnectionStillWritesItsGoAway() {
        val peer = RawH2Peer(Role.SERVER)
        peer.handshake()
        peer.core.goAway(Http2ErrorCode.NO_ERROR, ByteArray(0), graceful = false, peer.now)
        assertTrue(peer.core.isClosed)
        assertTrue(peer.core.wantsWrite, "the GOAWAY is still to be written")
        assertEquals(1, peer.read().filterIsInstance<Frame.GoAway>().size)
        peer.core.assertWriterCanSleep()
    }

    // ---- deadlines that cannot be reached ----

    private fun settings(
        ack: Duration = 10.seconds,
        block: Duration = 10.seconds,
    ) = http2Settings {
        settingsAckTimeout = ack
        maxHeaderBlockTime = block
    }

    /** RFC 9113 section 6.5.3 leaves the time to the endpoint: an infinite one is no deadline, not one that passed. */
    @Test fun anInfiniteSettingsAckTimeoutIsNoDeadline() {
        for (timeout in listOf(Duration.INFINITE, (200 * 365).days)) {
            for (start in listOf(1L, Long.MAX_VALUE / 2)) {
                val peer = RawH2Peer(Role.SERVER, settings(ack = timeout), now = start)
                peer.send(io.kuicksilver.http2.frame.H2.PREFACE, FrameEncoder.settings(IntArray(0), LongArray(0)))
                peer.read() // our SETTINGS are written: the acknowledgement is awaited from now
                peer.core.assertTimerCanSleep(peer.now)
                peer.now += SECOND
                peer.core.onTimeout(peer.now)
                assertFalse(peer.core.isClosed, "$timeout from $start: ${peer.goAway()?.debug?.decodeToString()}")
                peer.core.assertTimerCanSleep(peer.now)
            }
        }
    }

    @Test fun anInfiniteFieldBlockTimeIsNoDeadline() {
        for (time in listOf(Duration.INFINITE, (200 * 365).days)) {
            for (start in listOf(1L, Long.MAX_VALUE / 2)) {
                val peer = RawH2Peer(Role.SERVER, settings(block = time), now = start)
                peer.handshake()
                peer.send(peer.headers(1, endHeaders = false)) // the block stays open
                peer.core.assertTimerCanSleep(peer.now)
                peer.now += SECOND
                peer.core.onTimeout(peer.now)
                assertFalse(peer.core.isClosed, "$time from $start")
                peer.core.assertTimerCanSleep(peer.now)
            }
        }
    }

    /** The second step of a graceful GOAWAY waits for its PING, however long `settingsAckTimeout` is. */
    @Test fun aGracefulGoAwayWithAnInfiniteTimeoutWaitsForItsPing() {
        for (timeout in listOf(Duration.INFINITE, (200 * 365).days)) {
            val peer = RawH2Peer(Role.SERVER, settings(ack = timeout), now = Long.MAX_VALUE / 2)
            peer.handshake()
            peer.send(peer.headers(1))
            peer.core.goAway(Http2ErrorCode.NO_ERROR, ByteArray(0), graceful = true, peer.now)
            peer.core.assertTimerCanSleep(peer.now)
            peer.now += SECOND
            peer.core.onTimeout(peer.now)
            peer.core.assertTimerCanSleep(peer.now)
            assertEquals(listOf(Int.MAX_VALUE), peer.read().filterIsInstance<Frame.GoAway>().map { it.lastStreamId }, "the first step only")
        }
    }

    /** The finite defaults still fire. */
    @Test fun negative_finiteDeadlinesStillFire() {
        val peer = RawH2Peer(Role.SERVER, settings(ack = 3.seconds))
        peer.send(io.kuicksilver.http2.frame.H2.PREFACE, FrameEncoder.settings(IntArray(0), LongArray(0)))
        peer.read()
        assertEquals(3 * SECOND, peer.core.nextTimeout())
        peer.now = 3 * SECOND
        peer.core.onTimeout(peer.now)
        peer.assertConnectionError(Http2ErrorCode.SETTINGS_TIMEOUT)
        assertNull(peer.core.nextTimeout())
    }
}

/** The writer's rule: after [H2ConnectionCore.poll] returned 0 there is nothing the core wants written. */
internal fun H2ConnectionCore.assertWriterCanSleep() {
    assertFalse(wantsWrite, "the core wants a write that poll does not make (closed=$isClosed)")
}

/** The timer's rule: after [H2ConnectionCore.onTimeout] at [now] no deadline is left at or before [now]. */
internal fun H2ConnectionCore.assertTimerCanSleep(now: Long) {
    if (isClosed) return
    val t = nextTimeout() ?: return
    assertTrue(t > now, "a deadline ${now - t} ns in the past that onTimeout does not take")
}
