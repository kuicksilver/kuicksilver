// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.flow

import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.TimeMark
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds

/**
 * The auto-tuning of the connection's receive window follows what the application reads, whatever credit
 * [RecvFlowController.makeRoom] gave past the data that waits: a reader that lags behind the arrival gets a window that
 * grows as fast as with credit for the reading alone. The time is counted, never waited for.
 */
class RecvWindowTuningTest {
    private val initial = QuicConfig.Default.initialConnectionWindow
    private val max = QuicConfig.Default.maxConnectionWindow

    private class Flight(
        val at: Long,
        val value: Long,
    )

    private class Download(
        val millis: Long,
        val window: Long,
    )

    /**
     * [total] bytes from a server at 1 Gbit/s that only the connection window holds back, [rttMillis] away, to an
     * application that empties what arrived every [readEvery] ms; with [room] as a client's connection, else with credit
     * for its reading alone.
     */
    private fun download(
        room: Boolean,
        rttMillis: Long,
        readEvery: Long,
        total: Long = 60_000_000,
    ): Download {
        val w = RecvFlowController(initial, max)
        val chunk = 16_384L
        val down = ArrayDeque<Flight>()
        val up = ArrayDeque<Flight>()
        var credit = initial
        var sent = 0L
        var received = 0L
        var consumed = 0L
        var budget = 0L
        var now = 0L

        fun advertise(limit: Long) {
            if (limit >= 0) up.addLast(Flight(now + rttMillis / 2, limit))
        }
        while (consumed < total) {
            while (up.isNotEmpty() && up.first().at <= now) credit = maxOf(credit, up.removeFirst().value)
            budget = minOf(budget + 125_000, 125_000 + chunk)
            while (true) {
                val n = minOf(chunk, credit - sent)
                if (n == 0L || budget < n) break
                budget -= n
                sent += n
                down.addLast(Flight(now + rttMillis / 2, n))
            }
            while (down.isNotEmpty() && down.first().at <= now) {
                received += down.removeFirst().value
                w.onData(received)
                if (room) advertise(w.makeRoom(received))
            }
            if (now % readEvery == 0L) {
                while (consumed < received) {
                    val n = minOf(chunk, received - consumed)
                    consumed += n
                    advertise(w.onConsumed(n, TimeMark(now * 1_000_000), rttMillis.milliseconds))
                    if (room) advertise(w.makeRoom(received))
                }
            }
            now++
            assertTrue(now < 60_000, "the download goes on: $consumed of $total")
        }
        return Download(now, w.window)
    }

    @Test fun negative_creditPastUnreadDataDoesNotSlowTheWindowsGrowth() {
        for (rtt in listOf(20L, 50L, 150L)) {
            for (readEvery in listOf(1L, 10L, 20L, 50L, 100L)) {
                val alone = download(room = false, rtt, readEvery)
                val withRoom = download(room = true, rtt, readEvery)
                val row = "RTT $rtt ms, a read every $readEvery ms: ${withRoom.millis} ms, ${alone.millis} ms for reading alone"
                assertTrue(withRoom.millis <= alone.millis, row)
            }
        }
    }

    /**
     * The same reads at the same times: the same window, whatever [RecvFlowController.makeRoom] gave in between, with the
     * floor and the lower bound that follow the stream windows moving too. What the peer was told is the limit it is held to.
     */
    @Test fun negative_theSameReadingGivesTheSameConnectionWindow() {
        for (seed in 0 until 200) {
            val random = Random(seed)
            val alone = RecvFlowController(initial, max)
            val withRoom = RecvFlowController(initial, max)
            val rtt = (if (seed % 2 == 0) 50 else 1).milliseconds
            var now = 0L
            var received = 0L
            var consumed = 0L
            var told = initial

            fun tell(limit: Long) {
                if (limit < 0) return
                assertTrue(limit > told, "seed $seed: an update raises the limit: $limit after $told")
                told = limit
            }

            fun both(change: RecvFlowController.() -> Boolean) {
                alone.change()
                if (withRoom.change()) tell(withRoom.limit)
            }
            repeat(400) {
                now += random.nextLong(30_000_000)
                repeat(random.nextInt(20)) {
                    received += minOf(alone.limit - received, random.nextLong(1, 16_385))
                    alone.onData(received)
                    withRoom.onData(received)
                    tell(withRoom.makeRoom(received))
                }
                val read = random.nextLong(received - consumed + 1)
                consumed += read
                alone.onConsumed(read, TimeMark(now), rtt)
                tell(withRoom.onConsumed(read, TimeMark(now), rtt))
                tell(withRoom.makeRoom(received))
                when (random.nextInt(40)) {
                    0 -> random.nextLong(max * 3 / 2).let { w -> both { ensureWindowAtLeast(minOf(w, withRoom.window * 3 / 2)) } }
                    1 -> random.nextLong(max * 3 / 2).let { w -> both { setFloor(w) } }
                    2 -> both { setFloor(0) }
                }
                assertEquals(withRoom.limit, told, "seed $seed: the limit is what the peer was told")
                assertEquals(alone.window, withRoom.window, "seed $seed: the window")
                assertTrue(withRoom.limit >= alone.limit, "seed $seed: never less credit than for the reading alone")
                assertTrue(withRoom.limit <= consumed + max, "seed $seed: credit and unread data within the largest window")
            }
        }
    }

    @Test fun negative_roomStaysWithinTheLargestWindowAndTheVarintRange() {
        val c = RecvFlowController(1_000_000, 2_000_000)
        assertEquals(-1L, c.makeRoom(749_999), "more than a quarter is left")
        assertEquals(1_750_000L, c.makeRoom(750_000))
        assertEquals(2_000_000L, c.makeRoom(1_500_000), "the largest window")
        assertEquals(-1L, c.makeRoom(2_000_000), "nothing was read")
        // what one stream's reader took goes back once the peer has next to nothing left, not in tiny steps
        assertEquals(-1L, c.onConsumed(100, TimeMark(1), 10.milliseconds))
        assertEquals(-1L, c.makeRoom(2_000_000))
        assertEquals(-1L, c.onConsumed(924, TimeMark(1), 10.milliseconds))
        assertEquals(2_001_024L, c.makeRoom(2_000_000))
        // a window may be as small as a byte
        for (w in 1L..5L) {
            val tiny = RecvFlowController(w, 100)
            for (received in 1L..100L) {
                tiny.onData(received)
                tiny.makeRoom(received)
            }
            assertEquals(100L, tiny.limit, "window $w")
        }
        val big = 1L shl 60
        val far = RecvFlowController(big, big)
        far.onConsumed(MAX_LIMIT - 100, TimeMark(1), 10.milliseconds)
        assertEquals(-1L, far.makeRoom(MAX_LIMIT - 1))
        assertEquals(MAX_LIMIT, far.limit)
        val wide = RecvFlowController(big, 1L shl 61)
        var received = 0L
        while (wide.limit < MAX_LIMIT) {
            received = wide.limit
            wide.onConsumed(received - wide.consumedForTest, TimeMark(1), 10.milliseconds)
            wide.makeRoom(received)
        }
        assertEquals(MAX_LIMIT, wide.limit, "MAX_DATA carries at most 2^62-1")
    }
}
