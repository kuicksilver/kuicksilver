// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.core

import io.kuicksilver.http2.Http2Settings
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The auto-tuning of the connection's receive window follows what the application reads, whatever credit
 * [RecvWindow.makeRoom] gave past the content that waits: a reader that lags behind the arrival gets a window that grows
 * as fast as with credit for reading alone. The time is counted, never waited for.
 */
class RecvWindowTuningTest {
    private val initial = Http2Settings.Default.initialConnectionWindow.toLong()
    private val max = Http2Settings.Default.maxConnectionWindow.toLong()

    private class Flight(
        val at: Long,
        val bytes: Long,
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
        val w = RecvWindow(initial, max)
        val frame = 16_384L
        val down = ArrayDeque<Flight>()
        val up = ArrayDeque<Flight>()
        var credit = initial
        var budget = 0L
        var now = 0L

        fun grant(bytes: Int) {
            if (bytes > 0) up.addLast(Flight(now + rttMillis / 2, bytes.toLong()))
        }
        while (w.consumed < total) {
            while (up.isNotEmpty() && up.first().at <= now) credit += up.removeFirst().bytes
            budget = minOf(budget + 125_000, 125_000 + frame)
            while (true) {
                val n = minOf(frame, credit)
                if (n == 0L || budget < n) break
                budget -= n
                credit -= n
                down.addLast(Flight(now + rttMillis / 2, n))
            }
            while (down.isNotEmpty() && down.first().at <= now) {
                assertTrue(w.onData(down.removeFirst().bytes.toInt()), "content within the limit")
                if (room) grant(w.makeRoom())
            }
            if (now % readEvery == 0L) {
                while (w.consumed < w.received) {
                    grant(w.onConsumed(minOf(frame, w.received - w.consumed), now * MS, rttMillis * MS) + if (room) w.makeRoom() else 0)
                }
            }
            now++
            assertTrue(now < 60_000, "the download goes on: ${w.consumed} of $total")
        }
        return Download(now, w.window)
    }

    @Test
    fun negative_creditPastUnreadContentDoesNotSlowTheWindowsGrowth() {
        for (rtt in listOf(20L, 50L, 150L)) {
            for (readEvery in listOf(1L, 10L, 20L, 50L, 100L)) {
                val alone = download(room = false, rtt, readEvery)
                val withRoom = download(room = true, rtt, readEvery)
                val row = "RTT $rtt ms, a read every $readEvery ms: ${withRoom.millis} ms, ${alone.millis} ms for reading alone"
                assertTrue(withRoom.millis <= alone.millis, row)
            }
        }
    }

    /** The same reads at the same times: the same window, whatever [RecvWindow.makeRoom] gave in between. */
    @Test
    fun negative_theSameReadingGivesTheSameWindow() {
        for (seed in 0 until 200) {
            val random = Random(seed)
            val alone = RecvWindow(initial, max)
            val withRoom = RecvWindow(initial, max)
            var now = 0L
            val rtt = (if (seed % 2 == 0) 50 else 1) * MS
            var granted = initial
            repeat(400) {
                now += random.nextLong(30 * MS)
                repeat(random.nextInt(20)) {
                    val n = minOf(alone.limit - alone.received, random.nextLong(1, 16_385)).toInt()
                    assertTrue(alone.onData(n))
                    assertTrue(withRoom.onData(n))
                    granted += withRoom.makeRoom()
                }
                val read = random.nextLong(alone.received - alone.consumed + 1)
                alone.onConsumed(read, now, rtt)
                granted += maxOf(withRoom.onConsumed(read, now, rtt) + withRoom.makeRoom(), 0)
                assertEquals(granted, withRoom.limit, "seed $seed: the limit is what the peer was given")
                assertEquals(alone.window, withRoom.window, "seed $seed: the window")
                assertTrue(withRoom.limit >= alone.limit, "seed $seed: never less credit than for the reading alone")
                assertTrue(withRoom.limit <= withRoom.consumed + max, "seed $seed: credit and unread content within the largest window")
            }
        }
    }
}
