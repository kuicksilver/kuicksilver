// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.core

import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.frame.Frame
import io.kuicksilver.http2.http2Settings
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The connection's receive window with content nobody reads (RFC 9113 section 5.2): on a client, responses the
 * application leaves unread do not take the credit the connection's other streams need, up to `maxConnectionWindow`
 * unread in all; on a server the window follows the application's reading alone, since the peer opens the streams.
 */
class UnreadContentCreditTest {
    private val frame = 16_384

    /** A client core whose raw server answers [streams] requests, and counts the connection credit it was given. */
    private class Peer(
        settings: Http2Settings,
        streams: Int,
    ) {
        val c = RawH2Peer(Role.CLIENT, settings)
        var credit = settings.initialConnectionWindow.toLong()
        val increments = mutableListOf<Int>()
        val ids: List<Int>

        init {
            c.handshake()
            ids = List(streams) { c.core.openStream(GET, endStream = true) }
            c.read()
            for (id in ids) c.send(c.headers(id, OK, endStream = false))
            c.events()
        }

        fun data(
            id: Int,
            size: Int,
        ) {
            check(size <= credit)
            c.send(c.data(id, size))
            credit -= size
            c.events()
            update()
        }

        fun consumed(
            id: Int,
            n: Long,
        ) {
            c.core.consumed(id, n, c.now)
            update()
        }

        fun update() {
            for (u in c.read().filterIsInstance<Frame.WindowUpdate>().filter { it.streamId == 0 }) {
                credit += u.increment
                increments += u.increment
            }
        }
    }

    @Test
    fun negative_unreadResponsesLeaveTheConnectionCreditForOthers() {
        val p = Peer(Http2Settings.Default, 3)
        for (id in p.ids.take(2)) repeat(524_288 / frame) { p.data(id, frame) } // each to its stream's window
        repeat(524_288 / frame) { p.data(p.ids[2], frame) }
        assertTrue(p.credit > 0)
        assertTrue(p.increments.size <= 4, "an update for a good part of the window, never one per frame: ${p.increments}")
    }

    @Test
    fun oneUnreadResponseMovesNoWindow() {
        val p = Peer(Http2Settings.Default, 1)
        repeat(524_288 / frame) { p.data(p.ids[0], frame) }
        assertEquals(emptyList(), p.increments)
    }

    @Test
    fun negative_unreadContentStaysWithinTheLargestConnectionWindow() {
        val max = 1_000_000L
        val p = Peer(http2Settings { maxConnectionWindow = max }, 4)
        var held = 0L
        for (id in p.ids) {
            var stream = 524_288L
            while (stream > 0 && p.credit > 0) {
                val n = minOf(stream, p.credit, frame.toLong()).toInt()
                p.data(id, n)
                stream -= n
                held += n
            }
        }
        assertEquals(max, held)
        assertEquals(0, p.credit)
        // what one body's reader took goes back at once: its stream may have nothing else to go on with
        p.consumed(p.ids[0], 2_000)
        assertEquals(2_000, p.credit)
        // but not in tiny steps, which a peer may count against us (section 10.5)
        p.data(p.ids[3], 2_000)
        p.consumed(p.ids[0], 100)
        assertEquals(0, p.credit)
        p.consumed(p.ids[0], 1_000)
        assertEquals(1_100, p.credit)
    }

    @Test
    fun negative_aConnectionWindowThatMayNotGrowStaysAsItIs() {
        val p = Peer(http2Settings { maxConnectionWindow = 786_432 }, 2)
        repeat(524_288 / frame) { p.data(p.ids[0], frame) }
        repeat(262_144 / frame) { p.data(p.ids[1], frame) }
        assertEquals(0, p.credit)
        assertEquals(emptyList(), p.increments)
    }

    @Test
    fun negative_aServersWindowFollowsTheApplicationsReadingAlone() {
        val s = RawH2Peer(Role.SERVER)
        s.handshake()
        for (id in listOf(1, 3)) s.send(s.headers(id, listOf(":method" to "POST") + GET.drop(1), endStream = false))
        s.events()
        s.read()
        repeat(524_288 / frame) { s.send(s.data(1, frame)) }
        repeat(262_144 / frame) { s.send(s.data(3, frame)) }
        assertEquals(emptyList(), s.read().filterIsInstance<Frame.WindowUpdate>())
    }

    /** Any order of content, reads and releases: the credit granted and the content held never pass the largest window. */
    @Test
    fun negative_creditAndUnreadContentNeverPassTheLargestWindow() {
        for (seed in 0 until 50) {
            val random = Random(seed)
            val max = random.nextLong(786_432, 3_000_000)
            val p = Peer(http2Settings { maxConnectionWindow = max }, 8)
            val unread = p.ids.associateWith { 0L }.toMutableMap()
            repeat(1_500) {
                p.c.now += random.nextLong(MS)
                val id = p.ids[random.nextInt(8)]
                val held = unread.getValue(id)
                when (random.nextInt(20)) {
                    in 0..11 -> {
                        val n = minOf(p.credit, 524_288 - held, random.nextLong(1, frame + 1L)).toInt()
                        if (n > 0) {
                            p.data(id, n)
                            unread[id] = held + n
                        }
                    }

                    in 12..18 -> {
                        val n = random.nextLong(held + 1)
                        p.consumed(id, n)
                        unread[id] = held - n
                    }

                    else -> {
                        p.consumed(id, held)
                        unread[id] = 0
                    }
                }
                val all = unread.values.sum()
                assertTrue(p.credit + all <= max, "seed $seed: ${p.credit} + $all of $max")
                assertTrue(p.credit > 0 || all > max - 786_432 / 4 - 1_024, "seed $seed: no credit with $all of $max unread")
            }
        }
    }
}
