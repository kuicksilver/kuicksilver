// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.core

import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.frame.Frame
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.SettingId
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Where the peer's connection window is what limits the sending, the window it gives back goes to the streams in the order
 * of RFC 9218 section 10, as their DATA frames do where it is not: "It is RECOMMENDED that, when possible, servers respect
 * the urgency parameter". The writers offer their bodies as [io.kuicksilver.http2.runtime.H2Runtime]'s do: what
 * [H2ConnectionCore.sendData] did not take is offered again when [H2Event.WindowAvailable] says so.
 */
class ConnectionWindowTurnTest {
    private val frame = 16_384
    private val connect = listOf(":method" to "CONNECT", ":authority" to "example.com:443")

    /** A server with wide stream windows and the protocol's 65 535 for the connection, and the writers of its responses. */
    private inner class Server(
        streamWindow: Long = 1L shl 24,
    ) {
        val p = RawH2Peer(Role.SERVER)
        val left = LinkedHashMap<Int, Int>()
        val order = ArrayList<Int>()

        /** The writers told of window, in order; one in [silent] does not come. */
        val told = ArrayList<Int>()
        val silent = mutableSetOf<Int>()

        init {
            p.handshake(FrameEncoder.settings(intArrayOf(SettingId.INITIAL_WINDOW_SIZE), longArrayOf(streamWindow)))
        }

        fun respond(
            id: Int,
            size: Int,
            urgency: Int = 3,
            incremental: Boolean = false,
            tunnel: Boolean = false,
        ) {
            p.send(p.headers(id, if (tunnel) connect else GET, endStream = !tunnel))
            p.core.sendHeaders(id, OK, endStream = false)
            p.core.setPriority(id, urgency, incremental)
            left[id] = size
            offer(id)
        }

        fun offer(id: Int) {
            val n = left[id] ?: return
            if (n == 0) return
            left[id] = n - p.core.sendData(id, ByteArray(n), 0, n, endStream = true)
        }

        /** Runs the writers and the connection's writer until nothing moves at this moment. */
        fun run() {
            while (true) {
                val out = p.read().filterIsInstance<Frame.Data>().filter { it.data.isNotEmpty() }
                out.forEach { order += it.streamId }
                val wake = p.events().filterIsInstance<H2Event.WindowAvailable>().map { it.streamId }
                if (out.isEmpty() && wake.isEmpty()) return
                told += wake
                wake.filter { it !in silent }.forEach { offer(it) }
            }
        }

        fun credit(n: Int = frame) {
            p.send(FrameEncoder.windowUpdate(0, n))
            run()
        }

        /** Uses the connection window up with the streams there are, and forgets what was sent until then. */
        fun exhaust() {
            run()
            assertEquals(0, p.core.connSendWindow)
            order.clear()
            told.clear()
        }
    }

    private val large = 1 shl 20

    /** Whatever the peer gives back at a time: one frame's worth, less, or several. */
    @Test
    fun negative_returnedWindowGoesToTheMostUrgentStream() {
        for (credit in listOf(frame, frame / 4, 8 * frame)) {
            val s = Server()
            for (id in listOf(1, 3, 5, 7)) s.respond(id, large, urgency = 7)
            s.exhaust()
            s.respond(9, 24 * frame, urgency = 0)
            repeat(24 * frame / credit) { s.credit(credit) }
            assertEquals(setOf(9), s.order.toSet(), "credit of $credit: while it has data")
            assertEquals(0, s.left[9])
            assertEquals(s.order.size, s.told.count { it == 9 }, "told once for each frame: ${s.told}")
            s.order.clear()
            repeat(3) { s.credit(credit) }
            assertEquals(setOf(1), s.order.toSet(), "then the others, in the order of their ids")
        }
    }

    /** With window to spare a few writers are told before their turn: their frames are there when it comes, and go in order. */
    @Test
    fun withWindowToSpareTheNextWritersAreToldAhead() {
        val s = Server()
        s.respond(1, large, urgency = 7)
        s.exhaust()
        s.silent += (1..19 step 2)
        for (id in 3..19 step 2) s.respond(id, large, urgency = if (id == 11) 0 else 3)
        s.credit(1 shl 20)
        assertEquals(listOf(11, 3, 5, 7), s.told)
        for (id in listOf(7, 5, 3, 11)) s.offer(id)
        s.silent.clear()
        s.run()
        // 64 frames of window: the most urgent one has all but the three handed over ahead, which go once it waits for more
        assertEquals(List(61) { 11 } + listOf(3, 5, 7), s.order)
    }

    /** Non-incremental streams in ascending order of their ids, whatever order they ran out of window in. */
    @Test
    fun negative_returnedWindowGoesInStreamOrder() {
        val s = Server()
        s.respond(1, 65_535)
        s.exhaust()
        for (id in listOf(7, 3, 5)) {
            // HEADERS come in ascending order; the writers start in this one
            if (id == 7) for (k in listOf(3, 5, 7)) s.p.send(s.p.headers(k))
            s.p.core.sendHeaders(id, OK, endStream = false)
            s.left[id] = 2 * frame
            s.offer(id)
        }
        repeat(6) { s.credit() }
        assertEquals(listOf(3, 3, 5, 5, 7, 7), s.order)
    }

    /** Incremental streams of one urgency share the window, a new one among them behind those already waiting. */
    @Test
    fun negative_incrementalStreamsShareTheReturnedWindow() {
        val s = Server()
        for (id in listOf(1, 3, 5)) s.respond(id, large, incremental = true)
        s.exhaust()
        repeat(6) { s.credit() }
        assertEquals(2, s.order.count { it == 1 }, "${s.order}")
        assertEquals(2, s.order.count { it == 3 }, "${s.order}")
        val turn = s.order.takeLast(3)
        s.respond(7, large, incremental = true)
        s.order.clear()
        repeat(8) { s.credit() }
        assertEquals(turn + 7 + turn + 7, s.order)
    }

    /** Section 10.1: a tunnel keeps its share of a window that others need too. */
    @Test
    fun negative_aTunnelKeepsItsShareOfTheReturnedWindow() {
        for (creditFrames in listOf(1, 8)) {
            val s = Server()
            s.respond(1, large, urgency = 7, tunnel = true)
            s.exhaust()
            for (id in 3..19 step 2) s.respond(id, large, urgency = 0)
            repeat(64 / creditFrames) { s.credit(creditFrames * frame) }
            assertEquals(64, s.order.size)
            val shares = s.order.chunked(DataScheduler.TUNNEL_TURN).map { c -> c.count { it == 1 } }
            assertEquals(List(4) { 1 }, shares, "one frame in ${DataScheduler.TUNNEL_TURN}, credit of $creditFrames: ${s.order}")
        }
    }

    /** Window one stream does not need goes on to the next at once, most urgent first. */
    @Test
    fun whatAStreamDoesNotNeedGoesToTheNext() {
        val s = Server()
        s.respond(1, large, urgency = 7)
        s.exhaust()
        s.respond(3, 100, urgency = 1)
        s.respond(5, 200, urgency = 0)
        s.respond(7, 300, urgency = 2)
        s.credit(16_000)
        assertEquals(listOf(5, 3, 7, 1), s.order)
        assertEquals(0, s.p.core.connSendWindow)
        assertEquals(large - 65_535 - 15_400, s.left[1])
    }

    /**
     * A writer that is told and does not come holds the window only for its moment ([H2ConnectionCore.REFILL_GRACE_NANOS]):
     * then the next one is told. It still gets window when it comes.
     */
    @Test
    fun negative_aWriterThatDoesNotComeHoldsTheWindowForAMomentOnly() {
        val s = Server()
        s.respond(1, large, urgency = 7)
        s.exhaust()
        s.respond(3, large, urgency = 0)
        s.silent += 3
        s.credit()
        assertEquals(listOf(3), s.told)
        assertEquals(emptyList(), s.order)
        // another writer that just has something new does not take what was set aside
        s.respond(5, 100, urgency = 7)
        assertEquals(100, s.left[5])
        val t = s.p.core.nextTimeout()
        assertEquals(s.p.now + H2ConnectionCore.REFILL_GRACE_NANOS, t)
        s.p.now = t!!
        s.p.core.onTimeout(t)
        s.p.core.assertTimerCanSleep(t)
        s.run()
        assertEquals(listOf(1), s.order)
        s.silent.clear()
        s.offer(3) // late: it waits for its turn, ahead of the others
        s.credit()
        assertEquals(listOf(1, 3), s.order)
        s.p.core.assertTimerCanSleep(s.p.now)
    }

    /** The window set aside for a stream that ends goes to the next one at once. */
    @Test
    fun theWindowOfAToldStreamThatEndsGoesToTheNext() {
        val ends =
            listOf<Pair<String, Server.() -> Unit>>(
                "the peer's reset" to { p.send(FrameEncoder.rstStream(3, Http2ErrorCode.CANCEL.code)) },
                "our reset" to { p.core.reset(3, Http2ErrorCode.CANCEL, p.now) },
                "its end without more content" to { p.core.endStream(3) },
                "trailers" to { p.core.sendHeaders(3, listOf("a" to "b"), endStream = true) },
            )
        for ((what, end) in ends) {
            val s = Server()
            s.respond(1, large, urgency = 7)
            s.exhaust()
            s.respond(3, large, urgency = 0)
            s.silent += 3
            s.credit()
            assertEquals(listOf(3), s.told, what)
            end(s)
            s.run()
            assertEquals(listOf(1), s.order, what)
            assertEquals(0, s.p.core.connSendWindow, what)
            assertEquals(0, s.p.core.granted, what)
        }
    }

    /** Window that comes back from DATA that was never written, and streams a larger initial window lets go on. */
    @Test
    fun negative_windowThatComesBackAnyOtherWayKeepsTheOrder() {
        // DATA of a reset stream
        val s = Server()
        s.respond(1, large, urgency = 7)
        for (id in listOf(3, 5)) s.respond(id, large, urgency = 6)
        s.respond(7, large, urgency = 1) // 4 frames queued, the window is gone
        s.respond(9, large, urgency = 0)
        assertEquals(large, s.left[9])
        s.p.send(FrameEncoder.rstStream(1, Http2ErrorCode.CANCEL.code))
        s.run()
        assertEquals(listOf(9), s.order.filter { it == 9 || it == 1 }, "${s.order}")

        // SETTINGS_INITIAL_WINDOW_SIZE
        val g = Server(streamWindow = 0)
        g.respond(1, large, urgency = 7)
        g.respond(3, large, urgency = 5)
        g.respond(5, 4 * frame, urgency = 0)
        g.run()
        assertEquals(emptyList(), g.order)
        g.p.send(FrameEncoder.settings(intArrayOf(SettingId.INITIAL_WINDOW_SIZE), longArrayOf(1L shl 20)))
        g.run()
        assertEquals(List(4) { 5 }, g.order, "the connection window has room for four frames")
    }

    /**
     * Any order of credit, resets, SETTINGS, priorities and writers that come late or not at all: no window is left while a
     * writer waits for it and nobody was told, none is counted twice, and everything is sent in the end.
     */
    @Test
    fun negative_noWindowIsLostWhateverTheOrder() {
        for (seed in 0 until 400) {
            val r = Random(seed)
            val s = Server(streamWindow = listOf(0L, 5_000L, 65_535L, 1L shl 20)[r.nextInt(4)])
            var next = 1
            val late = ArrayList<Int>()

            fun check(what: String) {
                val c = s.p.core
                assertTrue(!c.isClosed, "seed $seed: ${s.p.goAway()?.debug?.decodeToString()}")
                assertTrue(c.sendWindowConserved && c.queuedDataAccounted, "seed $seed, $what")
                assertEquals(c.grants.sumOf { it.grant }, c.granted, "seed $seed, $what")
                if (c.connSendWindow > c.granted) {
                    assertEquals(null, c.dataReady.nextWaiting(ahead = false)?.id, "seed $seed, $what: window left and nobody told")
                }
            }

            fun step() {
                s.p.read(if (r.nextBoolean()) Int.MAX_VALUE else r.nextInt(1, 30_000))
                late +=
                    s.p
                        .events()
                        .filterIsInstance<H2Event.WindowAvailable>()
                        .map { it.streamId }
                while (late.isNotEmpty() && r.nextInt(4) != 0) s.offerIfOpen(late.removeAt(r.nextInt(late.size)))
            }
            repeat(150) {
                when (r.nextInt(9)) {
                    0, 1 -> {
                        if (s.p.core.activeStreams < 20) {
                            s.respond(next, r.nextInt(1, 60_000), r.nextInt(8), r.nextBoolean(), tunnel = r.nextInt(6) == 0)
                            next += 2
                        }
                    }

                    2, 3 -> {
                        s.p.send(FrameEncoder.windowUpdate(0, r.nextInt(1_024, 40_000)))
                    }

                    4 -> {
                        s.left.keys
                            .randomOrNull(r)
                            ?.let { s.p.send(FrameEncoder.windowUpdate(it, r.nextInt(1_024, 40_000))) }
                    }

                    5 -> {
                        val v = listOf(0L, 1_000L, 30_000L, 65_535L)[r.nextInt(4)]
                        s.p.send(FrameEncoder.settings(intArrayOf(SettingId.INITIAL_WINDOW_SIZE), longArrayOf(v)))
                    }

                    6 -> {
                        s.left.keys.randomOrNull(r)?.let {
                            s.p.send(FrameEncoder.rstStream(it, Http2ErrorCode.CANCEL.code))
                            s.p.core.release(it)
                            s.left.remove(it)
                        }
                    }

                    7 -> {
                        s.p.now += r.nextLong(0, 3 * MS)
                        s.p.core.onTimeout(s.p.now)
                        s.left.keys
                            .randomOrNull(r)
                            ?.let { s.p.core.setPriority(it, r.nextInt(8), r.nextBoolean()) }
                    }

                    else -> {
                        s.left.keys
                            .randomOrNull(r)
                            ?.let { s.offerIfOpen(it) } // a writer that comes without being told
                    }
                }
                check("after an action")
                step()
                check("after a step")
            }
            // the peer opens its windows: every body ends
            s.p.send(
                FrameEncoder.settings(intArrayOf(SettingId.INITIAL_WINDOW_SIZE), longArrayOf(1L shl 20)),
                FrameEncoder.windowUpdate(0, 1 shl 24),
            )
            while (late.isNotEmpty()) s.offerIfOpen(late.removeAt(0))
            var rounds = 0
            while (s.left.values.any { it > 0 }) {
                s.run()
                s.p.now += 3 * MS
                s.p.core.onTimeout(s.p.now)
                assertTrue(++rounds < 100, "seed $seed: ${s.left} never sent")
            }
            s.run()
            check("at the end")
        }
    }

    private fun Server.offerIfOpen(id: Int) {
        if (left.getOrElse(id) { 0 } > 0 && p.core.streams[id]?.let { p.core.canSend(it) } == true) offer(id)
    }
}
