// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.core

import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.frame.Frame
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.FrameType
import io.kuicksilver.http2.frame.SettingId
import io.kuicksilver.http2.http2Settings
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The order in which a server's responses share the connection (RFC 9218 section 10): urgency first, non-incremental
 * responses of one urgency in ascending stream order, incremental ones sharing, the two kinds taking turns, and a tunnel
 * getting some of the bandwidth whatever its urgency (section 10.1). Each response's writer offers its next frame as soon
 * as the core takes it, as [io.kuicksilver.http2.runtime.H2Runtime]'s body pump does.
 */
class PriorityTest {
    private val frame = 16_384
    private val body = 4 * frame

    /** A server core with windows large enough that only the scheduler decides, and the requests [ids] open. */
    private fun server(vararg requests: Pair<Int, List<Pair<String, String>>>): RawH2Peer {
        val peer = RawH2Peer(Role.SERVER)
        peer.handshake(FrameEncoder.settings(intArrayOf(SettingId.INITIAL_WINDOW_SIZE), longArrayOf(1L shl 24)))
        peer.send(FrameEncoder.windowUpdate(0, (1 shl 24) - 65_535))
        for ((id, fields) in requests) peer.send(peer.headers(id, fields, endStream = fields[0].second != "CONNECT"))
        peer.events()
        for ((id, _) in requests) peer.core.sendHeaders(id, OK, endStream = false)
        return peer
    }

    /**
     * Sends [bodies] (stream to size) the way the runtime does: each writer hands over what it has and offers the rest
     * when the core reports window for it, unless [refills] says no. Returns the stream of every DATA frame written.
     */
    private fun RawH2Peer.drain(
        bodies: Map<Int, Int>,
        refills: (Int) -> Boolean = { true },
    ): List<Int> {
        val left = bodies.toMutableMap()

        fun offer(id: Int) {
            val n = left.getValue(id)
            if (n == 0) return
            left[id] = n - core.sendData(id, ByteArray(n), 0, n, endStream = true)
        }
        bodies.keys.forEach { offer(it) }
        val order = ArrayList<Int>()
        while (true) {
            read().filterIsInstance<Frame.Data>().filter { it.data.isNotEmpty() }.forEach { order += it.streamId }
            val wake = events().filterIsInstance<H2Event.WindowAvailable>().map { it.streamId }.filter(refills)
            if (wake.isEmpty()) {
                // nothing to refill: a writer that did not answer holds the others back only until its grace ends
                val t = core.nextTimeout() ?: break
                if (t <= now) break
                now = t
                core.onTimeout(now)
                continue
            }
            wake.forEach { offer(it) }
        }
        return order
    }

    private fun get(priority: String? = null) = if (priority == null) GET else GET + ("priority" to priority)

    @Test
    fun urgencyFirst() {
        val peer = server(1 to get(), 3 to get())
        peer.core.setPriority(1, urgency = 7, incremental = false)
        peer.core.setPriority(3, urgency = 0, incremental = false)
        assertEquals(List(4) { 3 } + List(4) { 1 }, peer.drain(mapOf(1 to body, 3 to body)))
    }

    /** "Non-incremental responses of the same urgency SHOULD be served [...] in ascending order of the stream ID". */
    @Test
    fun nonIncrementalInStreamOrder() {
        val peer = server(1 to get(), 3 to get())
        assertEquals(List(4) { 1 } + List(4) { 3 }, peer.drain(mapOf(3 to body, 1 to body)))
    }

    /** "Incremental responses of the same urgency SHOULD be served by sharing bandwidth among them." */
    @Test
    fun incrementalShare() {
        val peer = server(1 to get(), 3 to get())
        peer.core.setPriority(1, urgency = 3, incremental = true)
        peer.core.setPriority(3, urgency = 3, incremental = true)
        assertEquals(listOf(1, 3, 1, 3, 1, 3, 1, 3), peer.drain(mapOf(1 to body, 3 to body)))
    }

    /** Section 10: early non-incremental responses must not starve an incremental one of the same urgency. */
    @Test
    fun incrementalAndNonIncrementalTakeTurns() {
        val peer = server(1 to get(), 3 to get())
        peer.core.setPriority(3, urgency = 3, incremental = true)
        assertEquals(listOf(3, 1, 3, 1, 3, 1, 3, 1), peer.drain(mapOf(1 to body, 3 to body)))
    }

    /** Section 10.1: "servers SHOULD allocate some amount of bandwidths to streams acting as tunnels". */
    @Test
    fun tunnelGetsShareBehindMoreUrgentResponse() {
        val connect = listOf(":method" to "CONNECT", ":authority" to "example.com:443")
        val peer = server(1 to connect, 3 to get())
        peer.core.setPriority(1, urgency = 7, incremental = false)
        peer.core.setPriority(3, urgency = 0, incremental = false)
        val order = peer.drain(mapOf(1 to 2 * frame, 3 to 64 * frame))
        assertEquals(DataScheduler.TUNNEL_TURN - 1, order.indexOf(1), "the tunnel's first frame: $order")
        assertEquals(2, order.count { it == 1 })
        assertTrue(order.lastIndexOf(1) < 2 * DataScheduler.TUNNEL_TURN, "$order")
    }

    /** An ordinary less urgent response gets nothing while a more urgent one has data (urgency first). */
    @Test
    fun negative_lessUrgentResponseGetsNoShare() {
        val peer = server(1 to get(), 3 to get())
        peer.core.setPriority(1, urgency = 7, incremental = false)
        peer.core.setPriority(3, urgency = 0, incremental = false)
        assertEquals(List(64) { 3 } + listOf(1, 1), peer.drain(mapOf(1 to 2 * frame, 3 to 64 * frame)))
    }

    /**
     * A more urgent response whose writer does not hand over its next frame holds the others back only for a moment: the
     * connection stays busy (work-conserving), not idle until that writer comes back.
     */
    @Test
    fun negative_silentUrgentWriterDoesNotStallTheConnection() {
        val peer = server(1 to get(), 3 to get())
        peer.core.setPriority(3, urgency = 0, incremental = false)
        val order = peer.drain(mapOf(1 to body, 3 to body)) { it != 3 }
        assertEquals(listOf(3) + List(4) { 1 }, order)
    }

    /**
     * A stream takes its place in the turn when it first has something to send, behind those already waiting, not ahead of
     * them: however many new ones keep coming, a long response goes on getting its share (section 10: "sharing bandwidth
     * among them"). The same holds among tunnels, for the share they have together (section 10.1).
     */
    @Test
    fun negative_newStreamsDoNotGoAheadOfALongOne() {
        for (tunnel in listOf(false, true)) {
            val head = if (tunnel) listOf(":method" to "CONNECT", ":authority" to "example.com:443") else get()
            val ids = List(33) { 1 + 2 * it }
            val peer = server(*ids.map { it to head }.toTypedArray())
            for (id in ids) peer.core.setPriority(id, urgency = 3, incremental = true)
            peer.read() // the response heads
            val order = ArrayList<Int>()
            var next = 3

            fun offer(
                id: Int,
                end: Boolean,
            ) = assertEquals(frame, peer.core.sendData(id, ByteArray(frame), 0, frame, end))

            // two short responses, one frame each, are always there: a new one comes as each ends
            fun short() {
                offer(next, end = true)
                next += 2
            }
            offer(1, end = false)
            repeat(2) { short() }
            while (order.size < 30) {
                val f = peer.read(frame + 9).only<Frame.Data>()
                order += f.streamId
                if (f.streamId == 1) offer(1, end = false) else short()
            }
            assertTrue(order.count { it == 1 } in 9..11, "tunnels $tunnel: a third of the frames: $order")
            assertEquals(order.filter { it != 1 }.sorted(), order.filter { it != 1 }, "tunnels $tunnel: new ones in turn")
        }
    }

    /** A priority change applies to the frames that follow. */
    @Test
    fun priorityChangeApplies() {
        val peer = server(1 to get(), 3 to get())
        peer.core.setPriority(3, urgency = 0, incremental = false)
        var changed = false
        val order =
            peer.drain(mapOf(1 to body, 3 to body)) {
                if (!changed) {
                    changed = true
                    peer.core.setPriority(3, urgency = 7, incremental = false)
                }
                true
            }
        assertEquals(listOf(3) + List(4) { 1 } + List(3) { 3 }, order)
    }
}

/**
 * RFC 9218 section 2.1.1: "until the client receives the SETTINGS frame from the server, the client SHOULD send both the
 * HTTP/2 priority signals and the signals of this prioritization scheme"; "Once the client receives the first SETTINGS
 * frame that contains the SETTINGS_NO_RFC7540_PRIORITIES parameter with a value of 1, it SHOULD stop sending the HTTP/2
 * priority signals." The RFC 7540 signal of a request: dependency 0, not exclusive, a weight from its urgency.
 */
class ClientRfc7540SignalTest {
    private fun RawH2Peer.request(
        urgency: Int,
        incremental: Boolean = false,
    ): Frame.Headers {
        val id = core.openStream(GET, endStream = true, urgency = urgency, incremental = incremental)
        return read().filterIsInstance<Frame.Headers>().single { it.streamId == id }
    }

    @Test
    fun weightFollowsUrgency() {
        assertEquals(listOf(256, 220, 183, 147, 110, 74, 37, 1), (0..7).map { rfc7540Weight(it) })
    }

    @Test
    fun signalsBeforeTheServersSettings() {
        val c = RawH2Peer(Role.CLIENT)
        val h = c.request(urgency = 0)
        assertEquals(0, h.dependency)
        assertEquals(false, h.exclusive)
        assertEquals(256, h.weight)
        assertEquals(147, c.request(urgency = 3, incremental = true).weight)
    }

    @Test
    fun signalsGoOnWhenTheServerKeepsRfc7540Priorities() {
        val c = RawH2Peer(Role.CLIENT)
        c.handshake() // no SETTINGS_NO_RFC7540_PRIORITIES: initial value 0
        assertEquals(37, c.request(urgency = 6).weight)
        val zero = RawH2Peer(Role.CLIENT)
        zero.handshake(FrameEncoder.settings(intArrayOf(SettingId.NO_RFC7540_PRIORITIES), longArrayOf(0)))
        assertEquals(0, zero.request(urgency = 1).dependency)
    }

    @Test
    fun negative_noSignalsOnceTheServerIgnoresThem() {
        val c = RawH2Peer(Role.CLIENT)
        c.handshake(FrameEncoder.settings(intArrayOf(SettingId.NO_RFC7540_PRIORITIES), longArrayOf(1)))
        assertEquals(-1, c.request(urgency = 0).dependency)
    }
}

/** RFC 9218 section 7.1 (and the buffering of section 7) on a server, and the client that sends the frame. */
class PriorityUpdateTest {
    private fun update(
        id: Int,
        value: String,
    ) = FrameEncoder.priorityUpdate(id, value)

    private fun RawH2Peer.updates() = events().filterIsInstance<H2Event.PriorityUpdate>().map { it.streamId to it.value }

    @Test
    fun appliedToAnOpenStream() {
        val s = RawH2Peer(Role.SERVER)
        s.handshake()
        s.send(s.headers(1, endStream = false))
        s.events()
        s.send(update(1, "u=1"))
        assertEquals(listOf(1 to "u=1"), s.updates())
    }

    /** "Servers SHOULD buffer the most recently received PRIORITY_UPDATE frame and apply it once the referenced stream is opened." */
    @Test
    fun earlyUpdateArrivesWithTheRequest() {
        val s = RawH2Peer(Role.SERVER)
        s.handshake()
        s.send(update(3, "u=6"), update(3, "u=0, i"))
        s.send(s.headers(1), s.headers(3))
        val heads = s.events().filterIsInstance<H2Event.HeadersReceived>().associate { it.streamId to it.priorityUpdate }
        assertEquals(mapOf(1 to null, 3 to "u=0, i"), heads)
    }

    /** "Servers can discard frames where the prioritized stream ID refers to a stream in the [...] closed state". */
    @Test
    fun updateForAClosedStreamIsDiscarded() {
        val s = RawH2Peer(Role.SERVER)
        s.handshake()
        s.send(s.headers(1))
        s.events()
        s.core.sendHeaders(1, OK, endStream = true)
        s.read()
        s.send(update(1, "u=1"), update(5, "u=1"), s.headers(7))
        s.send(update(5, "u=2")) // skipped by stream 7: closed (RFC 9113 section 5.1.1)
        assertTrue(s.updates().isEmpty())
        assertTrue(!s.core.isClosed)
    }

    /** "The Stream Identifier field [...] MUST be zero (0x0)": anything else is a PROTOCOL_ERROR connection error. */
    @Test
    fun negative_onARequestStream() {
        val s = RawH2Peer(Role.SERVER)
        s.handshake()
        s.send(s.headers(1, endStream = false), FrameEncoder.raw(FrameType.PRIORITY_UPDATE, 0, 1, update(1, "u=1").copyOfRange(9, 16)))
        s.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
    }

    /** "If a PRIORITY_UPDATE frame is received with a prioritized stream ID of 0x0, the recipient MUST respond with a connection error". */
    @Test
    fun negative_forStreamZero() {
        val s = RawH2Peer(Role.SERVER)
        s.handshake()
        s.send(update(0, "u=1"))
        s.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
    }

    /** "Servers that receive a PRIORITY_UPDATE for a push stream in the idle state MUST respond with a connection error": we never push. */
    @Test
    fun negative_forAPushStream() {
        val s = RawH2Peer(Role.SERVER)
        s.handshake()
        s.send(update(2, "u=1"))
        s.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
    }

    /**
     * "The number of streams that have been prioritized but remain in the 'idle' state plus the number of active streams
     * [...] MUST NOT exceed the value of the SETTINGS_MAX_CONCURRENT_STREAMS parameter. Servers that receive such a
     * PRIORITY_UPDATE MUST respond with a connection error of type PROTOCOL_ERROR." Idle streams that a newer stream
     * closed no longer count.
     */
    @Test
    fun negative_tooManyPrioritizedIdleStreams() {
        val s =
            RawH2Peer(
                Role.SERVER,
                http2Settings {
                    maxConcurrentStreams = 2
                },
            )
        s.handshake()
        s.send(update(1, "u=1"), s.headers(3, endStream = false)) // 1 is closed now: only 3 counts
        s.send(update(5, "u=1"))
        assertTrue(!s.core.isClosed)
        s.send(update(7, "u=1"))
        s.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
    }

    @Test
    fun negative_tooShort() {
        val s = RawH2Peer(Role.SERVER)
        s.handshake()
        s.send(FrameEncoder.raw(FrameType.PRIORITY_UPDATE, 0, 0, byteArrayOf(0, 0, 1)))
        s.assertConnectionError(Http2ErrorCode.FRAME_SIZE_ERROR)
    }

    /**
     * The client sends the frame for a stream that may still receive data, before the server's SETTINGS and while they
     * say SETTINGS_NO_RFC7540_PRIORITIES = 1; with 0 or without it "it SHOULD stop sending PRIORITY_UPDATE frames"
     * (section 2.1.1).
     */
    @Test
    fun clientSendsUpdates() {
        val c = RawH2Peer(Role.CLIENT)
        val id = c.core.openStream(GET, endStream = true)
        c.read()
        assertTrue(c.core.priorityUpdate(id, "u=1", urgency = 1))
        c.handshake(FrameEncoder.settings(intArrayOf(SettingId.NO_RFC7540_PRIORITIES), longArrayOf(1)))
        assertTrue(c.core.priorityUpdate(id, "u=2", urgency = 2))
        val sent = c.read().filterIsInstance<Frame.PriorityUpdate>().map { it.prioritizedStreamId to it.value }
        assertEquals(
            listOf(id to "u=1", id to "u=2"),
            (c.written.filterIsInstance<Frame.PriorityUpdate>()).map {
                it.prioritizedStreamId to
                    it.value
            },
        )
        assertTrue(sent.isNotEmpty())
        c.send(c.headers(id, OK, endStream = true))
        c.events()
        assertEquals(false, c.core.priorityUpdate(id, "u=3", urgency = 3)) // closed: no more data comes
        val legacy = RawH2Peer(Role.CLIENT)
        legacy.handshake()
        val id2 = legacy.core.openStream(GET, endStream = true)
        legacy.core.priorityUpdate(id2, "u=1", urgency = 1) // an RFC 7540 PRIORITY frame only (PriorityEdgeTest)
        legacy.read()
        assertTrue(legacy.written.none { it is Frame.PriorityUpdate })
    }
}

/** Review follow-ups: bounds, window-limited transfers, the tunnel share at the top urgency, signals on update. */
class PriorityEdgeTest {
    private val frame = 16_384

    /**
     * A Priority Field Value is bounded as on HTTP/3 (the 4096-byte ceiling of a control frame): a longer PRIORITY_UPDATE
     * is ENHANCE_YOUR_CALM (RFC 9113 section 7, excessive load) before its payload is buffered, so the values kept for idle
     * streams stay small however large SETTINGS_MAX_FRAME_SIZE is.
     */
    @Test
    fun negative_priorityUpdateAboveTheValueCeiling() {
        val s =
            RawH2Peer(
                Role.SERVER,
                http2Settings {
                    maxFrameSize = 1 shl 20
                },
            )
        s.handshake()
        s.send(FrameEncoder.priorityUpdate(1, "u=1, x=\"" + "a".repeat(4096) + "\""))
        s.assertConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM)
        val ok =
            RawH2Peer(
                Role.SERVER,
                http2Settings {
                    maxFrameSize = 1 shl 20
                },
            )
        ok.handshake()
        ok.send(FrameEncoder.priorityUpdate(1, "u=1, x=\"" + "a".repeat(4000) + "\""))
        ok.read()
        assertTrue(!ok.core.isClosed)
    }

    /**
     * A more urgent stream whose writer finds the connection window empty holds nobody up: the frame a less urgent stream
     * already queued (its window taken) goes out at once, not after the 2 ms wait for the urgent writer. Streams 5 and 7
     * take the rest of the connection window between the urgent stream's wake-up and its next frame.
     */
    @Test
    fun emptyConnectionWindowDoesNotHoldBackQueuedFrames() {
        val peer = RawH2Peer(Role.SERVER)
        peer.handshake(FrameEncoder.settings(intArrayOf(SettingId.INITIAL_WINDOW_SIZE), longArrayOf(1L shl 24)))
        for (id in listOf(1, 3, 5, 7)) peer.send(peer.headers(id))
        peer.events()
        for (id in listOf(1, 3, 5, 7)) {
            peer.core.sendHeaders(id, OK, endStream = false)
            peer.core.setPriority(id, urgency = if (id == 1) 0 else 7, incremental = false)
        }
        peer.read()
        val big = ByteArray(1 shl 20)
        for (id in listOf(3, 5, 1)) assertEquals(frame, peer.core.sendData(id, big, 0, frame, endStream = false))
        assertEquals(65_535 - 3 * frame, peer.core.sendData(7, big, 0, frame, endStream = false)) // the window is empty now
        assertEquals(0, peer.core.sendData(1, big, 0, 3 * frame, endStream = false))
        // no time passed: the urgent stream goes first and then waits for window, and the queued frames go
        assertEquals(listOf(1, 3, 5, 7), peer.read().filterIsInstance<Frame.Data>().map { it.streamId })
        assertEquals(emptyList(), peer.events())
        // a stream told of window it can no longer use (its own closed) holds nobody up either
        peer.send(FrameEncoder.windowUpdate(0, 2 * frame))
        assertEquals(listOf(1), peer.events().filterIsInstance<H2Event.WindowAvailable>().map { it.streamId })
        assertEquals(frame, peer.core.sendData(3, big, 0, frame, endStream = false)) // the part not set aside for stream 1
        assertEquals(0, peer.read().filterIsInstance<Frame.Data>().size, "stream 3 waits for 1's next")
        peer.core.streams
            .getValue(1)
            .sendWindow = 0
        assertEquals(0, peer.core.sendData(1, big, 0, frame, endStream = false))
        assertEquals(listOf(3), peer.read().filterIsInstance<Frame.Data>().map { it.streamId })
    }

    /** RFC 9218 section 10.1: one frame in 16 for a tunnel whatever its urgency, the most urgent one included. */
    @Test
    fun tunnelShareAtTheTopUrgency() {
        val peer = RawH2Peer(Role.SERVER)
        peer.handshake(FrameEncoder.settings(intArrayOf(SettingId.INITIAL_WINDOW_SIZE), longArrayOf(1L shl 24)))
        peer.send(FrameEncoder.windowUpdate(0, (1 shl 24) - 65_535))
        peer.send(
            peer.headers(1, endStream = false),
            peer.headers(3, listOf(":method" to "CONNECT", ":authority" to "example.com:443"), endStream = false),
        )
        peer.events()
        peer.core.sendHeaders(1, OK, endStream = false)
        peer.core.sendHeaders(3, OK, endStream = false)
        val left = mutableMapOf(1 to 40 * frame, 3 to 2 * frame) // both u=3, not incremental: stream 1 goes first by id
        val big = ByteArray(40 * frame)

        fun offer(id: Int) {
            left[id] = left.getValue(id) - peer.core.sendData(id, big, 0, left.getValue(id), endStream = false)
        }
        offer(1)
        offer(3)
        val order = ArrayList<Int>()
        repeat(200) {
            peer.read().filterIsInstance<Frame.Data>().forEach { order += it.streamId }
            peer.events().filterIsInstance<H2Event.WindowAvailable>().forEach { offer(it.streamId) }
        }
        assertEquals(DataScheduler.TUNNEL_TURN - 1, order.indexOf(3), "$order")
    }

    /**
     * RFC 9218 section 2.1.1: before the server's SETTINGS a reprioritization goes as both signals, PRIORITY_UPDATE and an
     * RFC 7540 PRIORITY frame; with a server that left SETTINGS_NO_RFC7540_PRIORITIES at 0 only the PRIORITY frame (the
     * RFC 7540 signals go on, PRIORITY_UPDATE stops); after 1 only PRIORITY_UPDATE.
     */
    @Test
    fun updateCarriesTheSignalsTheServerUses() {
        fun sent(
            settings: ByteArray?,
            urgency: Int,
        ): List<Frame> {
            val c = RawH2Peer(Role.CLIENT)
            if (settings != null) c.handshake(settings)
            val id = c.core.openStream(GET, endStream = false)
            c.read()
            val before = c.written.size
            assertTrue(c.core.priorityUpdate(id, "u=$urgency", urgency))
            c.read()
            return c.written.drop(before).filter { it is Frame.PriorityUpdate || it is Frame.Priority }
        }
        val early = sent(null, 0)
        assertEquals(1, early.filterIsInstance<Frame.PriorityUpdate>().size)
        assertEquals(256, early.filterIsInstance<Frame.Priority>().single().weight)
        val legacy = sent(FrameEncoder.settings(IntArray(0), LongArray(0)), 7)
        assertEquals(listOf(1), legacy.filterIsInstance<Frame.Priority>().map { it.weight })
        assertTrue(legacy.none { it is Frame.PriorityUpdate })
        val modern = sent(FrameEncoder.settings(intArrayOf(SettingId.NO_RFC7540_PRIORITIES), longArrayOf(1)), 2)
        assertEquals(1, modern.size)
        assertTrue(modern.single() is Frame.PriorityUpdate)
    }

    /** RFC 9218 section 2.1: "Senders MUST NOT change the SETTINGS_NO_RFC7540_PRIORITIES value after the first SETTINGS frame" (MAY: PROTOCOL_ERROR). */
    @Test
    fun negative_noRfc7540PrioritiesChanged() {
        val s = RawH2Peer(Role.SERVER)
        s.handshake(FrameEncoder.settings(intArrayOf(SettingId.NO_RFC7540_PRIORITIES), longArrayOf(1)))
        s.send(FrameEncoder.settings(intArrayOf(SettingId.NO_RFC7540_PRIORITIES), longArrayOf(1))) // the same value: fine
        s.read()
        assertTrue(!s.core.isClosed)
        s.send(FrameEncoder.settings(intArrayOf(SettingId.NO_RFC7540_PRIORITIES), longArrayOf(0)))
        s.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
        val absent = RawH2Peer(Role.SERVER)
        absent.handshake() // left out: 0 from now on
        absent.send(FrameEncoder.settings(intArrayOf(SettingId.NO_RFC7540_PRIORITIES), longArrayOf(1)))
        absent.assertConnectionError(Http2ErrorCode.PROTOCOL_ERROR)
    }
}
