// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.core

import io.kuicksilver.config.RateLimit
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.frame.Frame
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.http2Settings
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

/** The per-connection flood limits of threat model 3.23, each against the attack it names. */
class FloodTest {
    private fun server(s: Http2Settings = Http2Settings.Default) = RawH2Peer(Role.SERVER, s).also { it.handshake() }

    @Test
    fun negative_continuationFloodClosesBeforeDecoding() {
        // CVE-2023-45288, CVE-2024-27316: HEADERS without END_HEADERS and CONTINUATION frames that never end
        val s = server()
        s.send(FrameEncoder.headers(1, byteArrayOf(0x82.toByte()), endStream = true, endHeaders = false))
        var sent = 0
        while (sent < 10_000 && !s.core.isClosed) {
            s.send(FrameEncoder.continuation(1, byteArrayOf(0x84.toByte()), false))
            sent++
        }
        assertEquals(9, sent) // the 9th CONTINUATION is one past the limit of 8
        s.assertConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM)
        assertEquals(emptyList(), s.written.filterIsInstance<Frame.Headers>())
        assertTrue(s.core.blockBufferCapacity <= 65_536)
    }

    @Test
    fun negative_continuationBytesAboveListSize() {
        // up to twice the list limit is buffered and decoded (HPACK stays in step), and fails only its stream; beyond it the
        // connection ends (Go's frame.go readMetaFrame does the same at twice the remaining budget)
        val s =
            server(
                http2Settings {
                    maxFieldSectionSize = 20_000
                },
            )
        val big = s.hpackOut.encode(GET + (1..5).map { "x-h$it" to "v".repeat(5_000) })
        assertTrue(big.size in 20_001..40_000)
        s.send(
            FrameEncoder.headers(1, big.copyOfRange(0, 16_000), endStream = true, endHeaders = false),
            FrameEncoder.continuation(1, big.copyOfRange(16_000, big.size), true),
        )
        val h = s.events().only<H2Event.HeadersReceived>()
        assertTrue(h.tooLarge)
        assertEquals(false, s.core.isClosed)
        s.send(s.headers(3, GET, endStream = true)) // the table is in step: the next request decodes
        assertEquals(GET, s.events().only<H2Event.HeadersReceived>().fields)
        // past twice the limit: the connection ends, the buffer never held more than that
        s.send(FrameEncoder.headers(5, ByteArray(16_000), endStream = true, endHeaders = false))
        s.send(FrameEncoder.continuation(5, ByteArray(16_000), false))
        s.send(FrameEncoder.continuation(5, ByteArray(8_001), false)) // 40 001 compressed bytes
        s.assertConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM)
        assertTrue(s.core.blockBufferCapacity <= 40_000)
    }

    @Test
    fun negative_headerBlockTakingTooLongCloses() {
        val s = server()
        s.send(FrameEncoder.headers(1, byteArrayOf(0x82.toByte()), endStream = true, endHeaders = false))
        assertEquals(10 * SECOND, s.core.nextTimeout())
        s.core.onTimeout(10 * SECOND)
        s.assertConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM)
    }

    @Test
    fun negative_pingFloodBoundedQueue() {
        // CVE-2019-9512: PINGs from a peer that never reads our acknowledgements
        val s = server()
        val ping = FrameEncoder.ping(false, 7)
        val batch = ByteArray(ping.size * 1_000).also { b -> repeat(1_000) { ping.copyInto(b, it * ping.size) } }
        var maxQueued = 0
        repeat(100) {
            if (!s.core.isClosed) s.send(batch)
            maxQueued = maxOf(maxQueued, s.core.controlQueued)
        }
        assertTrue(maxQueued <= 10_000, "queued $maxQueued")
        s.assertConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM)
        // a peer that reads its answers is not punished for a burst within the glitch budget
        val ok = server()
        repeat(5) {
            ok.send(batch)
            ok.read()
        }
        assertEquals(false, ok.core.isClosed)
    }

    @Test
    fun negative_settingsFloodBounded() {
        // CVE-2019-9515: SETTINGS frames, each owed an acknowledgement
        val s = server()
        val settings = FrameEncoder.settings(intArrayOf(0x3), longArrayOf(100))
        repeat(20_000) { if (!s.core.isClosed) s.send(settings) }
        assertTrue(s.core.controlQueued <= 10_000)
        s.assertConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM)
    }

    @Test
    fun negative_settingsFloodWithQueuedDataBounded() {
        // CVE-2019-9515 while a SETTINGS shrinking the initial window has our DATA queued (RFC 9113 section 6.9.2): the peer
        // stops reading and floods SETTINGS. Every ACK is queued at once, and the queue keeps its bound (a small one here,
        // so the glitch budget does not end the connection first).
        val s =
            server(
                http2Settings {
                    floodLimits {
                        maxControlFramesQueued = 100
                    }
                },
            )
        s.send(s.headers(1, endStream = true))
        s.core.sendHeaders(1, OK, endStream = false)
        assertEquals(16_384, s.core.sendData(1, ByteArray(16_384), 0, 16_384, endStream = false))
        s.send(FrameEncoder.settings(intArrayOf(0x4), longArrayOf(1_000))) // shrinks: its ACK is queued at once
        assertEquals(1, s.core.controlQueued)
        val settings = FrameEncoder.settings(intArrayOf(0x3), longArrayOf(100))
        var sent = 0
        while (sent < 1_000 && !s.core.isClosed) {
            s.send(settings)
            sent++
        }
        assertEquals(100, sent) // 1 + 99 fill the bound of 100; the next one ends the connection
        assertTrue(s.core.controlQueued <= 100)
        s.assertConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM)
        assertTrue("control frames queued" in s.goAway()!!.debug.decodeToString())
    }

    /**
     * Fuzz finding (http2.connectionServer, 2026-12-04): our own GOAWAY was queued past the control-frame bound, so a
     * connection whose peer left the queue full held one frame more than the bound (CVE-2019-9512/9515 accounting). A GOAWAY
     * of ours on a full queue now ends the connection with ENHANCE_YOUR_CALM instead: at once, and as the second step of a
     * graceful one (both fail without the fix); the first graceful step only pins the outcome, its PING closed it before too.
     */
    @Test
    fun negative_ourGoAwayKeepsTheControlBound() {
        val bound = 3
        val limits = http2Settings { floodLimits { maxControlFramesQueued = bound } }
        val settings = FrameEncoder.settings(intArrayOf(0x3), longArrayOf(100))

        fun full(): RawH2Peer =
            server(limits).also { s ->
                s.send(s.headers(1, endStream = false)) // a stream stays open: the connection does not finish at the GOAWAY
                repeat(bound) { s.send(settings) } // three acknowledgements the peer never reads
                assertEquals(bound, s.core.controlQueued)
            }
        // a GOAWAY at once
        full().let { s ->
            s.core.goAway(Http2ErrorCode.NO_ERROR, ByteArray(0), graceful = false, s.now)
            assertTrue(s.core.controlQueued <= bound, "control frames ${s.core.controlQueued}")
            s.assertConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM)
        }
        // the first step of a graceful one: the outcome only (before the fix its PING hit the bound and closed it the same way)
        full().let { s ->
            s.core.goAway(Http2ErrorCode.NO_ERROR, ByteArray(0), graceful = true, s.now)
            assertTrue(s.core.controlQueued <= bound, "control frames ${s.core.controlQueued}")
            s.assertConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM)
        }
        // its second step, when the PING returns and the peer filled the queue meanwhile
        server(limits).let { s ->
            s.send(s.headers(1, endStream = false))
            s.core.goAway(Http2ErrorCode.NO_ERROR, ByteArray(0), graceful = true, s.now)
            assertEquals(2, s.core.controlQueued) // GOAWAY and its PING
            s.send(settings)
            assertEquals(bound, s.core.controlQueued)
            s.send(FrameEncoder.ping(true, s.core.gracefulPing))
            assertTrue(s.core.controlQueued <= bound, "control frames ${s.core.controlQueued}")
            s.assertConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM)
        }
    }

    @Test
    fun nothingIsReportedAfterClosed() {
        // the queue's bound ends the connection inside the handling of a SETTINGS frame, which then goes on to its own report
        // (SettingsChanged); the glitch budget would end it before that point
        val s = server(http2Settings { floodLimits { maxControlFramesQueued = 50 } })
        val settings = FrameEncoder.settings(intArrayOf(0x3), longArrayOf(100))
        repeat(51) { s.send(settings) }
        s.assertConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM)
        assertContains(s.goAway()!!.debug.decodeToString(), "50 control frames queued")
        assertIs<H2Event.Closed>(s.allEvents.last(), "the frame that tripped the limit reported nothing after it")
    }

    @Test
    fun pingsBetweenOurDataAreFree() {
        // a gRPC client measures bandwidth with a PING per burst of DATA it receives (grpc-go bdp_estimator.go): PINGs
        // that follow DATA or HEADERS we wrote cost nothing, as grpc-go's own server resets its ping strikes then
        val s = server()
        s.send(s.headers(1, endStream = true))
        s.core.sendHeaders(1, OK, endStream = false)
        repeat(20_000) {
            assertEquals(10, s.core.sendData(1, ByteArray(10), 0, 10, endStream = false))
            s.read()
            s.send(FrameEncoder.windowUpdate(0, 10), FrameEncoder.windowUpdate(1, 10), FrameEncoder.ping(false, it.toLong()))
            s.read()
        }
        assertEquals(false, s.core.isClosed)
        // PINGs with nothing of ours in between are glitches
        repeat(11_000) { if (!s.core.isClosed) s.send(FrameEncoder.ping(false, 1)).also { s.read() } }
        s.assertConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM)
    }

    @Test
    fun pingAnswersKeepTheirOrder() {
        val s = server()
        s.send(FrameEncoder.ping(false, 1), FrameEncoder.ping(false, 2), FrameEncoder.ping(false, 3))
        assertEquals(listOf(1L, 2L, 3L), s.read().filterIsInstance<Frame.Ping>().map { it.payload })
    }

    @Test
    fun negative_emptyDataFlood() {
        // CVE-2019-9518: DATA frames with no content and no END_STREAM
        val s = server()
        s.send(s.headers(1, endStream = false))
        repeat(100) { s.send(s.data(1, 0)) }
        assertEquals(false, s.core.isClosed)
        s.send(s.data(1, 0))
        s.assertConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM)
        // content in between resets the count
        val ok = server()
        ok.send(ok.headers(1, endStream = false))
        repeat(10) {
            repeat(100) { ok.send(ok.data(1, 0)) }
            ok.send(ok.data(1, 1))
        }
        assertEquals(false, ok.core.isClosed)
    }

    @Test
    fun negative_rapidResetExhaustsBudget() {
        // CVE-2023-44487: HEADERS + RST_STREAM, 2000 times within one second; the engine ends each handler at its reset
        val s = server()
        var maxRunning = 0
        var opened = 0
        for (i in 0 until 2_000) {
            if (s.core.isClosed) break
            val id = 1 + 2 * i
            s.now = i * 500_000L // 2000 in one second
            s.send(s.headers(id, endStream = true), FrameEncoder.rstStream(id, Http2ErrorCode.CANCEL.code))
            for (e in s.events()) {
                if (e is H2Event.HeadersReceived) opened++
                if (e is H2Event.StreamReset) s.core.release(e.streamId)
            }
            maxRunning = maxOf(maxRunning, s.core.activeStreams)
            s.read()
        }
        s.assertConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM)
        assertTrue(opened in 1_000..1_020, "streams before GOAWAY: $opened") // the burst of 1000, plus the refill of 33/s
        assertTrue(maxRunning <= 100)
    }

    @Test
    fun negative_rapidResetHandlersStayWithinConcurrency() {
        // the same attack against an engine whose handlers keep running after the reset: they still count (golang/go#63417)
        val s = server()
        var maxRunning = 0
        for (i in 0 until 2_000) {
            if (s.core.isClosed) break
            val id = 1 + 2 * i
            s.send(s.headers(id, endStream = true), FrameEncoder.rstStream(id, Http2ErrorCode.CANCEL.code))
            s.events()
            maxRunning = maxOf(maxRunning, s.core.activeStreams)
            s.read()
        }
        // a request past those 100 waits for a handler to return ([HeldRequest]) and is gone with its reset
        assertEquals(100, maxRunning)
        assertEquals(100, s.allEvents.count { it is H2Event.HeadersReceived })
        assertEquals(emptyList(), s.resets())
        assertEquals(1 + 2 * 500, s.core.lastPeerStreamId)
        s.assertConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM) // more than 4 x 100 in a row that no handler could take
    }

    @Test
    fun clientIsNotPunishedForServerResets() {
        // section 8.1: a server may answer early and reset the request stream with NO_ERROR; a client counts no reset budget
        // (nghttp2 applies its reset limit on servers only)
        val c = RawH2Peer(Role.CLIENT)
        c.handshake()
        for (i in 0 until 2_000) {
            c.now = i * 500_000L // 2000 in one second
            val id = c.core.openStream(GET, endStream = false)
            c.read()
            c.send(c.headers(id, OK, endStream = true), FrameEncoder.rstStream(id, Http2ErrorCode.NO_ERROR.code))
            c.events()
            c.core.release(id)
        }
        assertEquals(false, c.core.isClosed)
    }

    @Test
    fun negative_madeYouResetCountsOurResets() {
        // CVE-2025-8671: frames that make *us* reset streams (WINDOW_UPDATE of 0), never a RST_STREAM from the peer
        val s = server()
        for (i in 0 until 12_000) {
            if (s.core.isClosed) break
            val id = 1 + 2 * i
            s.send(s.headers(id, endStream = true), FrameEncoder.windowUpdate(id, 0))
            for (e in s.events()) if (e is H2Event.StreamReset) s.core.release(e.streamId)
            s.read()
        }
        s.assertConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM)
        // they take from the glitch budget (10 000, as nghttp2), not from the client's own reset budget
        assertTrue(s.resets().size in 9_990..10_010, "our resets before GOAWAY: ${s.resets().size}")
    }

    @Test
    fun negative_resetStreamStillRunningCountsTowardConcurrency() {
        val s =
            server(
                http2Settings {
                    maxConcurrentStreams = 2
                },
            )
        s.send(s.headers(1, endStream = false), s.headers(3, endStream = false))
        s.send(FrameEncoder.rstStream(1, 8), FrameEncoder.rstStream(3, 8)) // reset, but their handlers have not returned
        s.send(s.headers(5, endStream = true), s.headers(7, endStream = true)) // within the client's limit: they wait
        assertEquals(listOf(1, 3), s.events().filterIsInstance<H2Event.HeadersReceived>().map { it.streamId })
        s.core.release(1)
        assertEquals(listOf(5), s.events().filterIsInstance<H2Event.HeadersReceived>().map { it.streamId })
        s.core.release(3)
        assertEquals(listOf(7), s.events().filterIsInstance<H2Event.HeadersReceived>().map { it.streamId })
        s.read()
        assertEquals(emptyList(), s.resets())
    }

    @Test
    fun resetBudgetRefills() {
        // a browser that cancels 30 streams a second for a minute is not punished (33 per second refill)
        val s = server()
        var id = 1
        for (sec in 0 until 60) {
            for (k in 0 until 30) {
                s.now = sec * SECOND + k * 30 * MS
                s.send(s.headers(id, endStream = true), FrameEncoder.rstStream(id, Http2ErrorCode.CANCEL.code))
                for (e in s.events()) if (e is H2Event.StreamReset) s.core.release(e.streamId)
                id += 2
            }
            s.read()
        }
        assertEquals(false, s.core.isClosed)
        assertEquals(null, s.goAway())
    }

    /**
     * A budget refills at one a second at least (ADR-0026: one `RateLimit`, both values at least 1): the "never refills"
     * budget of `resetsPerSecond = 0` is gone, refused when the settings are made.
     */
    @Test
    fun negative_zeroRefillRateIsRefused() {
        assertFailsWith<IllegalArgumentException> { http2Settings { floodLimits { resets = RateLimit(0, 10) } } }
        assertFailsWith<IllegalArgumentException> { http2Settings { floodLimits { glitches = RateLimit(0, 10) } } }
    }

    @Test
    fun negative_interimResponseFloodBounded() {
        // a server that answers with 1xx responses forever: all of them together stay within the field section limit
        val c =
            RawH2Peer(
                Role.CLIENT,
                http2Settings {
                    maxFieldSectionSize = 4_096
                },
            )
        c.handshake()
        val id = c.core.openStream(GET, endStream = true)
        c.read()
        val interim = listOf(":status" to "103", "link" to "</style.css>; rel=preload")
        var delivered = 0
        repeat(1_000) {
            c.send(c.headers(id, interim, endStream = false))
            delivered += c.events().count { it is H2Event.HeadersReceived }
        }
        assertTrue(delivered in 1..60, "interim responses delivered: $delivered")
        c.assertStreamError(id, Http2ErrorCode.CANCEL)
        assertEquals(1, c.allEvents.filterIsInstance<H2Event.StreamReset>().size)
    }

    @Test
    fun negative_priorityFloodCreatesNoState() {
        // CVE-2019-9513: PRIORITY frames build no tree here (section 5.3.2): no state, no output; each is a glitch, so a
        // flood ends with ENHANCE_YOUR_CALM after the budget (10 000) while a steady 300 a second goes on
        val s = server()
        repeat(9_000) { s.send(FrameEncoder.priority(1 + 2 * it, 1 + 2 * ((it + 1) % 9_000))) }
        assertEquals(0, s.core.activeStreams)
        assertEquals(emptyList(), s.read())
        assertEquals(false, s.core.isClosed)
        repeat(2_000) { if (!s.core.isClosed) s.send(FrameEncoder.priority(3, 1)) }
        s.assertConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM)
        val steady = server()
        for (i in 0 until 30_000) {
            steady.now = i * (SECOND / 300)
            steady.send(FrameEncoder.priority(3, 1))
        }
        assertEquals(false, steady.core.isClosed)
    }
}
