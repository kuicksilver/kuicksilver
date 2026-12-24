// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, ExperimentalCoroutinesApi::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.discard
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.core.H2ConnectionCore
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.H2
import io.kuicksilver.http2.frame.SettingId
import io.kuicksilver.http2.hpack.HpackEncoder
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The runtime's loops sleep when the core has nothing for them (liveness): the timer once a deadline was handled, the
 * writer once everything was written. Each test puts the connection, in virtual time, into a state where one loop is woken
 * with nothing to do, lets [WATCHED] pass and counts how often the loop went round ([H2Runtime.timerPasses],
 * [H2Runtime.writerPasses]): exactly as often as it had something to do.
 */
class H2LoopLivenessTest {
    /** Holds the frame writer before a pass ([H2Runtime.writerPassForTest]) until the test lets it go on. */
    private class WriterGate {
        private var shut = false
        private val permits = Channel<Unit>(Channel.UNLIMITED)

        /** How many times the writer arrived at the shut gate. */
        var arrivals = 0
            private set

        suspend fun pass() {
            if (!shut) return
            arrivals++
            permits.receive()
        }

        fun shut() {
            shut = true
        }

        /** One pass of a writer held at the gate. */
        fun letOnePass() {
            permits.trySend(Unit)
        }

        fun open() {
            shut = false
            permits.trySend(Unit)
        }
    }

    private class Peer(
        val test: TestScope,
    ) {
        val toServer = ByteChannel(autoFlush = true)
        val fromServer = ByteChannel()
        private var clockReads = 0

        /** The virtual clock. A loop that never suspends would hold the test's only thread: it is stopped here. */
        val clock: () -> Long = {
            check(++clockReads < MAX_CLOCK_READS) { "a loop goes round without a pause" }
            test.nanos()()
        }
        val gate = WriterGate()
        private val hpack = HpackEncoder()
        val server: H2ServerConnection =
            H2ServerConnection.start(toServer, fromServer, Http2Settings.Default, test.backgroundScope, closeTransport = {
                toServer.cancel(null)
                runCatching { fromServer.close() }
            }, clock = clock)

        init {
            server.rt.writerPassForTest = { gate.pass() }
            test.backgroundScope.launch { fromServer.discard() }
        }

        suspend fun send(vararg frames: ByteArray) {
            for (f in frames) toServer.writeFully(f)
            toServer.flush()
            test.runCurrent()
        }

        /**
         * The client's preface with windows no body here fills, and a request on stream 1, with or without its end
         * ([ended]: the end of a request wakes the response's sender once, to let it see a stream closed meanwhile).
         */
        suspend fun openWithARequest(ended: Boolean) {
            send(
                H2.PREFACE,
                FrameEncoder.settings(intArrayOf(SettingId.INITIAL_WINDOW_SIZE), longArrayOf(1L shl 24)),
                FrameEncoder.settingsAck(),
                FrameEncoder.windowUpdate(0, (1 shl 24) - 65_535),
                FrameEncoder.headers(
                    1,
                    hpack.encode(listOf(":method" to "GET", ":scheme" to "https", ":authority" to "example.com", ":path" to "/")),
                    endStream = ended,
                    endHeaders = true,
                ),
            )
        }

        fun <T> core(block: H2ConnectionCore.() -> T): T = server.rt.lock.withLock { server.rt.core.block() }

        /** Shuts the gate and brings the writer to it (a PING makes it look for output). */
        suspend fun holdTheWriter() {
            val before = gate.arrivals
            gate.shut()
            send(FrameEncoder.ping(false, 1))
            assertEquals(before + 1, gate.arrivals, "the writer is held")
        }
    }

    private fun peerTest(block: suspend Peer.() -> Unit) = runTest { Peer(this).block() }

    /**
     * A stream's writer was told to hand over its next DATA frame and does not come ([H2ConnectionCore.REFILL_GRACE_NANOS]),
     * the peer does not read (the frame writer is held) and a control frame is queued: when the moment has passed, the
     * timer handles it once and sleeps.
     */
    @Test fun theTimerSleepsOnceAWritersMomentHasPassed() =
        peerTest {
            openWithARequest(ended = false)
            val r = server.requests.receive()
            holdTheWriter()
            r.respond(200)
            test.backgroundScope.launch { r.sendBody(ByteReadChannel(ByteArray(32_768))) }
            test.runCurrent()
            assertTrue(core { writers.isNotEmpty() }, "the body's sender waits with its second frame")
            server.rt.holdDispatchForTest() // the sender is slow: it does not hear of the window yet
            val arrived = gate.arrivals
            gate.letOnePass() // the PING's answer, the response head and the first DATA frame are written
            test.runCurrent()
            assertEquals(arrived + 1, gate.arrivals, "the writer wrote the first DATA frame")
            assertEquals(clock() + H2ConnectionCore.REFILL_GRACE_NANOS, core { nextTimeout() }, "the others wait for the sender")
            send(FrameEncoder.ping(false, 2))
            assertEquals(1, core { controlQueued }, "the second PING's answer is queued")
            val before = server.rt.timerPasses
            test.advanceTimeBy(WATCHED)
            test.runCurrent()
            val passes = server.rt.timerPasses - before
            assertFalse(core { isClosed }, "the connection goes on")
            assertEquals(null, core { nextTimeout() }, "the deadline is over ($passes passes of the timer's loop)")
            // one pass handles the deadline and wakes the timer, for whatever moved; the next one finds no deadline, the last one
            // was woken by that handling and sleeps
            assertEquals(3, passes, "passes of the timer for one deadline")
        }

    /**
     * A response head is queued for a stream the client then resets, after its GOAWAY, while it does not read (the frame
     * writer is held): the connection is over with nothing left to write, so the writer, once the client reads again, ends
     * and closes the transport in order.
     */
    @Test fun theWriterEndsOnceAFinishedConnectionHasNothingLeftToWrite() =
        peerTest {
            openWithARequest(ended = true)
            val r = server.requests.receive()
            holdTheWriter()
            r.respond(200, endStream = true)
            r.release()
            send(FrameEncoder.goAway(1, Http2ErrorCode.NO_ERROR.code, ByteArray(0)), FrameEncoder.rstStream(1, Http2ErrorCode.CANCEL.code))
            assertTrue(server.rt.ended.isCompleted, "the connection is over")
            assertFalse(server.rt.closed.isCompleted, "its writer is held")
            val before = server.rt.writerPasses
            gate.open()
            test.advanceTimeBy(WATCHED)
            test.runCurrent()
            val passes = server.rt.writerPasses - before
            assertTrue(server.rt.closed.isCompleted, "the writer did not end after the connection's end ($passes passes of its loop)")
            assertEquals(2, passes, "one pass writes the PING's answer, the next one finds nothing and ends")
        }

    private companion object {
        /** The time in which a loop that does not sleep goes round again and again (each millisecond, at its slowest). */
        val WATCHED = 1.seconds

        /** Far above what these connections read, far below what a loop without a pause reads. */
        const val MAX_CLOCK_READS = 100_000
    }
}
