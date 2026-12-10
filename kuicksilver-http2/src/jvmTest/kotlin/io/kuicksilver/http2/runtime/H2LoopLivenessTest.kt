// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, ExperimentalAtomicApi::class)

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
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The runtime's loops sleep when the core has nothing for them (liveness): the timer once a deadline was handled, the
 * writer once everything was written. Each test puts the connection, on real threads, into a state where one loop is
 * woken with nothing to do, and counts how often the loop went round ([H2Runtime.timerPasses],
 * [H2Runtime.writerPasses]): a loop that sleeps goes round a handful of times, whatever the machine's load.
 */
class H2LoopLivenessTest {
    /** Holds the frame writer before a pass ([H2Runtime.writerPassForTest]) until the test lets it go on. */
    private class WriterGate {
        @Volatile private var shut = false
        private val permits = Channel<Unit>(Channel.UNLIMITED)

        /** How many times the writer arrived at the shut gate. */
        val arrivals = AtomicInt(0)

        suspend fun pass() {
            if (!shut) return
            arrivals.addAndFetch(1)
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
        val scope: CoroutineScope,
    ) {
        val toServer = ByteChannel(autoFlush = true)
        val fromServer = ByteChannel()
        val clock = AtomicLong(1_000_000_000L)
        val gate = WriterGate()
        private val hpack = HpackEncoder()
        val server: H2ServerConnection =
            H2ServerConnection.start(toServer, fromServer, Http2Settings.Default, scope, closeTransport = {
                toServer.cancel(null)
                runCatching { fromServer.close() }
            }, clock = { clock.load() })

        init {
            server.rt.writerPassForTest = { gate.pass() }
            scope.launch { runCatching { fromServer.discard() } }
        }

        suspend fun send(vararg frames: ByteArray) {
            for (f in frames) toServer.writeFully(f)
            toServer.flush()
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
            val before = gate.arrivals.load()
            gate.shut()
            send(FrameEncoder.ping(false, 1))
            until("the writer is held") { gate.arrivals.load() > before }
        }
    }

    private fun peerTest(block: suspend Peer.() -> Unit) =
        runBlocking {
            val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
            val peer = Peer(scope)
            try {
                peer.block()
            } finally {
                peer.server.rt.releaseDispatchForTest()
                peer.gate.open()
                scope.cancel()
            }
        }

    /**
     * A stream's writer was told to hand over its next DATA frame and does not come ([H2ConnectionCore.REFILL_GRACE_NANOS]),
     * the peer does not read (the frame writer is held) and a control frame is queued: when the moment has passed, the
     * timer handles it once and sleeps.
     */
    @Test fun theTimerSleepsOnceAWritersMomentHasPassed() =
        peerTest {
            openWithARequest(ended = false)
            val r = withTimeout(10.seconds) { server.requests.receive() }
            holdTheWriter()
            r.respond(200)
            scope.launch { runCatching { r.sendBody(ByteReadChannel(ByteArray(32_768))) } }
            until("the body's sender waits with its second frame") { core { writers.isNotEmpty() } }
            server.rt.holdDispatchForTest() // the sender is slow: it does not hear of the window yet
            val arrived = gate.arrivals.load()
            gate.letOnePass() // the PING's answer, the response head and the first DATA frame are written
            until("the writer wrote the first DATA frame") { gate.arrivals.load() > arrived }
            assertEquals(clock.load() + H2ConnectionCore.REFILL_GRACE_NANOS, core { nextTimeout() }, "the others wait for the sender")
            send(FrameEncoder.ping(false, 2))
            until("the second PING's answer is queued") { core { controlQueued > 0 } }
            val before = server.rt.timerPasses
            clock.addAndFetch(H2ConnectionCore.REFILL_GRACE_NANOS + 1_000_000)
            val slept =
                withTimeoutOrNull(5.seconds) {
                    while (core { !isClosed && (nextTimeout() ?: Long.MAX_VALUE) <= clock.load() }) yield()
                } != null
            val passes = server.rt.timerPasses - before
            assertTrue(slept, "a deadline in the past was left to the timer for 5 s ($passes passes of its loop)")
            assertTrue(passes <= MAX_PASSES, "the timer went round $passes times for one deadline")
        }

    /**
     * A response head is queued for a stream the client then resets, after its GOAWAY, while it does not read (the frame
     * writer is held): the connection is over with nothing left to write, so the writer, once the client reads again, ends
     * and closes the transport in order.
     */
    @Test fun theWriterEndsOnceAFinishedConnectionHasNothingLeftToWrite() =
        peerTest {
            openWithARequest(ended = true)
            val r = withTimeout(10.seconds) { server.requests.receive() }
            holdTheWriter()
            r.respond(200, endStream = true)
            r.release()
            send(FrameEncoder.goAway(1, Http2ErrorCode.NO_ERROR.code, ByteArray(0)), FrameEncoder.rstStream(1, Http2ErrorCode.CANCEL.code))
            withTimeout(10.seconds) { server.awaitEnded() }
            val before = server.rt.writerPasses
            gate.open()
            val closed = withTimeoutOrNull(5.seconds) { server.awaitClosed() } != null
            val passes = server.rt.writerPasses - before
            assertTrue(closed, "the writer did not end within 5 s of the connection's end ($passes passes of its loop)")
            assertTrue(passes <= MAX_PASSES, "the writer went round $passes times with nothing to write")
        }

    private companion object {
        /** Far above what a loop that sleeps needs here (a handful), far below what one that does not reaches in a moment. */
        const val MAX_PASSES = 200L

        suspend fun until(
            what: String,
            condition: () -> Boolean,
        ) {
            val met = withTimeoutOrNull(10.seconds) { while (!condition()) yield() } != null
            assertTrue(met, "not reached within 10 s: $what")
        }
    }
}
