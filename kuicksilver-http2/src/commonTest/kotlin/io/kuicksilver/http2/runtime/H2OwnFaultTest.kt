// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, ExperimentalKuicksilverApi::class, ExperimentalCoroutinesApi::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.io.ConnectionEndedException
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration

/**
 * An exception out of this side's own code in one of the connection's loops (the core, an engine callback run while the
 * loop dispatches the core's events, the engine's clock) is not the transport's: the connection ends with INTERNAL_ERROR
 * as this side's doing, with the exception as the cause, never as a connection the peer or the network lost; and none of
 * the loops lets it escape as an uncaught exception of its coroutine (kotlinx-coroutines-test fails a test on one).
 */
class H2OwnFaultTest {
    private class Raw {
        val toServer = ByteChannel()
        val toClient = ByteChannel()
        var closes = 0

        suspend fun write(vararg frames: ByteArray) {
            for (f in frames) toClient.writeFully(f)
            toClient.flush()
        }

        fun close() {
            closes++
            toServer.close()
            toClient.close()
        }
    }

    private class Faults {
        var onChange = false
        var clock = false
        val thrown = IllegalStateException("a fault of this side (the test)")
    }

    private suspend fun TestScope.client(
        raw: Raw,
        faults: Faults,
    ): H2ClientConnection {
        val c =
            H2ClientConnection.start(
                raw.toClient,
                raw.toServer,
                Http2Settings.Default,
                backgroundScope,
                Duration.INFINITE,
                { raw.close() },
                onChange = { if (faults.onChange) throw faults.thrown },
                clock = {
                    if (faults.clock) throw faults.thrown
                    testScheduler.currentTime * 1_000_000
                },
            )
        raw.write(FrameEncoder.settings(IntArray(0), LongArray(0)))
        runCurrent()
        return c
    }

    private fun H2ClientConnection.get(): H2ClientStream {
        assertTrue(tryReserve())
        return open("GET", "https", "example.com", "/", emptyList(), endStream = true)
    }

    private fun assertOwnFault(
        cause: Throwable?,
        faults: Faults,
    ) {
        val closed = assertIs<Http2Exception.ConnectionClosed>(cause, "$cause")
        assertFalse(closed.byPeer, "reported as the peer's doing: $closed")
        assertEquals(Http2ErrorCode.INTERNAL_ERROR, closed.code, "$closed")
        assertSame(faults.thrown, closed.cause, "the fault is the cause")
        assertTrue("internal error" in closed.message.orEmpty(), closed.message)
        assertTrue(generateSequence<Throwable>(closed) { it.cause }.none { it is ConnectionEndedException }, "told as a lost connection")
    }

    /** The reader: an engine callback throws while the reader dispatches what it read (the server's new SETTINGS). */
    @Test fun negative_aCallbackThatThrowsInTheReaderIsNotALostConnection() =
        runTest {
            val raw = Raw()
            val faults = Faults()
            val client = client(raw, faults)
            raw.write(FrameEncoder.settingsAck())
            val s = client.get()
            runCurrent()
            faults.onChange = true
            raw.write(FrameEncoder.settings(IntArray(0), LongArray(0)))
            runCurrent()
            faults.onChange = false
            assertOwnFault(client.closeCause, faults)
            assertOwnFault(assertFailsWith<Http2Exception> { s.response() }, faults)
            assertFalse(client.isUsable)
            advanceTimeBy(3_000)
            runCurrent()
            assertEquals(1, raw.closes, "the transport is closed")
            s.release()
        }

    /**
     * The timer: the SETTINGS acknowledgement never comes, the connection ends with SETTINGS_TIMEOUT (RFC 9113 section
     * 6.5.3) on the timer's coroutine, and the engine's callback for that end throws there.
     */
    @Test fun negative_aCallbackThatThrowsInTheTimerDoesNotEscapeIt() =
        runTest {
            val raw = Raw()
            val faults = Faults()
            val client = client(raw, faults)
            val s = client.get()
            runCurrent()
            faults.onChange = true
            advanceTimeBy(Http2Settings.Default.settingsAckTimeout.inWholeMilliseconds + 1)
            runCurrent()
            faults.onChange = false
            val closed = assertIs<Http2Exception.ConnectionClosed>(client.closeCause)
            assertEquals(Http2ErrorCode.SETTINGS_TIMEOUT, closed.code, "the connection's own end came first: $closed")
            assertFailsWith<Http2Exception.ConnectionClosed> { s.response() }
            advanceTimeBy(3_000)
            runCurrent()
            assertEquals(1, raw.closes, "the transport is closed")
            s.release()
        }

    /**
     * The writer: the engine's clock throws as the writer asks the core for output, and again for the GOAWAY of the
     * connection's end. Nothing more can be written, so the transport is closed, and the streams fail all the same.
     */
    @Test fun negative_aFaultInTheWriterIsNotALostConnection() =
        runTest {
            val raw = Raw()
            val faults = Faults()
            val client = client(raw, faults)
            raw.write(FrameEncoder.settingsAck())
            runCurrent()
            val s = client.get() // its HEADERS wait for the writer
            client.writerPassForTest = { faults.clock = true }
            runCurrent()
            faults.clock = false
            client.writerPassForTest = null
            assertOwnFault(client.closeCause, faults)
            assertOwnFault(assertFailsWith<Http2Exception> { s.response() }, faults)
            runCurrent()
            assertEquals(1, raw.closes, "the transport is closed")
            assertTrue(client.isClosed)
            s.release()
        }
}
