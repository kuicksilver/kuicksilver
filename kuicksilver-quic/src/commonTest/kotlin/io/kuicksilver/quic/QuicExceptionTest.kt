// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import kotlinx.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.time.Duration.Companion.seconds

class QuicExceptionTest {
    @Test fun isKotlinxIoException() {
        val e: Throwable = QuicException.ConnectionLost.Timeout(TimeoutKind.Idle, 30.seconds)
        assertIs<IOException>(e)
        assertIs<QuicException.ConnectionLost>(e)
    }

    @Test fun frameTypeIsNonNull() {
        // 0.2.0: the frame type is always known (0 when no frame triggered the error), so the API no longer makes callers handle null
        val ft: Long = QuicException.ConnectionLost.TransportClosed(0x0a, 0x06, "", ByteArray(0), Initiator.Peer).frameType
        assertEquals(0x06L, ft)
    }

    @Test fun createCopyKeepsFieldsAndNamesItsOrigin() {
        val cause = IllegalStateException("boom")
        val e = QuicException.ConnectionLost.TransportClosed(0x0130L, 0L, "bad cert", byteArrayOf(1, 2), Initiator.Local, cause)
        assertNull(e.copiedFrom, "an exception that is no copy names none")
        val copy = e.createCopy()
        assertIs<QuicException.ConnectionLost.TransportClosed>(copy)
        assertEquals(0x0130L, copy.code)
        assertEquals("bad cert", copy.reason)
        assertEquals(Initiator.Local, copy.initiator)
        assertSame(cause, copy.cause, "the copy has the cause its original was created with")
        assertSame(e, copy.copiedFrom, "and names the exception it was made from")
        assertEquals(e.message, copy.message)
        val r = QuicException.StreamError.Reset(4, 7, Initiator.Peer)
        val rc = r.createCopy()
        assertIs<QuicException.StreamError.Reset>(rc)
        assertEquals(4, rc.streamId)
        assertEquals(7, rc.code)
        assertNull(rc.cause)
        assertSame(r, rc.copiedFrom, "also for an exception without a cause")
    }

    /**
     * Every kind of QuicException: a copy is of the same class, has the same message and cause and names what it was made
     * from; a copy of a copy names the copy; nothing is added to the suppressed exceptions.
     */
    @Test fun negative_everyCopyNamesItsOriginAndKeepsItsCause() {
        val why = kotlinx.io.IOException("no route to host")
        val all =
            listOf<QuicException>(
                QuicException.ConnectionLost.TransportClosed(0x0130L, 0L, "x", ByteArray(0), Initiator.Peer, why),
                QuicException.ConnectionLost.ApplicationClosed(3, "bye", Initiator.Local),
                QuicException.ConnectionLost.Timeout(TimeoutKind.Idle, 30.seconds),
                QuicException.ConnectionLost.VersionNegotiation(listOf(2), listOf(1)),
                QuicException.ConnectionLost.NoViablePath(why),
                QuicException.ConnectionLost.NoViablePath(),
                QuicException.ConnectionLost.StatelessReset(),
                QuicException.ConnectionLost.ZeroRttRejected(),
                QuicException.ConnectionLost.ServerConnectionIdChanged(true),
                QuicException.ConnectionLost.Internal("bug", why),
                QuicException.StreamError.Reset(4, 7, Initiator.Peer),
                QuicException.StreamError.Stopped(4, 7, Initiator.Peer),
                QuicException.StreamError.EarlyDataRejected(4),
                QuicException.DatagramTooLarge(2000, 1200),
                QuicException.DatagramUnsupported(DatagramUnsupportedReason.PeerDoesNotSupport),
                QuicException.DontFragmentUnavailable(IpFamily.V6, "test", permanent = true),
                QuicException.EndpointClosing(),
            )
        for (e in all) {
            val own = e.cause
            val first = e.createCopy()!!
            val second = first.createCopy()!!
            assertEquals(e::class, first::class, "$e")
            assertEquals(e::class, second::class, "$e")
            assertEquals(e.message, first.message, "$e")
            assertEquals(e.message, second.message, "a copy of a copy of $e")
            assertSame(own, first.cause, "$e: the cause is unchanged")
            assertSame(own, second.cause, "a copy of a copy of $e")
            assertSame(e, first.copiedFrom, "$e")
            assertSame(first, second.copiedFrom, "a copy of a copy of $e names the copy")
            assertNull(e.copiedFrom, "making copies changes nothing about $e")
            assertEquals(emptyList(), first.suppressedExceptions, "$e: nothing is attached")
        }
    }

    /** What a layer above attached as suppressed (a client engine's call diagnostics) survives the coroutines' copy. */
    @Test fun createCopyKeepsTheSuppressed() {
        val attached = IllegalStateException("attached above")
        val copies =
            listOf<QuicException>(
                QuicException.ConnectionLost.Timeout(TimeoutKind.Handshake, 1.seconds),
                QuicException.ConnectionLost.TransportClosed(0x0130L, 0L, "", ByteArray(0), Initiator.Peer),
                QuicException.ConnectionLost.ApplicationClosed(0, "", Initiator.Peer),
                QuicException.ConnectionLost.StatelessReset(),
                QuicException.StreamError.Reset(4, 7, Initiator.Peer),
                QuicException.DontFragmentUnavailable(IpFamily.V4, "test", permanent = false),
                QuicException.EndpointClosing(),
            ).map { e ->
                e.addSuppressed(attached)
                e.createCopy()
            }
        for (c in copies) assertSame(attached, c!!.suppressedExceptions.single(), "$c")
    }

    @Test fun cryptoCodeIs0x0100PlusAlert() {
        assertEquals(0x0130L, TransportError.crypto(48))
        assertEquals(0x0178L, TransportError.crypto(120))
        assertEquals(0x0100L, TransportError.CRYPTO_ERROR_BASE)
    }
}
