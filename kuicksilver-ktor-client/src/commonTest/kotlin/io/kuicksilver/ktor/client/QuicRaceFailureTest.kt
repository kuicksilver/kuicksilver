// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.kuicksilver.ktor.client.h1.refusedByPeer
import io.kuicksilver.ktor.client.h3.provesAnAnswer
import io.kuicksilver.ktor.client.h3.quicRaceFailure
import io.kuicksilver.ktor.client.h3.withAttempts
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TimeoutKind
import io.kuicksilver.quic.TransportError
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * What a QUIC address race reports when every attempt failed: a refusal (no broken mark: the engine's mark rule, docs/spec/endpoint-selection.md) only when
 * every address whose failure counts refused, the attempts' failures kept with a timeout.
 */
class QuicRaceFailureTest {
    private fun refused() =
        QuicException.ConnectionLost.TransportClosed(TransportError.CONNECTION_REFUSED, 0, "", ByteArray(0), Initiator.Peer)

    private fun closed() = QuicException.ConnectionLost.TransportClosed(0xa, 0, "", ByteArray(0), Initiator.Peer)

    @Test fun everyAddressRefusedIsARefusal() {
        val a = refused()
        val b = refused()
        assertSame(b, quicRaceFailure(listOf(a, b)))
    }

    @Test fun negative_oneAddressThatDidNotRefuseDecides() {
        // in either order: the result does not depend on which attempt failed last
        val other = closed()
        assertSame(other, quicRaceFailure(listOf(refused(), other)))
        assertSame(other, quicRaceFailure(listOf(other, refused())))
    }

    /** What proves an answer without a decrypted packet, and what says only that nothing came. */
    @Test fun anAnswerIsToldFromSilence() {
        val lost =
            listOf(
                closed() to true,
                QuicException.ConnectionLost.VersionNegotiation(listOf(2), listOf(1)) to true,
                QuicException.ConnectionLost.StatelessReset() to true,
                kotlinx.io.IOException("wrapped", refused()) to true,
                QuicException.ConnectionLost.Timeout(TimeoutKind.Handshake, 10.seconds) to false,
                QuicException.ConnectionLost.NoViablePath() to false,
                QuicException.ConnectionLost.TransportClosed(0x1, 0, "", ByteArray(0), Initiator.Local) to false,
                kotlinx.io.IOException("no socket") to false,
            )
        for ((e, answer) in lost) assertEquals(answer, provesAnAnswer(e), "$e")
    }

    @Test fun aRefusedTcpConnectIsAnAnswer() {
        assertTrue(refusedByPeer(kotlinx.io.IOException("Failed to connect to 192.0.2.1:1.", IllegalStateException("Connection refused"))))
        assertFalse(refusedByPeer(kotlinx.io.IOException("Network is unreachable")))
        assertFalse(refusedByPeer(kotlinx.io.IOException()))
    }

    @Test fun aTimeoutCarriesEveryAttempt() {
        val attempts = listOf(refused(), closed())
        val t = IllegalStateException("timed out").withAttempts(attempts + attempts.first())
        assertEquals(attempts, t.suppressedExceptions)
    }
}
