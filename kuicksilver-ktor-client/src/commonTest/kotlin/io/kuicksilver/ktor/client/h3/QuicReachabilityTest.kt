// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client.h3

import io.kuicksilver.ktor.client.QuicHandshakeProgress
import io.kuicksilver.ktor.network.TcpAddress
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

class QuicReachabilityTest {
    private var now = 0L
    private val r = QuicReachability { now }

    private val source = TcpAddress(byteArrayOf(10, 0, 0, 9), 0)

    private fun address(
        n: Int,
        port: Int = 443,
    ) = QuicPath(TcpAddress(byteArrayOf(10, 0, (n shr 8).toByte(), n.toByte()), port), source)

    @Test fun negative_anUnknownAddressIsNeitherTrustedNorAvoided() {
        assertFalse(r.answers(address(1)))
        assertFalse(r.silent(address(1)))
    }

    @Test fun aFailureEndsTheTrustAndNothingElse() {
        r.answered(address(1))
        val early = r.handedOutEarly(address(1)) { true }
        r.failed(address(1), early)
        assertFalse(r.answers(address(1)))
        assertFalse(r.silent(address(1)))
        r.wasSilent(address(1))
        r.failed(address(1), early) // an older connection's failure: the silence stays
        assertTrue(r.silent(address(1)))
    }

    /** The connection's own end decides, not when a watcher of its handshake gets to run. */
    @Test fun negative_anEarlyConnectionThatFailedIsNotTrustedBeforeItsWatcherRan() {
        var failed = false
        r.answered(address(1))
        val early = r.handedOutEarly(address(1)) { failed }
        assertTrue(r.answers(address(1)), "a second setup may go early meanwhile")
        failed = true
        assertFalse(r.answers(address(1)))
        r.answered(address(1)) // a later handshake completed
        assertTrue(r.answers(address(1)))
        r.failed(address(1), early) // the watcher, late: the later handshake outweighs it
        assertTrue(r.answers(address(1)))
    }

    /** Setups of two origins to one address: each connection's failure counts, whichever was handed out last. */
    @Test fun negative_theFirstOfTwoEarlyConnectionsIsStillWatched() {
        var failed = false
        r.answered(address(1))
        val first = r.handedOutEarly(address(1)) { failed }
        val second = r.handedOutEarly(address(1)) { false }
        assertEquals(2, r.earlyForTest(address(1)))
        failed = true
        assertFalse(r.answers(address(1)))
        r.failed(address(1), first)
        assertFalse(r.answers(address(1)))
        r.answered(address(1), second) // its handshake completed after that
        assertTrue(r.answers(address(1)))
        assertEquals(0, r.earlyForTest(address(1)))
    }

    /** One's success does not hide that the other is still in its handshake. */
    @Test fun negative_theOtherEarlyConnectionMayStillFail() {
        var failed = false
        r.answered(address(1))
        val first = r.handedOutEarly(address(1)) { failed }
        val second = r.handedOutEarly(address(1)) { false }
        r.answered(address(1), second)
        assertEquals(1, r.earlyForTest(address(1)))
        failed = true
        assertFalse(r.answers(address(1)))
        r.failed(address(1), first)
        assertFalse(r.answers(address(1)))
    }

    /** An attempt that read the trust before another connection's failure ended it does not bring it back. */
    @Test fun negative_aConnectionHandedOutLateRestoresNoTrust() {
        r.answered(address(1))
        val first = r.handedOutEarly(address(1)) { true }
        r.failed(address(1), first)
        r.handedOutEarly(address(1)) { false }
        assertFalse(r.answers(address(1)))
    }

    @Test fun negative_nothingIsKnownOnceTheNetworkIsGone() {
        r.answered(address(1))
        r.wasSilent(address(2))
        r.end()
        r.answered(address(3))
        assertFalse(r.answers(address(1)))
        assertFalse(r.silent(address(2)))
        assertFalse(r.answers(address(3)))
    }

    @Test fun onlyAnAttemptThatHadItsTimeAndGotNoPacketCountsAsSilent() {
        val none = QuicHandshakeProgress.NoPacketReceived
        val delay = 250.milliseconds
        assertTrue(countsAsSilent(none, failed = false, ran = delay, delay))
        assertTrue(countsAsSilent(none, failed = true, ran = null, delay))
        assertFalse(countsAsSilent(none, failed = false, ran = 249.milliseconds, delay))
        assertFalse(countsAsSilent(none, failed = false, ran = null, delay))
        for (some in listOf(QuicHandshakeProgress.HandshakeStarted, null)) {
            assertFalse(countsAsSilent(some, failed = false, ran = 1.seconds, delay), "$some")
            assertFalse(countsAsSilent(some, failed = true, ran = null, delay), "$some")
        }
    }

    @Test fun silenceEndsWithAnAnswerOrItsTime() {
        r.wasSilent(address(1))
        r.answered(address(1))
        assertFalse(r.silent(address(1)))
        r.wasSilent(address(1))
        assertFalse(r.answers(address(1)), "the latest word counts")
        now += QuicReachability.SILENT_MILLIS - 1
        assertTrue(r.silent(address(1)))
        now++
        assertFalse(r.silent(address(1)))
    }

    @Test fun anotherPortIsAnotherAddress() {
        r.answered(address(1))
        assertFalse(r.answers(address(1, port = 8443)))
    }

    /** RFC 8305 section 4: the data "MUST NOT be used across different network interfaces". */
    @Test fun negative_whatOneSourceLearnedIsNotUsedFromAnother() {
        val other = TcpAddress(byteArrayOf(192.toByte(), 168.toByte(), 0, 9), 0)
        r.answered(address(1))
        r.wasSilent(address(2))
        assertFalse(r.answers(address(1).copy(source = other)))
        assertFalse(r.silent(address(2).copy(source = other)))
        r.wasSilent(address(1).copy(source = other))
        assertTrue(r.answers(address(1)), "nor does it change what the first one learned")
    }

    @Test fun negative_theOldestAddressesAreForgottenPastTheBound() {
        for (n in 0..QuicReachability.MAX_ADDRESSES) r.answered(address(n))
        assertFalse(r.answers(address(0)))
        assertTrue(r.answers(address(1)))
        assertTrue(r.answers(address(QuicReachability.MAX_ADDRESSES)))
    }

    @Test fun negative_anAddressHeardOfAgainIsNotTheOldest() {
        for (n in 0 until QuicReachability.MAX_ADDRESSES) r.answered(address(n))
        r.answered(address(0))
        r.answered(address(QuicReachability.MAX_ADDRESSES))
        assertTrue(r.answers(address(0)))
        assertFalse(r.answers(address(1)))
    }
}
