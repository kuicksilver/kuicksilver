// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client.h3

import io.kuicksilver.ktor.client.ExpiryClock
import io.kuicksilver.ktor.client.QuicHandshakeProgress
import io.kuicksilver.ktor.client.RequestDns
import io.kuicksilver.ktor.network.AddressResolution
import io.kuicksilver.ktor.network.TcpAddress
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

class QuicReachabilityTest {
    private var now = 0L
    private val r = QuicReachability(ExpiryClock { now })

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

    /** Without a source of networks nothing tells of a change: what a handshake said ends on its own, and a later one renews it. */
    @Test fun negative_anAnswerCountsForAnHour() {
        r.answered(address(1), "a.test")
        now += PATH_HISTORY_MILLIS - 1
        assertTrue(r.answers(address(1)))
        assertEquals(address(1), r.lastAnswered("a.test"))
        r.answered(address(1), "a.test") // the same address again
        now += PATH_HISTORY_MILLIS - 1
        assertTrue(r.answers(address(1)))
        assertEquals(address(1), r.lastAnswered("a.test"))
        now += 1
        assertFalse(r.answers(address(1)))
        assertEquals(null, r.lastAnswered("a.test"))
        assertFalse(r.silent(address(1)), "forgotten, not avoided")
    }

    /** Another origin's handshake with the address says nothing about where the first origin's next one goes. */
    @Test fun negative_anotherOriginsAnswerRenewsTheAddressAlone() {
        r.answered(address(1), "a.test")
        now += PATH_HISTORY_MILLIS / 2
        r.answered(address(1), "b.test")
        now += PATH_HISTORY_MILLIS / 2
        assertTrue(r.answers(address(1)))
        assertEquals(address(1), r.lastAnswered("b.test"))
        assertEquals(null, r.lastAnswered("a.test"))
    }

    /** A connection handed out early proves nothing before its handshake completes, so it does not make the trust last longer. */
    @Test fun negative_anEarlyConnectionRenewsNothingUntilItsHandshake() {
        r.answered(address(1))
        now += PATH_HISTORY_MILLIS - 1
        val early = r.handedOutEarly(address(1)) { false }
        now += 1
        assertFalse(r.answers(address(1)))
        r.answered(address(1), early)
        assertTrue(r.answers(address(1)))
        assertEquals(0, r.earlyForTest(address(1)))
    }

    /** The handshake of a connection handed out early fails after the hour: nothing comes back, nothing stays. */
    @Test fun negative_anEarlyConnectionThatFailsAfterTheHourLeavesNothing() {
        r.answered(address(1))
        val early = r.handedOutEarly(address(1)) { true }
        now += PATH_HISTORY_MILLIS
        r.failed(address(1), early)
        assertFalse(r.answers(address(1)))
        assertEquals(0, r.earlyForTest(address(1)))
    }

    private val ip6 = TcpAddress(ByteArray(16).also { it[0] = 0x20 }, 443)

    private fun ip4(n: Int) = TcpAddress(byteArrayOf(9, 0, 0, n.toByte()), 443)

    @Test fun negative_theTicketWaitsForTheAddressOfTheLastHandshake() =
        runTest {
            r.answered(QuicPath(ip4(1), ip4(1).withPort(0)), "a.test")
            val paths = QuicPaths(r, RequestDns.dualStackSortForTest(), "a.test")
            var ipv4: List<TcpAddress> = listOf(ip4(1))
            val resolution =
                paths.watching(
                    object : AddressResolution {
                        override suspend fun addresses(ipv6: Boolean) = if (ipv6) listOf(ip6) else ipv4
                    },
                )
            paths.order(resolution.addresses(true))
            assertFalse(paths.mayResume(ip6), "IPv4 has not answered")
            resolution.addresses(false)
            assertFalse(paths.mayResume(ip6), "its answer has the address, though the race has not taken it yet")
            ipv4 = listOf(ip4(2))
            resolution.addresses(false)
            assertTrue(paths.mayResume(ip6), "the name has other addresses now")
            paths.order(listOf(ip6, ip4(2)))
            assertTrue(paths.mayResume(ip4(2)))
            assertFalse(paths.mayGoEarly(ip4(2)))
        }

    /** The latest handshake's address counts, not the first one's. */
    @Test fun theOriginsLastAddressIsTheLatestOne() {
        val (first, second) = address(1) to address(2)
        r.answered(first, "a.test")
        r.answered(second, "a.test")
        assertEquals(second, r.lastAnswered("a.test"))
    }

    /** RFC 8305 section 7: on a network with IPv6 alone the resolution says so, and the race must still hear it. */
    @Test fun theWatchedResolutionStillSaysThatItIsIpv6Only() {
        for (alone in listOf(true, false)) {
            val resolution =
                object : AddressResolution {
                    override val ipv6Only get() = alone

                    override suspend fun addresses(ipv6: Boolean) = emptyList<TcpAddress>()
                }
            assertEquals(alone, QuicPaths(r, RequestDns.dualStackSortForTest(), "a.test").watching(resolution).ipv6Only)
        }
    }

    /** The expected address counts only from the source it answered to, for its own origin, and while it is trusted. */
    @Test fun negative_theTicketWaitsForNoAddressOfAnotherNetworkOrOrigin() =
        runTest {
            val v4 = QuicPath(ip4(1), ip4(1).withPort(0))

            fun paths(
                origin: String = "a.test",
                source: (TcpAddress) -> TcpAddress? = { it },
            ) = QuicPaths(r, RequestDns.dualStackSortForTest(source), origin).also { it.order(listOf(ip6)) }
            r.answered(v4, "a.test")
            assertFalse(paths().mayResume(ip6))
            assertTrue(paths(origin = "b.test").mayResume(ip6))
            assertTrue(paths(source = { ip4(7).withPort(0) }).mayResume(ip6))
            r.failed(v4, r.handedOutEarly(v4) { true })
            assertTrue(paths().mayResume(ip6))
        }

    @Test fun aFailedLookupLeavesTheTicketToTheOthers() =
        runTest {
            r.answered(QuicPath(ip4(1), ip4(1).withPort(0)), "a.test")
            val paths = QuicPaths(r, RequestDns.dualStackSortForTest(), "a.test")
            val resolution =
                paths.watching(
                    object : AddressResolution {
                        override suspend fun addresses(ipv6: Boolean): List<TcpAddress> =
                            if (ipv6) listOf(ip6) else throw kotlinx.io.IOException("no answer")
                    },
                )
            paths.order(resolution.addresses(true))
            assertFalse(paths.mayResume(ip6))
            assertFails { resolution.addresses(false) }
            assertTrue(paths.mayResume(ip6))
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
