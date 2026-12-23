// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client.h3

import io.kuicksilver.ktor.network.TcpAddress
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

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
        assertTrue(r.answers(address(1)))
        r.failed(address(1))
        assertFalse(r.answers(address(1)))
        assertFalse(r.silent(address(1)))
        r.wasSilent(address(1))
        r.failed(address(1)) // an older connection's failure: the silence stays
        assertTrue(r.silent(address(1)))
    }

    /** The connection's own end decides, not when a watcher of its handshake gets to run. */
    @Test fun negative_anEarlyConnectionThatFailedIsNotTrustedBeforeItsWatcherRan() {
        var failed = false
        r.answered(address(1))
        r.handedOutEarly(address(1)) { failed }
        assertTrue(r.answers(address(1)), "a second setup may go early meanwhile")
        failed = true
        assertFalse(r.answers(address(1)))
        r.answered(address(1)) // a later handshake completed
        assertTrue(r.answers(address(1)))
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
}
