// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The fixtures that decide whether a test runs: no probe through the stack under test turns its failure into a pass. A
 * QUIC server is declared per platform ([quicServerExpected], true on every target, ADR-0006), so an H3 test always runs
 * its block and its failure is the test's; the IPv6 loopback check binds a socket of the platform's own.
 */
class ClientFixturesTest {
    @Test fun negative_anH3TestRunsWhereverAQuicServerIsExpected() {
        assertTrue(quicServerExpected, "every target runs a QUIC server since 0.2.0 (ADR-0006)")
        var ran = 0
        h3Test { ran++ }
        assertEquals(1, ran, "the block ran")
    }

    /** A failure inside the block, the bind's own included, fails the test instead of skipping it. */
    @Test fun negative_aFailureOfAnH3TestIsTheTests() {
        assertFailsWith<UnsupportedOperationException> { h3Test { throw UnsupportedOperationException("no QUIC server here") } }
    }

    /** The platform's own check, learned once: the cached answer is the platform's. */
    @Test fun theIpv6LoopbackCheckIsThePlatformsOwn() =
        clientTest {
            assertEquals(platformIpv6LoopbackBinds(), ipv6LoopbackAvailable())
            assertEquals(ipv6LoopbackAvailable(), ipv6LoopbackAvailable())
        }
}
