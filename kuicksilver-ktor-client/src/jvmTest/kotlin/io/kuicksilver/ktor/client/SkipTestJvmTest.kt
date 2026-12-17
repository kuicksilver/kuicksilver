// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * A test that cannot run here is reported skipped, never passed silently: [skipTest] aborts it with JUnit's assumption
 * failure (what [h3Test] does where no QUIC server is declared). Before, h3Test returned without running its block.
 */
class SkipTestJvmTest {
    @Test fun negative_aSkipIsReportedNotPassed() {
        val e = assertFailsWith<org.opentest4j.TestAbortedException> { skipTest("no QUIC server here") }
        assertEquals("Assumption failed: no QUIC server here", e.message)
    }
}
