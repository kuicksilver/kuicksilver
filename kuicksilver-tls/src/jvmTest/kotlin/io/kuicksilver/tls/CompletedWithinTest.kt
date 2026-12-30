// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds

/** [completedWithin]: a block that returned is never reported as timed out. */
@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
class CompletedWithinTest {
    /**
     * The block returns after the deadline fired but before the timeout's scope completed (it does not suspend, so the
     * cancellation cannot stop it): its result is kept. `withTimeoutOrNull` gives null here, and a session whose critical
     * streams were opened and typed was closed for not having opened them.
     */
    @Test fun negative_aResultThatRacesTheDeadlineIsKept() =
        runTest {
            val got =
                completedWithin(50.milliseconds) {
                    // suspended once, so the block completes through a resumption, as the critical streams' attempt
                    // does (a block that never suspends is returned as is)
                    kotlinx.coroutines.yield()
                    assertFalse(currentCoroutineContext().job.isCancelled, "the deadline is still to come")
                    testScheduler.advanceTimeBy(50.milliseconds) // it fires here, inside the block
                    testScheduler.runCurrent()
                    assertTrue(currentCoroutineContext().job.isCancelled, "the deadline fired")
                    42
                }
            assertEquals(42, got)
        }

    /** A block that is still waiting when the deadline fires gives null. */
    @Test fun aBlockStillWaitingGivesNull() =
        runTest {
            assertNull(completedWithin(20.milliseconds) { kotlinx.coroutines.awaitCancellation() })
            assertEquals(20, currentTime, "at the deadline")
        }
}
