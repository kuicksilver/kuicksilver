// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalCoroutinesApi::class)

package io.kuicksilver.http2.runtime

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * A health check whose PING acknowledgement was read as the check's bound fired (the timeout lands after the answer, before
 * the bound's scope completed) reports a live connection: a "dead" verdict there retired a healthy one. Virtual time: the
 * hook, which runs in that gap, moves the clock past the bound.
 */
class H2HealthDeadlineRaceTest {
    @Test fun negative_aPingAnsweredAsTheBoundFiresIsALiveConnection() =
        runTest {
            val (client, _) = h2Pair()
            var fired = false
            client.rt.healthAnsweredForTest = {
                val bound = currentCoroutineContext().job
                assertTrue(bound.isActive, "the PING was answered within the bound")
                advanceTimeBy(BOUND_MILLIS + 1)
                fired = bound.isCancelled
            }
            val alive = client.checkHealth(BOUND_MILLIS)
            assertTrue(fired, "the bound fired after the answer")
            assertTrue(alive, "the PING was answered")
        }

    private companion object {
        const val BOUND_MILLIS = 200L
    }
}
