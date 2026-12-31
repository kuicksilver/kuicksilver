// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.kuicksilver.testkit.steppedTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.first
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.seconds

/**
 * A tick the inactivity watchdog sees as its timeout fires (the timeout lands on another thread after the wait for the tick
 * returned, before the timeout's scope completed) is progress: the block goes on and the watchdog waits again. Before, the
 * tick was dropped with the wait's result and the exchange was cut as inactive although data had moved.
 */
class InactivityRaceTest {
    @Test fun negative_aTickSeenAsTheTimeoutFiresIsProgress() =
        steppedTest {
            val timeout = 10.seconds
            val outcome =
                asDeadlineFires(timeout) { hold ->
                    val activity = Activity()
                    val raced = CompletableDeferred<Unit>()
                    activity.tickSeenForTest = {
                        hold()
                        activity.tickSeenForTest = null
                        raced.complete(Unit)
                    }
                    activity.within(timeout.inWholeMilliseconds, { IllegalStateException("inactive", it) }) {
                        activity.watchingForTest.first { it > 0 } // the watchdog waits for a tick
                        activity.tick()
                        raced.await()
                        // the watchdog that took the tick for progress waits for the next one: it watches again
                        activity.watchingForTest.first { it > 0 }
                        "done"
                    }
                }
            assertEquals("done", outcome.getOrThrow(), "the tick seen as the timeout fired is progress")
        }
}
