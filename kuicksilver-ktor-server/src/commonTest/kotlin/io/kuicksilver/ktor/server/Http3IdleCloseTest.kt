// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.ktor.server

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.seconds

/**
 * The HTTP/3 idle close (`closeHttp3WhenIdle`) on virtual time: a request taken at the instant the idle time ends
 * restarts the count, so the GOAWAY comes one idle time after that request, not at the instant it arrived.
 */
class Http3IdleCloseTest {
    /**
     * The request's count moves at T = 1 s, in the same instant as the closer's deadline and ordered before it: the
     * deadline then ends the wait without its result, and only a count read again after the wait sees the request.
     */
    @Test fun requestAtTheDeadlineRestartsTheIdleTime() =
        runTest {
            val taken = MutableStateFlow(0L)
            val open = MutableStateFlow(0)
            var goAways = 0
            // launched first, so its timer is ahead of the closer's in the same instant
            launch {
                kotlinx.coroutines.delay(1.seconds)
                taken.value++
            }
            val closer = launch { closeHttp3WhenIdle({ goAways++ }, 1.seconds, taken, open) }
            advanceTimeBy(1.seconds)
            runCurrent()
            assertEquals(0, goAways, "GOAWAY at the instant a request arrived")
            advanceTimeBy(1.seconds)
            runCurrent()
            assertEquals(1, goAways, "one GOAWAY an idle time after the last request")
            closer.join()
        }

    /** Without a request the GOAWAY comes once, at the idle time; an open request holds it off however long it lasts. */
    @Test fun openRequestHoldsTheGoAwayOff() =
        runTest {
            val taken = MutableStateFlow(1L)
            val open = MutableStateFlow(1)
            var goAways = 0
            val closer = launch { closeHttp3WhenIdle({ goAways++ }, 1.seconds, taken, open) }
            advanceTimeBy(5.seconds)
            runCurrent()
            assertEquals(0, goAways, "GOAWAY under an open request")
            open.value = 0
            runCurrent()
            advanceTimeBy(1.seconds)
            runCurrent()
            assertEquals(1, goAways)
            closer.join()
        }
}
