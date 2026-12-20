// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/** The one rate limit of the engines' repeated warnings: the first at once, then one per interval, the rest counted. */
class RateLimitedLogTest {
    @Test fun firstAtOnceThenOncePerIntervalWithTheCountLeftOut() {
        var now = 0L
        val log = RateLimitedLog(10.seconds) { now }
        assertEquals(0, log.take())
        repeat(30) {
            now += 300
            assertNull(log.take())
        }
        now = 10_000 - 1
        assertNull(log.take(), "one millisecond early")
        now = 10_000
        assertEquals(31, log.take(), "the 31 left out since the first line")
        assertNull(log.take())
        now = 20_000
        assertEquals(1, log.take(), "the count starts again at each line")
    }

    /** A clock that does not move (a test's frozen one): one line, however many calls. */
    @Test fun negative_aFrozenClockLogsOnce() {
        val log = RateLimitedLog(5.minutes) { 0L }
        assertTrue(log.tryAcquire())
        repeat(1000) { assertFalse(log.tryAcquire()) }
    }

    /** A clock at its origin is not "never logged": the first line at time 0 counts, so a second at 0 is left out. */
    @Test fun negative_theFirstLineAtTimeZeroCounts() {
        var now = 0L
        val log = RateLimitedLog(5.minutes) { now }
        assertTrue(log.tryAcquire())
        now += 5.minutes.inWholeMilliseconds - 1
        assertFalse(log.tryAcquire())
        now += 1
        assertTrue(log.tryAcquire())
    }

    /** The clock can be swapped after the log was made (the engines' tests freeze time that way). */
    @Test fun theClockCanBeReplaced() {
        val log = RateLimitedLog(5.minutes)
        log.clock = { 0L }
        assertTrue(log.tryAcquire())
        assertFalse(log.tryAcquire())
    }
}
