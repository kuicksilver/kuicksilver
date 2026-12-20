// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.kuicksilver.ktor.network.RateLimitedLog
import kotlinx.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Accept failures are logged at most once per interval: with the descriptor table full they repeat every second for as
 * long as it lasts, and a warning per failure floods the log (and the disk it is on). The refusals at accept share the
 * rate limit ([RateLimitedLog]) and say how many were left out the same way.
 */
class AcceptFailureReporterTest {
    @Test fun firstFailureIsLoggedThenAtMostOncePerInterval() {
        var now = 0L
        val lines = ArrayList<String>()
        val log = RateLimitedLog(ACCEPT_FAILURE_LOG_INTERVAL) { now }
        val e = IOException("Too many open files")

        fun report(pause: kotlin.time.Duration) = log.take()?.let { lines += acceptFailureLine(e, pause, it) }
        report(5.milliseconds)
        assertEquals(listOf("Accept failed: $e; retrying in 5ms"), lines)
        repeat(30) {
            now += 300
            report(1.seconds)
        }
        assertEquals(1, lines.size, "logged within the interval: $lines")
        now = 10_000 // 10 s after the first line
        report(1.seconds)
        assertEquals("Accept failed: $e; retrying in 1s (30 more failures since the last report)", lines.last())
        assertEquals(2, lines.size)
    }

    @Test fun refusalLineSaysHowManyWereLeftOut() {
        assertEquals("Refused a connection from 192.0.2.1: why", refusalLine("192.0.2.1", "why", 0))
        assertEquals("Refused a connection from 192.0.2.1: why (3 more since the last report)", refusalLine("192.0.2.1", "why", 3))
    }
}
