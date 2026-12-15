// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

/**
 * The client's one clock for an expiry (a DNS or HTTPS record TTL, the NAT64 prefix, a proxy answer, a remembered WPAD
 * failure): the boot clock ([bootTimeMillis]) by default, never stepped, so a wall clock stepped back cannot keep an
 * entry past its expiry nor one stepped forward end it early, and counting sleep, so a device that slept does not keep
 * one either (on the JVM, `System.nanoTime`, a desktop that slept can only keep an entry longer). Before 0.3.0 final an
 * expiry took the larger of a monotonic and the wall clock's elapsed times, and a wall clock stepped forward ended it
 * early. The backoffs (broken alternatives, the resumption backoff, HTTP_1_1_REQUIRED routes) read the same clock and
 * share one schedule ([BackoffSchedule]).
 */
internal class ExpiryClock(
    private val millis: () -> Long = ::bootTimeMillis,
) {
    /** A point in time on [millis]. */
    class Mark internal constructor(
        internal val at: Long,
    )

    /** Now. */
    fun mark(): Mark = Mark(millis())

    /** Milliseconds since [mark]. */
    fun elapsedMillis(mark: Mark): Long = millis() - mark.at

    /** The clock's reading (tests: the engine's expiries run on [bootTimeMillis]). */
    internal fun readForTest(): Long = millis()
}

/**
 * The client's one backoff schedule: 5 minutes for a first mark, doubling at each new one up to 2 days. The broken
 * alternatives ([BrokenAltSvc]), the resumption backoff (`ResumptionBackoff`) and the HTTP_1_1_REQUIRED routes
 * (`H2RefusedRoutes`) run on it, each on the boot clock and each forgotten on a network change.
 */
internal object BackoffSchedule {
    /** The first period: 5 minutes. */
    const val BASE_MILLIS: Long = 5 * 60_000L

    /** The longest period: 2 days. */
    const val MAX_MILLIS: Long = 2 * 86_400_000L

    /** The period of a mark at [level] (0 for the first). */
    fun periodMillis(level: Int): Long = (BASE_MILLIS shl minOf(level, 20)).coerceAtMost(MAX_MILLIS)
}
