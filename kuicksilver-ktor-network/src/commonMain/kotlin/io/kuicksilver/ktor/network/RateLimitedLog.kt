// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.kuicksilver.annotations.InternalKuicksilverApi
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.time.Duration
import kotlin.time.TimeSource

/**
 * A log line that must not flood the log: the first at once, then at most one per [interval] of [clock] (milliseconds),
 * counting the ones left out in between so the next line can say how many. The one rate limit of the engines' repeated
 * warnings (the client's failing network check and `http3 { allowed }` switch, the server's accept failures and refusals
 * at accept); safe for concurrent callers.
 */
@InternalKuicksilverApi
@OptIn(ExperimentalAtomicApi::class)
public class RateLimitedLog(
    interval: Duration,
    /** Milliseconds from any origin, never going back; a var for tests. */
    @kotlin.concurrent.Volatile public var clock: () -> Long = monotonicMillis(),
) {
    private val intervalMillis = interval.inWholeMilliseconds
    private val last = AtomicLong(NEVER)
    private val leftOut = AtomicInt(0)

    /**
     * Whether to log now: the number of lines left out since the last one logged (0 for the first), or null when this one
     * is left out (and counted). At most one non-null per interval, also under concurrent callers.
     */
    public fun take(): Int? {
        val now = clock()
        while (true) {
            val prev = last.load()
            if (prev != NEVER && now - prev < intervalMillis) {
                leftOut.addAndFetch(1)
                return null
            }
            if (last.compareAndSet(prev, now)) return leftOut.exchange(0)
        }
    }

    /** [take] for a line that does not say how many were left out. */
    public fun tryAcquire(): Boolean = take() != null

    private companion object {
        const val NEVER = Long.MIN_VALUE

        fun monotonicMillis(): () -> Long {
            val start = TimeSource.Monotonic.markNow()
            return { start.elapsedNow().inWholeMilliseconds }
        }
    }
}
