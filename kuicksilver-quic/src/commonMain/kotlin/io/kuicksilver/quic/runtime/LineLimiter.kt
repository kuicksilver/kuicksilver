// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.time.Duration

/** Lets one log line through per [every] on [clock] (nanoseconds, any origin) and counts those it keeps back. Any thread. */
@OptIn(ExperimentalAtomicApi::class)
internal class LineLimiter(
    private val every: Duration,
    private val clock: () -> Long,
) {
    private val next = AtomicLong(Long.MIN_VALUE)
    private val kept = AtomicLong(0)

    /** The number of lines kept back since the last one when this one may go out, else -1. */
    fun take(): Long {
        val now = clock()
        val at = next.load()
        if (now < at || !next.compareAndSet(at, now + every.inWholeNanoseconds)) {
            kept.incrementAndFetch()
            return -1
        }
        return kept.exchange(0)
    }
}
