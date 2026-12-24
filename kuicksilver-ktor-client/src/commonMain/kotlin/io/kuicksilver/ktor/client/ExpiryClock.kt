// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

/**
 * The client's one clock for an expiry (a DNS or HTTPS record TTL, the NAT64 prefix, a proxy answer, a remembered WPAD
 * failure): the boot clock ([bootTimeMillis]), never stepped, so a wall clock stepped back cannot keep an entry past its
 * expiry, and counting sleep, so a device that slept keeps none either. Where the boot clock does not count sleep (the
 * JVM: [bootClockCountsSleep]) the [wall] clock is read too and an entry ends once either has seen its lifetime pass, as
 * RFC 1035 section 3.2.1 wants a TTL to bound how long a record is kept: a desktop that slept does not keep a record
 * longer, and a wall clock stepped forward ends entries early, the safe side for a cache. The backoffs (broken
 * alternatives, the resumption backoff, HTTP_1_1_REQUIRED routes) read the boot clock alone, where ending early is not
 * the safe side, and share one schedule ([BackoffSchedule]).
 */
internal class ExpiryClock(
    private val millis: () -> Long,
    /** Read too where the boot clock stops in sleep; null: [millis] alone. */
    private val wall: (() -> Long)?,
) {
    /** The engine's: the boot clock, and the wall clock too where the boot clock does not count sleep. */
    constructor() : this(
        ::bootTimeMillis,
        if (bootClockCountsSleep) {
            null
        } else {
            (
                {
                    io.ktor.util.date
                        .getTimeMillis()
                }
            )
        },
    )

    /** [millis] alone (tests). */
    constructor(millis: () -> Long) : this(millis, null)

    /** A point in time on [millis] (and [wall]). */
    class Mark internal constructor(
        internal val at: Long,
        internal val wallAt: Long,
    )

    /** Now. */
    fun mark(): Mark = Mark(millis(), wall?.invoke() ?: 0L)

    /** Milliseconds since [mark]: on [millis], or the larger of it and the [wall] clock's. */
    fun elapsedMillis(mark: Mark): Long {
        val elapsed = millis() - mark.at
        val w = wall ?: return elapsed
        return maxOf(elapsed, w() - mark.wallAt)
    }

    /** Whether the wall clock is read too (tests: the engine's expiries on the JVM). */
    internal val readsWallForTest: Boolean get() = wall != null

    /** The clock's reading (tests: the engine's expiries run on [bootTimeMillis]). */
    internal fun readForTest(): Long = millis()
}

/**
 * The age of a connection, in milliseconds since this was made: the boot clock ([bootTimeMillis]), and where that stops in
 * sleep (the JVM) the time the host slept too, which shows as the [wall] clock running ahead of it. A server's timeouts run
 * while the client sleeps, so an idle time that did not would hand out a connection the server has long closed. Never goes
 * back; a wall clock stepped forward counts as sleep (connections age early, the safe side), one stepped back counts as
 * nothing.
 */
internal class AgeClock(
    private val boot: () -> Long,
    /** Read too where [boot] stops in sleep; null: [boot] alone. */
    private val wall: (() -> Long)?,
) {
    /** The engine's. */
    constructor() : this(
        ::bootTimeMillis,
        if (bootClockCountsSleep) {
            null
        } else {
            (
                {
                    io.ktor.util.date
                        .getTimeMillis()
                }
            )
        },
    )

    private val lock =
        io.kuicksilver.ktor.client.h1
            .SpinLock()
    private val start = boot()

    /** How far the wall clock was ahead of [boot] when last looked at, less what the two drift apart ([STEP_MILLIS]). */
    private var ahead = if (wall != null) wall() - start else 0L
    private var slept = 0L

    /** Whether the wall clock is read too (tests: the pools' ages on the JVM). */
    internal val readsWallForTest: Boolean get() = wall != null

    fun millis(): Long {
        val w = wall ?: return boot() - start
        return lock.withLock {
            val now = boot()
            val a = w() - now
            if (a >= ahead + STEP_MILLIS) {
                slept += a - ahead
                ahead = a
            } else if (a < ahead) {
                ahead = a
            }
            now - start + slept
        }
    }

    private companion object {
        /** The clocks drift apart (the wall clock is slewed): less than this at once is no sleep. */
        const val STEP_MILLIS = 1_000L
    }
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
