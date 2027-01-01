// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.ktor.client.h1.H1Pool
import io.kuicksilver.ktor.client.h1.SURPLUS_GRACE_MILLIS
import io.kuicksilver.ktor.client.h1.toMillisOrMax
import io.kuicksilver.ktor.client.h3.H3Pool
import io.kuicksilver.quic.KuicksilverLogger
import io.kuicksilver.quic.LogLevel
import kotlinx.coroutines.channels.ReceiveChannel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withTimeoutOrNull

/** The longest the reaper sleeps: connections the peer closed and entries of ended HTTP/3 connections go within this. */
internal const val REAPER_MAX_SLEEP_MILLIS: Long = 60_000

/** The shortest: a burst of expiries is handled in a few passes, not a busy loop. */
internal const val REAPER_MIN_SLEEP_MILLIS: Long = 10

/**
 * The engine's background reaper: closes idle connections past `idleTimeout` or their lifetime in both pools and drops
 * the bookkeeping of origins without connections; it sleeps until the next expiry, at most `idleTimeout` (a connection
 * that goes idle while it sleeps waits at most twice its timeout) and at most a minute. A surplus of idle HTTP/1.1
 * connections ([H1Pool.surplus]) calls it earlier. Runs until cancelled.
 */
@OptIn(ExperimentalKuicksilverApi::class)
internal suspend fun reapIdleConnections(
    h1: H1Pool,
    h3: H3Pool,
    config: KuicksilverEngineConfig,
    logger: KuicksilverLogger,
): Unit =
    reapIdle(
        listOf(PoolSweep("HTTP/1.1 and HTTP/2", logger) { h1.evictExpired() }, PoolSweep("HTTP/3", logger) { h3.evictExpired() }),
        config.pool.idleTimeout.toMillisOrMax(),
        h1.surplus,
    )

/**
 * [reapIdleConnections] for any [pools] with this [idle] timeout in milliseconds. A signal in [surplus] brings the next pass
 * forward to [SURPLUS_GRACE_MILLIS] after it, never to at once: a burst costs one pass more, or two when its connections came
 * back one after another (the second once the last of them is due), and steady load about one in that time. Without a signal
 * nothing wakes the reaper more often than before.
 */
internal suspend fun reapIdle(
    pools: List<PoolSweep>,
    idle: Long,
    surplus: ReceiveChannel<Unit>,
) {
    while (true) {
        val next = pools.mapNotNull { it.sweep() }.minOrNull() ?: idle
        val sleep = next.coerceIn(REAPER_MIN_SLEEP_MILLIS, minOf(idle, REAPER_MAX_SLEEP_MILLIS).coerceAtLeast(REAPER_MIN_SLEEP_MILLIS))
        // a signal taken as the sleep ends is not lost: the pass that follows looks at every idle connection
        withTimeoutOrNull(sleep) {
            surplus.receive()
            delay(SURPLUS_GRACE_MILLIS)
        }
    }
}

/** Several closes of which each must run: what one throws waits until all did ([rethrow]). */
internal class CloseAll {
    private var failure: Throwable? = null

    inline fun run(close: () -> Unit) {
        try {
            close()
        } catch (e: Throwable) {
            failed(e)
        }
    }

    fun failed(e: Throwable) {
        val first = failure
        if (first == null) {
            failure = e
        } else if (first !== e) {
            first.addSuppressed(e)
        }
    }

    /** Whether a close threw so far. */
    val failed: Boolean get() = failure != null

    /** Throws the first failure, with the others suppressed in it, if there was one. */
    fun rethrow() {
        failure?.let { throw it }
    }
}

/**
 * One pool's part of a pass: [evictExpired] returns the milliseconds until its next expiry. A pass that throws is logged,
 * the first of a row of them, and the next one follows after the longest sleep; the other pool and the later passes do not
 * depend on it.
 */
@OptIn(ExperimentalKuicksilverApi::class)
internal class PoolSweep(
    private val pool: String,
    private val logger: KuicksilverLogger,
    private val evictExpired: suspend () -> Long?,
) {
    private var failing = false

    suspend fun sweep(): Long? =
        try {
            evictExpired().also { failing = false }
        } catch (e: Throwable) {
            currentCoroutineContext().ensureActive() // the reaper's own end
            if (!failing) {
                failing = true
                runCatching {
                    if (logger.isEnabled(LogLevel.Warn)) {
                        // the pools finish a pass whatever one close of it throws ([CloseAll])
                        logger.log(LogLevel.Warn, "closing an idle $pool connection failed, the others were closed: $e", e)
                    }
                }
            }
            null
        }
}
