// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.quic.TimeMark

/**
 * A server's budget of paths for new client addresses (RFC 9000 section 9.3, "If the recipient permits the migration"; section
 * 21.9): a token bucket of [burst] tokens, [perSecond] coming back per second of the connection's clock, made on the first packet
 * from an address no path has. The last token is a reserve, taken only when nothing arrived on the active path for a PTO: an
 * observer replaying the client's packets from other sources can keep the bucket low but not take the reserve while the client
 * still talks on its path, and once the client really left, its next packet from the new address gets it (section 21.1.3.2: an
 * off-path attacker cannot make a migration fail). The first new path on the server's preferred socket has a token of its own
 * (section 9.6: a client's move there is the server's own offer).
 */

/**
 * The most paths per second [PathBudget] refills: a token's interval in whole nanoseconds is 1e9 / perSecond, so more would make it 0.
 * `QuicLimits` checks its `newPathsPerSecond` against it (and its `newPathBurst` against 0) once, when the limits are made.
 */
internal const val MAX_NEW_PATHS_PER_SECOND = 1_000_000_000

internal class PathBudget(
    private val burst: Int,
    private val perSecond: Int,
    now: TimeMark,
) {
    var tokens: Int = burst
        private set

    /** The first path on the preferred socket took its own token. */
    var preferredSpent: Boolean = false

    /** Times the reserve token was taken, for the fuzz harness's reach. */
    var reserveTaken: Long = 0L
        private set

    private var last: TimeMark = now
    private var carryNanos: Long = 0

    /** Takes a token at [now]; the last one only when [activeQuiet]. False: the address gets no path. */
    fun take(
        now: TimeMark,
        activeQuiet: Boolean,
    ): Boolean {
        refill(now)
        if (tokens >= 2 || (tokens == 1 && activeQuiet)) {
            if (tokens == 1) reserveTaken++
            tokens--
            return true
        }
        return false
    }

    private fun refill(now: TimeMark) {
        if (now <= last || perSecond <= 0) {
            if (now > last) last = now
            return
        }
        carryNanos += (now - last).inWholeNanoseconds
        last = now
        val add = carryNanos / (1_000_000_000L / perSecond)
        if (add > 0) {
            carryNanos -= add * (1_000_000_000L / perSecond)
            tokens = minOf(burst.toLong(), tokens + add).toInt()
        }
        if (tokens >= burst) carryNanos = 0
    }
}
