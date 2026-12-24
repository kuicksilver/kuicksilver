// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client.h3

import io.kuicksilver.ktor.client.AltSvcCache
import io.kuicksilver.ktor.client.ExpiryClock
import io.kuicksilver.ktor.client.evictEldest
import io.kuicksilver.ktor.network.TcpAddress
import kotlin.time.Duration

/**
 * The smoothed RTT of each origin's last HTTP/3 connection, which sets the head start of its next h3/h1 race. A history
 * as [QuicReachability]'s, under the same rules (RFC 8305 section 4): an RTT counts for [PATH_HISTORY_MILLIS] and only
 * while the system still sends to where it was measured from the same source address, so never through another interface;
 * a new network, when the engine is told of it, gets a new instance, and an attempt records in the one it started with.
 *
 * Not thread-safe (the engine's Alt-Svc lock); a [Kept] is, once found.
 */
internal class OriginRtts(
    private val clock: ExpiryClock,
) {
    /** An RTT and the path it was measured on. */
    class Kept internal constructor(
        private val rtt: Duration,
        private val path: QuicPath,
        internal val at: ExpiryClock.Mark,
    ) {
        /** The RTT, null when the system, asked through [sourceOf], sends there from another address now. */
        fun rttVia(sourceOf: (TcpAddress) -> TcpAddress?): Duration? = rtt.takeIf { sourceOf(path.address) == path.source }
    }

    private val byOrigin = LinkedHashMap<String, Kept>() // least recently measured first

    /** The origins with an RTT kept, at most [AltSvcCache.MAX_ORIGINS]. */
    val size: Int get() = byOrigin.size

    /** [origin]'s last connection measured [rtt] on [path]; null, a path the system has no source for: nothing is known now. */
    fun remember(
        origin: String,
        rtt: Duration,
        path: QuicPath?,
    ) {
        byOrigin.remove(origin)
        if (path == null) return
        byOrigin[origin] = Kept(rtt, path, clock.mark())
        byOrigin.evictEldest(AltSvcCache.MAX_ORIGINS)
    }

    /** What is kept of [origin]; one kept for too long goes. */
    fun find(origin: String): Kept? {
        val kept = byOrigin[origin] ?: return null
        if (clock.elapsedMillis(kept.at) < PATH_HISTORY_MILLIS) return kept
        byOrigin.remove(origin)
        return null
    }

    /** Forgets [origin], or every origin when null. */
    fun clear(origin: String?) {
        if (origin == null) byOrigin.clear() else byOrigin.remove(origin)
    }
}
