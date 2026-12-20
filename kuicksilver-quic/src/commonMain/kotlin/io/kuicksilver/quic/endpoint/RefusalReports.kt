// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.endpoint

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.ConnectionListener
import io.kuicksilver.quic.RefusalReason

/**
 * The refusals of one endpoint loop's admission path waiting for [ConnectionListener.onRefused], bounded because peers
 * trigger them: at most [ConnectionListener.MAX_REFUSALS_REPORTED_PER_SECOND] per second of the loop's clock are kept, the
 * rest only counted ([unreported]). The arrays are made once: recording a refusal allocates nothing (the address is the
 * received datagram's own), so a flood of Initials costs a counter per packet past the budget. Loop thread only.
 */
@OptIn(ExperimentalKuicksilverApi::class)
internal class RefusalReports(
    private val budget: Int = ConnectionListener.MAX_REFUSALS_REPORTED_PER_SECOND,
) {
    // internal, not private: read by the inline drain
    internal val remotes = arrayOfNulls<InetSocketAddress>(budget)
    internal val reasons = arrayOfNulls<RefusalReason>(budget)
    internal var pending = 0
    private var windowStart = 0L
    private var windowStarted = false
    private var inWindow = 0

    /** Refusals left out since the endpoint started: the loop had reported its budget in that second already. */
    var unreported = 0L
        private set

    /** Keeps one refusal at [nowNanos] (the loop's clock) for the next [drain], or counts it when the second's budget is spent. */
    fun record(
        remote: InetSocketAddress,
        reason: RefusalReason,
        nowNanos: Long,
    ) {
        if (!windowStarted || nowNanos - windowStart >= WINDOW_NANOS) {
            windowStarted = true
            windowStart = nowNanos
            inWindow = 0
        }
        // pending never exceeds inWindow, both bounded by the budget: the arrays never overflow
        if (inWindow >= budget || pending >= budget) {
            unreported++
            return
        }
        inWindow++
        remotes[pending] = remote
        reasons[pending] = reason
        pending++
    }

    /** Hands every kept refusal to [report] in the order they happened and forgets them. */
    inline fun drain(report: (InetSocketAddress, RefusalReason) -> Unit) {
        val n = pending
        if (n == 0) return
        pending = 0
        for (i in 0 until n) {
            val r = remotes[i]!!
            val why = reasons[i]!!
            remotes[i] = null // no address stays referenced past its report
            reasons[i] = null
            report(r, why)
        }
    }

    private companion object {
        const val WINDOW_NANOS = 1_000_000_000L
    }
}
