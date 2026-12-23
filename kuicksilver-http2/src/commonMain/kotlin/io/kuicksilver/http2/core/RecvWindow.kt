// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.core

/**
 * Receive-side flow control of a stream or of the connection (RFC 9113 sections 5.2, 6.9): the peer may send up to
 * [limit] bytes in total; credit goes back with WINDOW_UPDATE only as the application consumes (back-pressure), once a
 * quarter of the window was consumed. Auto-tuning as in kuicksilver-quic's `RecvFlowController` (after quic-go's
 * `maybeAdjustWindowSize`): when more than half a window was read in an epoch shorter than 4 x fraction x RTT, the
 * window doubles up to [maxWindow]. A client's connection also gets credit past content that nobody reads ([makeRoom]),
 * which leaves the auto-tuning as it is: the window grows with what the application reads alone.
 * Every count is a Long; a window never exceeds 2^31 - 1.
 */
internal class RecvWindow(
    initialWindow: Long,
    private val maxWindow: Long,
) {
    var window: Long = initialWindow
        private set
    var limit: Long = initialWindow
        private set
    var received: Long = 0
        private set
    var consumed: Long = 0
        private set

    /** The limit for the application's reading alone, at most [limit]: [makeRoom] moves only [limit]. It paces the auto-tuning. */
    private var readLimit = initialWindow
    private var epochStart = Long.MIN_VALUE
    private var epochStartOffset = 0L

    /** Counts [n] received bytes; false when they pass the limit (a FLOW_CONTROL_ERROR). */
    fun onData(n: Int): Boolean {
        received += n
        return received <= limit
    }

    /** Moves the limit by [delta] (our SETTINGS_INITIAL_WINDOW_SIZE changed, RFC 9113 section 6.9.2). */
    fun adjust(
        delta: Long,
        newWindow: Long,
    ) {
        limit += delta
        readLimit += delta
        window = newWindow
    }

    /**
     * The application took [n] bytes at [now] (nanoseconds) with [rttNanos] as the round-trip estimate; returns the
     * WINDOW_UPDATE increment that is due, or 0.
     */
    fun onConsumed(
        n: Long,
        now: Long,
        rttNanos: Long,
    ): Int {
        if (epochStart == Long.MIN_VALUE) {
            epochStart = now
            epochStartOffset = consumed
        }
        consumed += minOf(n, received - consumed) // never more than arrived: a driver error cannot open the window further
        if (readLimit - consumed > window - window / 4) return 0
        val inEpoch = consumed - epochStartOffset
        if (inEpoch > window / 2) {
            // elapsed < 4 x (inEpoch / window) x RTT, multiplied out in doubles (no division, no Long overflow)
            val elapsed = (now - epochStart).toDouble()
            if (elapsed * window < 4.0 * inEpoch * rttNanos && window < maxWindow) window = minOf(window * 2, maxWindow)
            epochStart = now
            epochStartOffset = consumed
        }
        readLimit = consumed + window
        if (readLimit <= limit) return 0 // [makeRoom] gave that credit already
        val inc = readLimit - limit
        limit = readLimit
        return inc.toInt()
    }

    /**
     * Credit past what arrived and was not read: once less than a quarter of the window is left, a whole window more, while
     * credit and unread content together stay within [maxWindow]. Returns the WINDOW_UPDATE increment that is due, or 0. At
     * that bound the peer gets back what was read since in steps of a quarter window, or, when it has next to nothing left,
     * of [SMALLEST_STEP]: the one stream that is read may have nothing else to go on with.
     */
    fun makeRoom(): Int {
        val left = limit - received
        if (left >= window / 4) return 0
        val inc = minOf(received + window, consumed + maxWindow) - limit
        if (inc < (if (left < SMALLEST_STEP) SMALLEST_STEP else window / 4)) return 0
        limit += inc
        return inc.toInt()
    }

    private companion object {
        /** A peer may take smaller increments for a flood of tiny ones (section 10.5), as we do. */
        const val SMALLEST_STEP = 1_024L
    }
}
