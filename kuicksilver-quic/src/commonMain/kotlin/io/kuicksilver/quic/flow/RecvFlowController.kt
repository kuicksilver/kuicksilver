// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.flow

import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.wire.QuicWireException
import kotlin.time.Duration

/**
 * Receive-side flow control of a stream or of the connection (RFC 9000 section 4.1): the peer may send up
 * to [limit]; a credit update goes out once a quarter of the window was consumed. Auto-tuning follows quic-go
 * (`flow_controller_base.go` `maybeAdjustWindowSize`): an epoch starts at the first read; at an update, once more than
 * half a window was read in the epoch, the window doubles (up to [maxWindow]) when that part took less than
 * 4 x fraction x sRTT — the application reads a whole window in under four RTTs, so the window limits the peer — and a
 * new epoch starts. The window settles at 4-8 x the bandwidth-delay product of what the application reads. A client's
 * connection also gets credit past data that nobody reads ([makeRoom]), which leaves the auto-tuning as it is.
 */
internal class RecvFlowController(
    initialWindow: Long,
    private val maxWindow: Long,
) {
    var window: Long = initialWindow
        private set
    var limit: Long = minOf(initialWindow, MAX_LIMIT)
        private set
    private var consumed: Long = 0

    /** The limit for the application's reading alone, at most [limit]: [makeRoom] moves only [limit]. It paces the auto-tuning. */
    private var readLimit: Long = limit

    /** The bytes credited back so far, read or abandoned (a probe: they never exceed what the peer was charged). */
    internal val consumedForTest: Long get() = consumed

    /** A lower bound of the window set from outside the auto-tuning ([setFloor]); 0 by default. */
    private var floor: Long = 0

    /** The window in effect: the auto-tuned one, or the floor when that is larger. */
    private val effective: Long get() = maxOf(window, floor)
    private var epochStart: TimeMark = TimeMark.NEVER
    private var epochStartOffset: Long = 0

    /** Checks the highest offset (or total) the peer would have sent: above [limit] it is a FLOW_CONTROL_ERROR. Changes nothing (the caller keeps the count). */
    fun onData(endOffset: Long) {
        if (endOffset >
            limit
        ) {
            throw QuicWireException(TransportError.FLOW_CONTROL_ERROR, 0, "data beyond the flow control limit: $endOffset > $limit")
        }
    }

    /** The application took [bytes]; returns the new limit to advertise, or -1 when no update is due (no boxing on the read path). */
    fun onConsumed(
        bytes: Long,
        now: TimeMark,
        smoothedRtt: Duration,
    ): Long {
        if (epochStart == TimeMark.NEVER) {
            epochStart = now
            epochStartOffset = consumed
        }
        consumed += bytes
        val w = effective
        if (readLimit - consumed > w - w / 4) return -1
        val inEpoch = consumed - epochStartOffset
        if (inEpoch > window / 2) {
            // elapsed < 4 x (inEpoch / window) x sRTT, multiplied out in doubles (no division, no Long overflow)
            val elapsed = (now - epochStart).inWholeNanoseconds.toDouble()
            if (elapsed * window < 4.0 * inEpoch * smoothedRtt.inWholeNanoseconds && window < maxWindow) {
                window = minOf(window * 2, maxWindow)
            }
            epochStart = now
            epochStartOffset = consumed
        }
        return if (raise(effective)) limit else -1
    }

    /**
     * Takes the limit the application's reading gives with window [w]; true when the advertised one grew. It did not when no
     * credit is left to give (the clamp at 2^62-1), when a lower floor or a smaller window gives less than the last limit,
     * which stands (an advertised limit never goes down), or when [makeRoom] gave that credit already.
     */
    private fun raise(w: Long): Boolean {
        readLimit = maxOf(readLimit, advertised(consumed, w))
        if (readLimit <= limit) return false
        limit = readLimit
        return true
    }

    /**
     * Credit past the data that arrived ([received]: what the peer was charged) and was not read: once a quarter of the
     * window or less is left, a whole window more, while credit and unread data together stay within [maxWindow]. Returns
     * the new limit to advertise, or -1. At that bound the peer gets back what was read since in steps of a quarter window,
     * or, when it has next to nothing left, of [SMALLEST_STEP]: the one stream that is read may have nothing else to go on
     * with, and smaller steps cost more frames than they are worth (RFC 9000 section 4.2).
     */
    fun makeRoom(received: Long): Long {
        val w = effective
        val left = limit - received
        if (left > w / 4) return -1
        val next = minOf(advertised(received, w), advertised(consumed, maxWindow))
        val step = if (left < SMALLEST_STEP) minOf(SMALLEST_STEP, w / 4) else w / 4
        if (next <= limit || next - limit < step) return -1
        limit = next
        return limit
    }

    /**
     * Sets the floor of the window to [w] (capped at the ceiling): the window in effect is never below it, while the
     * auto-tuning goes on beneath. A lower floor applies to the limits advertised from then on (an advertised limit never
     * shrinks). True when the limit grew (a MAX_DATA is due).
     */
    fun setFloor(w: Long): Boolean {
        floor = minOf(maxOf(w, 0L), maxWindow)
        return raise(effective)
    }

    /** Keeps this (connection) window at least [w], capped at the ceiling: the connection window follows the stream windows. True when the limit grew (a MAX_DATA is due). */
    fun ensureWindowAtLeast(w: Long): Boolean {
        val target = minOf(w, maxWindow)
        if (target <=
            window
        ) {
            return false
        }
        window = target
        return raise(window)
    }

    private companion object {
        /** About a packet's worth. */
        const val SMALLEST_STEP = 1_024L
    }
}

/**
 * The largest limit MAX_DATA and MAX_STREAM_DATA can carry, 2^62-1 (RFC 9000 sections 16, 19.9 and 19.10: a variable-length
 * integer); a credit of `consumed + window` is clamped to it (2^62-1 bytes is never reached, but the arithmetic must not
 * advertise more).
 */
internal const val MAX_LIMIT: Long = (1L shl 62) - 1

/** `consumed + window`, at most [MAX_LIMIT]. */
internal fun advertised(
    consumed: Long,
    window: Long,
): Long = if (window > MAX_LIMIT - consumed) MAX_LIMIT else consumed + window
