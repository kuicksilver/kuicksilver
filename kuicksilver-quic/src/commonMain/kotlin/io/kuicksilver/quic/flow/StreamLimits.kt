// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.flow

import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.wire.QuicWireException
import io.kuicksilver.tls.TlsRole

/**
 * Stream count limits in both directions (RFC 9000 section 4.6): what the peer may open (checked before any
 * allocation) and what we may open. MAX_STREAMS goes out after half the concurrency limit closed.
 */
internal class StreamLimits(
    private val role: TlsRole,
    private val localMaxBidi: Long,
    private val localMaxUni: Long,
) {
    private val peerLimit = longArrayOf(localMaxBidi, localMaxUni) // [bidi, uni]: streams the peer may open
    private val peerOpened = LongArray(2)
    private val peerClosed = LongArray(2)
    private val closedAtUpdate = LongArray(2)
    private val ourLimit = LongArray(2) // streams we may open (peer's MAX_STREAMS)
    private val ourOpened = LongArray(2)
    private val blockedReportedAt = longArrayOf(-1, -1)

    private fun idx(bidi: Boolean) = if (bidi) 0 else 1

    private val peerBit: Long get() = if (role == TlsRole.Client) 1L else 0L

    fun peerStreamsOpened(bidi: Boolean): Long = peerOpened[idx(bidi)]

    fun peerMaxStreams(bidi: Boolean): Long = ourLimit[idx(bidi)]

    /** The stream count we allow the peer (what our MAX_STREAMS said last). */
    fun peerMaxStreamsGranted(bidi: Boolean): Long = peerLimit[idx(bidi)]

    /** A frame named a peer-initiated stream [id]: opens it (and every lower one of its kind) or fails with STREAM_LIMIT_ERROR / STREAM_STATE_ERROR. */
    fun onPeerStream(id: Long) {
        if (id and 0x1L != peerBit) throw QuicWireException(TransportError.STREAM_STATE_ERROR, 0, "stream $id is locally initiated")
        val bidi = id and 0x2L == 0L
        val index = id ushr 2
        if (index >=
            peerLimit[idx(bidi)]
        ) {
            throw QuicWireException(TransportError.STREAM_LIMIT_ERROR, 0, "stream $id exceeds the limit of ${peerLimit[idx(bidi)]}")
        }
        if (index + 1 > peerOpened[idx(bidi)]) peerOpened[idx(bidi)] = index + 1
    }

    /** The streams opened so far, by both sides and of both kinds. */
    val opened: Long get() = peerOpened[0] + peerOpened[1] + ourOpened[0] + ourOpened[1]

    fun localOpened(bidi: Boolean): Long = ourOpened[idx(bidi)]

    fun canOpenLocal(bidi: Boolean): Boolean = ourOpened[idx(bidi)] < ourLimit[idx(bidi)]

    fun onLocalOpened(bidi: Boolean) {
        ourOpened[idx(bidi)]++
    }

    /** After a rejected 0-RTT: the streams we opened were reset (RFC 9001 section 4.6.2) and their IDs are free again. */
    fun resetLocalOpened() {
        ourOpened[0] = 0
        ourOpened[1] = 0
    }

    /** True when the limit grew. */
    fun onPeerMaxStreams(
        bidi: Boolean,
        max: Long,
    ): Boolean {
        if (max <=
            ourLimit[idx(bidi)]
        ) {
            return false
        }
        ourLimit[idx(bidi)] = max
        return true
    }

    /** After a rejected 0-RTT: the server's new MAX_STREAMS replaces the remembered one, even when lower. */
    fun resetPeerMaxStreams(
        bidi: Boolean,
        max: Long,
    ) {
        ourLimit[idx(bidi)] = max
        blockedReportedAt[idx(bidi)] = -1
    }

    /**
     * [0] bidi, [1] uni: the peer reported STREAMS_BLOCKED at the limit we granted when nothing had closed since: the next
     * stream that closes is announced at once, not at the half window (a peer reports each limit once). Cleared with each
     * MAX_STREAMS. Bit `i` set: that kind (no array per connection).
     */
    private var peerBlockedAtGranted = 0

    /** A peer-initiated stream closed; returns the new MAX_STREAMS value when it is time to send one, else -1. */
    fun onPeerStreamClosed(bidi: Boolean): Long {
        val i = idx(bidi)
        peerClosed[i]++
        val concurrency = if (bidi) localMaxBidi else localMaxUni
        if ((peerBlockedAtGranted and (1 shl i)) == 0 && peerClosed[i] - closedAtUpdate[i] < (concurrency + 1) / 2) return -1
        return announce(i)
    }

    /**
     * The new MAX_STREAMS of kind [i]: the streams closed plus the concurrency, at most 2^60 (RFC 9000 section 19.11: the
     * value "cannot exceed 2^60"); -1 when the ceiling leaves it where it was (no frame is due).
     */
    private fun announce(i: Int): Long {
        peerBlockedAtGranted = peerBlockedAtGranted and (1 shl i).inv()
        closedAtUpdate[i] = peerClosed[i]
        val concurrency = if (i == 0) localMaxBidi else localMaxUni
        val next = if (concurrency > MAX_STREAMS_LIMIT - peerClosed[i]) MAX_STREAMS_LIMIT else peerClosed[i] + concurrency
        if (next <= peerLimit[i]) return -1
        peerLimit[i] = next
        return next
    }

    /**
     * The peer reported STREAMS_BLOCKED at the limit we granted: streams that closed since our last MAX_STREAMS (fewer than
     * the half window [onPeerStreamClosed] waits for) are announced now; returns the new limit, or -1 when none closed (the
     * report is then remembered: the next stream to close is announced at once).
     */
    fun onPeerBlockedAtGranted(bidi: Boolean): Long {
        val i = idx(bidi)
        if (peerClosed[i] == closedAtUpdate[i]) {
            peerBlockedAtGranted = peerBlockedAtGranted or (1 shl i)
            return -1
        }
        return announce(i)
    }

    /** The reported limit while still blocked at it (a lost STREAMS_BLOCKED goes out again), else -1. */
    fun stillStreamsBlocked(bidi: Boolean): Long {
        val i = idx(bidi)
        return if (!canOpenLocal(bidi) && blockedReportedAt[i] == ourLimit[i]) ourLimit[i] else -1
    }

    /** The limit to report in STREAMS_BLOCKED the first time we are blocked at it, else -1. */
    fun takeStreamsBlocked(bidi: Boolean): Long {
        val i = idx(bidi)
        if (canOpenLocal(bidi) ||
            blockedReportedAt[i] == ourLimit[i]
        ) {
            return -1
        }
        blockedReportedAt[i] = ourLimit[i]
        return ourLimit[i]
    }
}

/** The largest MAX_STREAMS value, 2^60 (RFC 9000 sections 4.6 and 19.11): a stream ID must fit a variable-length integer. */
internal const val MAX_STREAMS_LIMIT: Long = 1L shl 60
