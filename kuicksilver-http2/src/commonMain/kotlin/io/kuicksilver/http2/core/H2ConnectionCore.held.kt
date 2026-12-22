// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.http2.core

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http2.Http2ErrorCode

// Requests a server took while handlers of streams that are over still fill SETTINGS_MAX_CONCURRENT_STREAMS.

/**
 * A request the driver was not told of yet. The client may open it (RFC 9113 section 5.1.2: "Streams that are in the "open"
 * state or in either of the "half-closed" states count toward the maximum", closed ones do not), and a handler for it would
 * be one more than SETTINGS_MAX_CONCURRENT_STREAMS, as handlers still run for streams that are closed: [head] and what
 * followed it wait here until one of them returns (Go's `scheduleHandler` queues such requests too). It has no handler to
 * reset or to release: when it ends first, it is gone.
 *
 * Bounded: a held stream is open or half-closed, so there are never more than the limit; their content is within the
 * windows ([ContentQueue]); and one that is opened and reset over and over counts among the refused streams in a row.
 */
internal class HeldRequest(
    val head: H2Event.HeadersReceived,
) {
    val content = ContentQueue()

    /** The latest PRIORITY_UPDATE for the stream (RFC 9218 section 7), from before its HEADERS or after them. */
    var priorityUpdate = head.priorityUpdate

    /** END_STREAM came on a DATA frame. */
    var ended = false
    var trailers: H2Event.HeadersReceived? = null
}

/** Reports what arrived on [s] to the driver, or keeps it while the request waits ([HeldRequest]). */
internal fun H2ConnectionCore.deliver(
    s: H2Stream,
    e: H2Event,
) {
    val h = s.held ?: return emit(e)
    when (e) {
        is H2Event.HeadersReceived -> {
            h.trailers = e
        }

        is H2Event.Data -> {
            h.content.add(e.data)
            if (e.endStream) h.ended = true
        }

        is H2Event.PriorityUpdate -> {
            h.priorityUpdate = e.value
        }

        else -> {} // a reset: the driver knows no such stream
    }
}

/** A handler returned: the requests that waited longest are reported, one for each place under our limit. */
internal fun H2ConnectionCore.reportHeld() {
    while (!closed && peerStreams < settings.maxConcurrentStreams) {
        val s = held.firstOrNull() ?: return
        held.remove(s)
        val h = s.held ?: continue
        s.held = null
        s.released = false
        peerStreams++
        val head = h.head
        emit(
            H2Event.HeadersReceived(
                head.streamId,
                head.fields,
                head.endStream,
                head.tooLarge,
                opening = true,
                priorityUpdate = h.priorityUpdate,
                neverIndexed = head.neverIndexed,
            ),
        )
        val content = h.content.take(Long.MAX_VALUE)
        for ((i, c) in content.withIndex()) {
            val bytes = if (c.from == 0 && c.to == c.bytes.size) c.bytes else c.bytes.copyOfRange(c.from, c.to)
            emit(H2Event.Data(s.id, bytes, endStream = h.ended && i == content.lastIndex))
        }
        if (h.ended && content.isEmpty()) emit(H2Event.Data(s.id, ByteArray(0), endStream = true))
        h.trailers?.let { emit(it) }
    }
}

/**
 * Whether the peer's new stream [id] has to wait ([HeldRequest]). A stream above our limit is refused here instead (null):
 * "An endpoint that receives a HEADERS frame that causes its advertised concurrent stream limit to be exceeded MUST treat
 * this as a stream error" (RFC 9113 section 5.1.2).
 */
internal fun H2ConnectionCore.mustWait(
    id: Int,
    now: Long,
): Boolean? {
    val limit = settings.maxConcurrentStreams
    if (peerStreams < limit) return false
    // a peer that keeps opening streams while no handler returns is flooding, whether they are refused or held and reset
    // (golang/go#63417: Go's server.go scheduleHandler allows 4 x the limit of unstarted handlers)
    if (++refusedInARow > 4 * maxOf(limit, 1)) calm("more than ${4 * limit} refused streams in a row, those waiting for a handler counted")
    if (peerOpen < limit) return true
    // once the SETTINGS that carried the limit are acknowledged the peer knows it, so this is its error and a glitch
    // (handlers that finish in between reset the count above, not this budget). A burst before that acknowledgement is not:
    // it stays bounded by the count above
    resetStream(id, Http2ErrorCode.REFUSED_STREAM, now, causedByPeer = concurrencyLimitAcknowledged)
    return null
}
