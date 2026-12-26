// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0

package io.kuicksilver.http2.core

import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.H2
import io.kuicksilver.http2.frame.H2ConnectionError

// How streams and the connection end: stream state changes, RST_STREAM, GOAWAY and connection errors (RFC 9113 sections 5.1, 5.4 and 6.8).

internal fun H2ConnectionCore.remoteEnded(s: H2Stream) {
    s.state = if (s.state == StreamState.HALF_CLOSED_LOCAL) StreamState.CLOSED else StreamState.HALF_CLOSED_REMOTE
    s.pendingCredit = 0
    if (s.state == StreamState.CLOSED) closeStream(s, weReset = false, flush = true)
}

internal fun H2ConnectionCore.localEnded(s: H2Stream) {
    s.state = if (s.state == StreamState.HALF_CLOSED_REMOTE) StreamState.CLOSED else StreamState.HALF_CLOSED_LOCAL
    writerDone(s)
    if (s.state == StreamState.CLOSED) closeStream(s, weReset = false, flush = true)
}

/** The writer of [s] hands over nothing more: what was set aside for it, and its turn if it was on the way, go to the next. */
private fun H2ConnectionCore.writerDone(s: H2Stream) {
    forgetWriter(s)
    if (s.out.firstOrNull() !is OutItem.Data) dataReady.remove(s)
    wakeBlocked()
}

/**
 * Closes [s]. A normal end ([flush]) still writes what is queued; otherwise queued field lists (never encoded) and DATA
 * are dropped, and so is pending stream credit (section 6.4: nothing more on a reset stream).
 */
internal fun H2ConnectionCore.closeStream(
    s: H2Stream,
    weReset: Boolean,
    flush: Boolean = false,
) {
    s.state = StreamState.CLOSED
    s.pendingCredit = 0
    if (!flush) {
        dropQueued(s)
        dropUnconsumed(s) // a reset stream's content will not be read
    }
    writerDone(s)
    uncount(s)
    rememberClosed(s.id, weReset)
    if (s.out.isEmpty() && s.released) removeStream(s)
    maybeFinished()
}

/**
 * Client, after a SETTINGS that lowered the peer's SETTINGS_MAX_CONCURRENT_STREAMS: section 5.1.2, "Endpoints MUST NOT
 * exceed the limit set by their peer", and what is written after our acknowledgement counts against the new value (section
 * 6.5.3). Streams the peer knows of run on; of those whose HEADERS still wait for [H2ConnectionCore.poll], the newest are
 * dropped until the rest fit, as not processed. They fail as [H2ConnectionCore.openStream] would now and are not kept here
 * until a stream ends: neither waits, since the driver's pool does, with its bound, and may use another connection.
 */
internal fun H2ConnectionCore.dropUnsentAboveLimit() {
    if (localOpen <= peerMaxConcurrent) return
    // field sections go out in the order the streams were opened, so the newest are last
    val unsent = headerReady.filter { it.local && !it.headersSent && it.state != StreamState.CLOSED }
    for (s in unsent.asReversed()) {
        if (localOpen <= peerMaxConcurrent) return
        dropUnsent(s, Http2ErrorCode.REFUSED_STREAM)
    }
}

/**
 * [s] stops counting toward the limit of the side that opened it once it is closed and nothing of it waits in the queue:
 * for the peer it is open until our END_STREAM (or RST_STREAM, which goes ahead of any new HEADERS) reaches it (section
 * 5.1.2).
 */
internal fun H2ConnectionCore.uncount(s: H2Stream) {
    if (!s.counted || s.state != StreamState.CLOSED || s.out.isNotEmpty()) return
    s.counted = false
    if (!s.local) {
        peerOpen--
        return
    }
    localOpen--
    if (s.releasedOpen) {
        s.releasedOpen = false
        releasedOpen--
        emit(H2Event.SlotFreed)
    }
}

internal fun H2ConnectionCore.removeStream(s: H2Stream) {
    if (streams.remove(s.id) == null) return
    // the peer may still credit the DATA it read of this stream (see onWindowUpdate)
    if (s.tinyAllowance > 0) {
        closedTinyAllowance[s.id] = s.tinyAllowance
        if (closedTinyAllowance.size > recentlyClosedMax) closedTinyAllowance.remove(closedTinyAllowance.keys.first())
    }
    dropUnconsumed(s)
    if (s.held != null) {
        held.remove(s)
    } else if (!s.local) {
        peerStreams--
        reportHeld()
    }
    maybeFinished()
}

internal fun H2ConnectionCore.rememberClosed(
    id: Int,
    weReset: Boolean,
) {
    recentlyClosed.remove(id)
    recentlyClosed[id] = weReset
    if (recentlyClosed.size > recentlyClosedMax) recentlyClosed.remove(recentlyClosed.keys.first())
}

/** Our RST_STREAM for [id]; [causedByPeer] (an error of the peer) also takes from the glitch budget (MadeYouReset, CVE-2025-8671). */
internal fun H2ConnectionCore.resetStream(
    id: Int,
    code: Http2ErrorCode,
    now: Long,
    causedByPeer: Boolean,
) {
    val s = streams[id]
    val active = s != null && s.state != StreamState.CLOSED
    if (!active && recentlyClosed[id] == true) return // reset by us already: one RST_STREAM per stream
    if (causedByPeer) glitch(now, "stream error ${code.name}")
    // later frames on this stream are discarded (section 5.1), so a peer cannot make us answer them again
    if (active) {
        closeStream(s, weReset = true)
    } else {
        rememberClosed(id, weReset = true)
        // section 5.4.2: "A RST_STREAM is the last frame that an endpoint can send on a stream": what a stream that ended
        // both ways still had queued to flush is dropped with the reset (its DATA gives the connection window back)
        if (s != null) {
            dropQueued(s)
            if (s.released) removeStream(s)
        }
    }
    queueControl(FrameEncoder.rstStream(id, code.code))
    if (active) deliver(s, H2Event.StreamReset(id, code, byPeer = false, notProcessed = code == Http2ErrorCode.REFUSED_STREAM))
}

/**
 * A stream error (section 5.4.2); on an idle stream a connection error (section 5.4.1: "an endpoint MAY choose to treat a
 * stream error as a connection error"), since section 6.4 allows no reset there: "RST_STREAM frames MUST NOT be sent for a
 * stream in the "idle" state".
 */
internal fun H2ConnectionCore.streamError(
    id: Int,
    code: Http2ErrorCode,
    message: String,
    now: Long,
) {
    if (isIdle(id) && streams[id] == null) throw H2ConnectionError(code, "$message on idle stream $id")
    // a request of ours whose HEADERS are still queued is idle to the peer as well (section 5.1), whatever frame of the
    // peer's the error is in (a PRIORITY frame, the only kind allowed there, section 6.3)
    if (notYetSent(id)) throw H2ConnectionError(code, "$message on idle stream $id: its HEADERS were not sent")
    resetStream(id, code, now, causedByPeer = true)
}

internal fun H2ConnectionCore.calm(message: String): Nothing = throw H2ConnectionError(Http2ErrorCode.ENHANCE_YOUR_CALM, message)

@OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
internal fun H2ConnectionCore.sendGoAway(
    lastId: Int,
    code: Http2ErrorCode,
    debug: ByteArray,
) {
    // CVE-2019-9512/9515: our own GOAWAY counts against the bound as every other control frame does. A peer that left
    // that many unread ends with ENHANCE_YOUR_CALM, whose GOAWAY replaces the queue (connectionError clears it first)
    if (code == Http2ErrorCode.NO_ERROR && controlQueued >= settings.maxControlFramesQueued) {
        return connectionError(Http2ErrorCode.ENHANCE_YOUR_CALM, "more than ${settings.maxControlFramesQueued} control frames queued")
    }
    // section 6.8: the last stream identifier never grows from one GOAWAY to the next
    val last = if (goAwaySentLastId >= 0) minOf(lastId, goAwaySentLastId) else lastId
    goAwaySentLastId = last
    control.addLast(FrameEncoder.goAway(last, code.code, debug))
}

internal fun H2ConnectionCore.finishGracefulGoAway() {
    pingsOut.remove(gracefulPing)
    gracefulPing = -1
    sendGoAway(lastPeerStreamId, Http2ErrorCode.NO_ERROR, ByteArray(0)) // the second phase
    maybeFinished()
}

/** A connection error (section 5.4.1): only our GOAWAY goes out after it, then the transport closes. */
internal fun H2ConnectionCore.connectionError(
    code: Http2ErrorCode,
    message: String,
) {
    if (closed) return
    // a frame already partly written is finished first (the peer must still parse the stream), then only the GOAWAY
    control.clear()
    pingAnswers.clear()
    stalled.clear()
    creditReady.clear()
    headerReady.clear()
    dataReady.clear()
    grants.clear()
    granted = 0
    val debug = message.encodeToByteArray()
    sendGoAway(lastPeerStreamId, code, debug.copyOf(minOf(debug.size, 256)))
    closed = true
    for (s in streams.values) {
        if (s.state !=
            StreamState.CLOSED
        ) {
            deliver(s, H2Event.StreamReset(s.id, code, byPeer = false, notProcessed = s.local && !s.headersSent))
        }
    }
    if (streams.values.any { it.out.isNotEmpty() }) queuedDropped++ // never written now: only the GOAWAY goes out
    streams.clear()
    held.clear()
    releasedOpen = 0
    report(code, byPeer = false, message)
}

/**
 * After a GOAWAY either way, the connection is over once no stream is left. When only the peer sent one, ours goes out
 * first, behind everything written so far, with the last stream we took (section 6.8: "a receiver of a GOAWAY that has no
 * more use for the connection SHOULD still send a GOAWAY frame before terminating the connection").
 */
internal fun H2ConnectionCore.maybeFinished() {
    if (closed || streams.isNotEmpty()) return
    val drainingOut = goAwaySentLastId >= 0 && goAwaySentLastId != H2.MAX_STREAM_ID
    if (goAwayReceived || drainingOut) {
        if (!drainingOut) sendGoAway(lastPeerStreamId, Http2ErrorCode.NO_ERROR, ByteArray(0))
        if (closed) return // the control queue was full: ENHANCE_YOUR_CALM went out instead
        closed = true
        // no stream is left, so whatever these still name is stale (a stream's credit or field block queued before it
        // ended or was reset): nothing of a stream is written after the end, as for a connection error
        stalled.clear()
        creditReady.clear()
        headerReady.clear()
        dataReady.clear()
        grants.clear()
        granted = 0
        report(Http2ErrorCode.NO_ERROR, byPeer = goAwayReceived && !drainingOut, "GOAWAY and no streams left")
    }
}
