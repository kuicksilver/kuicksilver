// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.http2.core

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.frame.Frame
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.H2
import io.kuicksilver.http2.frame.H2ConnectionError
import io.kuicksilver.http2.frame.SettingId
import io.kuicksilver.http2.hpack.HpackError
import io.kuicksilver.http2.hpack.entrySize
import io.kuicksilver.http2.message.withTextValues

// The frames a peer sends, one handler per type (RFC 9113 section 6); the checks of section 5.1 and 4.3 live in the handlers.

internal fun H2ConnectionCore.onData(
    f: Frame.Data,
    now: Long,
) {
    val id = f.streamId
    if (f.data.isEmpty() && !f.endStream) {
        if (++emptyDataInARow > settings.maxEmptyFrames) calm("more than ${settings.maxEmptyFrames} empty DATA frames in a row")
        glitch(now, "empty DATA")
    } else {
        emptyDataInARow = 0
    }
    // section 6.9: every DATA counts toward the connection window, whatever its stream's state
    if (!connRecv.onData(f.flowLength)) throw H2ConnectionError(Http2ErrorCode.FLOW_CONTROL_ERROR, "DATA beyond the connection window")
    val s = streams[id]
    if (s == null || s.state == StreamState.CLOSED || s.state == StreamState.HALF_CLOSED_REMOTE) {
        creditConnection(f.flowLength.toLong(), now)
        if (s == null && isIdle(id)) throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "DATA on idle stream $id")
        // half-closed (remote) or closed: STREAM_CLOSED (sections 5.1, 6.1), except on a stream we reset or discarded,
        // which gets minimal processing (section 5.1, "closed")
        if (s?.state == StreamState.HALF_CLOSED_REMOTE || recentlyClosed[id] != true) {
            streamError(id, Http2ErrorCode.STREAM_CLOSED, "DATA on a closed stream", now)
        }
        return
    }
    if (!s.finalHeadersReceived) {
        creditConnection(f.flowLength.toLong(), now)
        return streamError(id, Http2ErrorCode.PROTOCOL_ERROR, "DATA before the final field section (section 8.1)", now)
    }
    if (!s.recv.onData(f.flowLength)) {
        creditConnection(f.flowLength.toLong(), now)
        return streamError(id, Http2ErrorCode.FLOW_CONTROL_ERROR, "DATA beyond the stream window", now)
    }
    val padding = f.flowLength - f.data.size
    if (padding > 0) credit(s, padding.toLong(), now) // padding is never read by the application
    s.unconsumed += f.data.size
    emit(H2Event.Data(id, f.data, f.endStream))
    if (f.endStream) remoteEnded(s)
}

internal fun H2ConnectionCore.startBlock(
    id: Int,
    promised: Int,
    endStream: Boolean,
    dependency: Int,
    fragment: ByteArray,
    endHeaders: Boolean,
    now: Long,
) {
    block.reset()
    if (!block.add(fragment, continuation = false)) calm("field block above ${2 * settings.maxHeaderListSize} bytes")
    blockStream = id
    blockPromised = promised
    blockEndStream = endStream
    blockDependency = dependency
    blockStartedAt = now
    inBlock = true
    if (endHeaders) endBlock(now)
}

internal fun H2ConnectionCore.onContinuation(
    f: Frame.Continuation,
    now: Long,
) {
    if (!inBlock) throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "CONTINUATION without a field block")
    if (!block.add(f.fragment, continuation = true)) {
        calm("field block above ${2 * settings.maxHeaderListSize} bytes or ${settings.maxContinuationFrames} CONTINUATION frames")
    }
    if (f.endHeaders) endBlock(now)
}

private fun H2ConnectionCore.endBlock(now: Long) {
    inBlock = false
    val fields = ArrayList<Pair<String, String>>()
    var neverIndexed: MutableList<Pair<String, String>>? = null
    // a compressed block above the list limit (but within twice it) fails its stream only: it is still decoded for HPACK
    val compressedFits = block.size <= settings.maxHeaderListSize
    val fits =
        try {
            hpackIn.decodeFields(block.block()) { n, v, never ->
                if (compressedFits) {
                    fields += n to v
                    if (never) (neverIndexed ?: ArrayList<Pair<String, String>>().also { neverIndexed = it }) += n to v
                }
            }
        } catch (e: HpackError) {
            throw H2ConnectionError(Http2ErrorCode.COMPRESSION_ERROR, e.message ?: "HPACK decoding error") // section 4.3
        }
    block.reset()
    if (blockPromised !=
        0
    ) {
        onPushPromiseBlock(blockPromised, now)
    } else {
        onHeaders(
            blockStream,
            if (compressedFits) fields else emptyList(),
            fits && compressedFits,
            now,
            neverIndexed.orEmpty(),
        )
    }
}

internal fun H2ConnectionCore.onHeaders(
    id: Int,
    fields: List<Pair<String, String>>,
    fits: Boolean,
    now: Long,
    neverIndexed: List<Pair<String, String>> = emptyList(),
) {
    val endStream = blockEndStream
    val s = streams[id]
    if (s == null) {
        if (!peerInitiated(id) || client) {
            // a client never accepts a stream from the server (no push); a stream of ours we never opened is idle
            if (isIdle(id)) throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "HEADERS on idle stream $id")
            if (recentlyClosed[id] == false) headersOnClosed(id)
            return
        }
        if (id <= lastPeerStreamId) {
            // section 5.1.1: identifiers only grow; a closed stream we remember answers STREAM_CLOSED
            when (recentlyClosed[id]) {
                false -> headersOnClosed(id)

                true -> Unit

                null -> throw H2ConnectionError(
                    Http2ErrorCode.PROTOCOL_ERROR,
                    "stream $id is not above the last stream $lastPeerStreamId",
                )
            }
            return
        }
        lastPeerStreamId = id
        val early = takeEarlyPriority(id)
        if (goAwaySentLastId in 0 until id) {
            rememberClosed(id, weReset = true) // after our GOAWAY: discarded, its frames too; the block fed HPACK (section 6.8)
            return
        }
        // RFC 7540 section 5.3.1: a stream cannot depend on itself (kept for interoperability; RFC 9113 section 5.3.2), unless
        // the peer said it sends no such signals: they are then ignored entirely (RFC 9218 section 2.1)
        if (blockDependency == id && !peerNoRfc7540Priorities) {
            return streamError(id, Http2ErrorCode.PROTOCOL_ERROR, "stream depends on itself", now)
        }
        if (peerStreams >= settings.maxConcurrentStreams) {
            // section 5.1.2: REFUSED_STREAM; a peer that keeps opening past the limit is flooding (golang/go#63417: Go's
            // server.go scheduleHandler allows 4 x the limit of unstarted handlers)
            if (++refusedInARow > 4 * maxOf(settings.maxConcurrentStreams, 1)) {
                calm("more than ${4 * settings.maxConcurrentStreams} refused streams in a row")
            }
            // "An endpoint that receives a HEADERS frame that causes its advertised concurrent stream limit to be exceeded
            // MUST treat this as a stream error", where "Streams that are in the "open" state or in either of the
            // "half-closed" states count toward the maximum": once the SETTINGS
            // that carried the limit are acknowledged the peer knows it, so a refusal while its open streams fill the
            // limit is its error and a glitch (handlers that finish in between reset the count above, not this budget).
            // A burst before that acknowledgement is not, and neither is a refusal only because our handlers still hold
            // streams that are closed for the protocol: those stay bounded by the count above
            val peerOpen = streams.values.count { !it.local && it.state != StreamState.CLOSED }
            return resetStream(
                id,
                Http2ErrorCode.REFUSED_STREAM,
                now,
                causedByPeer = concurrencyLimitAcknowledged && peerOpen >= settings.maxConcurrentStreams,
            )
        }
        val ns =
            H2Stream(
                id,
                local = false,
                state = if (endStream) StreamState.HALF_CLOSED_REMOTE else StreamState.OPEN,
                sendWindow = peerInitialWindow,
                recv = RecvWindow(recvInitialWindow, settings.maxStreamWindow.toLong()),
            )
        ns.finalHeadersReceived = true
        ns.tunnel = isConnect(fields)
        streams[id] = ns
        peerStreams++
        emit(
            H2Event.HeadersReceived(
                id,
                fields.withTextValues(),
                endStream,
                !fits,
                opening = true,
                priorityUpdate = early,
                neverIndexed = neverIndexed.withTextValues(),
            ),
        )
        return
    }
    if (s.state == StreamState.CLOSED) {
        if (recentlyClosed[id] != true) headersOnClosed(id)
        return
    }
    // as for a HEADERS that opens a stream: ignored entirely once the peer said it sends no RFC 7540 signals (RFC 9218
    // section 2.1: "MUST ignore HTTP/2 priority signals")
    if (blockDependency == id && !peerNoRfc7540Priorities) {
        return streamError(id, Http2ErrorCode.PROTOCOL_ERROR, "stream depends on itself (RFC 7540 section 5.3.1)", now)
    }
    if (s.state == StreamState.HALF_CLOSED_REMOTE) return streamError(id, Http2ErrorCode.STREAM_CLOSED, "HEADERS after END_STREAM", now)
    if (s.finalHeadersReceived) {
        // trailers (section 8.1): they end the stream
        if (!endStream) return streamError(id, Http2ErrorCode.PROTOCOL_ERROR, "a second field section without END_STREAM", now)
    } else if (client) {
        val status = fields.firstOrNull()?.takeIf { it.first == ":status" }?.second
        // section 8.6: HTTP/2 does not support 101 (Switching Protocols); a response carrying it is malformed
        if (status == "101") return streamError(id, Http2ErrorCode.PROTOCOL_ERROR, "status 101 over HTTP/2 (section 8.6)", now)
        val informational = status != null && status.length == 3 && status[0] == '1'
        // section 8.1: an interim response with END_STREAM is malformed
        if (informational &&
            endStream
        ) {
            return streamError(id, Http2ErrorCode.PROTOCOL_ERROR, "an interim response with END_STREAM", now)
        }
        if (informational) {
            // any number of interim responses (RFC 9110 section 15.2), but not unbounded: all of them together within
            // our field section limit, as kuicksilver-http3 does; past it the response is discarded (section 8.2)
            s.interimBytes += fields.sumOf { entrySize(it.first, it.second).toLong() }
            if (s.interimBytes > settings.maxHeaderListSize) return resetStream(id, Http2ErrorCode.CANCEL, now, causedByPeer = false)
        } else {
            s.finalHeadersReceived = true
        }
    }
    emit(H2Event.HeadersReceived(id, fields.withTextValues(), endStream, !fits, neverIndexed = neverIndexed.withTextValues()))
    if (endStream) remoteEnded(s)
}

/**
 * HEADERS on a stream that closed without a reset of ours (both END_STREAM flags, or the peer's RST_STREAM): RFC 9113
 * section 5.1, "closed", lets an endpoint treat it as a connection error of type STREAM_CLOSED, and RFC 7540 section 5.1
 * required that after END_STREAM; a peer that sends it has lost track of its streams (h2spec http2/5.1/12). Frames the
 * peer may still send after our END_STREAM or reset (WINDOW_UPDATE, RST_STREAM; anything on a stream we reset) are not
 * this.
 */
private fun H2ConnectionCore.headersOnClosed(id: Int): Nothing =
    throw H2ConnectionError(Http2ErrorCode.STREAM_CLOSED, "HEADERS on closed stream $id")

internal fun H2ConnectionCore.onPushPromise(
    f: Frame.PushPromise,
    now: Long,
) {
    // a client cannot push (section 8.4); our SETTINGS_ENABLE_PUSH = 0, once acknowledged, forbids it (section 6.6)
    if (!client) throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "PUSH_PROMISE from a client")
    if (settingsUnacked ==
        0
    ) {
        throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "PUSH_PROMISE after SETTINGS_ENABLE_PUSH = 0 was acknowledged")
    }
    val p = f.promisedStreamId
    if (p == 0 || p and 1 == 1 ||
        p <= lastPeerStreamId
    ) {
        throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "invalid promised stream $p")
    }
    val s = streams[f.streamId]
    // section 5.1: a request of ours the server never saw, whatever [recentlyClosed] remembers of it
    if (s == null && isIdle(f.streamId)) throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "PUSH_PROMISE on idle stream ${f.streamId}")
    val valid = s != null && (s.state == StreamState.OPEN || s.state == StreamState.HALF_CLOSED_LOCAL)
    // section 6.6: on a stream neither open nor half-closed (local) it is a connection error, unless we reset that stream
    if (!valid &&
        recentlyClosed[f.streamId] != true
    ) {
        throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "PUSH_PROMISE on stream ${f.streamId}")
    }
    lastPeerStreamId = p
    startBlock(f.streamId, p, false, -1, f.fragment, f.endHeaders, now)
}

private fun H2ConnectionCore.onPushPromiseBlock(
    promised: Int,
    now: Long,
) {
    // the push our SETTINGS had not yet forbidden: the block was decoded for HPACK, the stream is cancelled
    resetStream(promised, Http2ErrorCode.CANCEL, now, causedByPeer = false)
}

internal fun H2ConnectionCore.onPriority(
    f: Frame.Priority,
    now: Long,
) {
    glitch(now, "PRIORITY") // deprecated (section 5.3.2): no state, but not for free (nghttp2 does the same)
    // RFC 7540 section 5.3.1: a stream cannot depend on itself (kept for interoperability), unless the peer sent
    // SETTINGS_NO_RFC7540_PRIORITIES = 1: "A server that receives [it] with a value of 1 MUST ignore HTTP/2 priority
    // signals" (RFC 9218 section 2.1), and a check that resets the stream does not ignore the signal
    if (f.dependency == f.streamId && !peerNoRfc7540Priorities) {
        streamError(f.streamId, Http2ErrorCode.PROTOCOL_ERROR, "stream depends on itself", now)
    }
}

/**
 * ALTSVC (RFC 7838 section 4), decoded on a client only (a server's decoder skips it: "A device acting as a server MUST
 * ignore it"). Each one costs a glitch, as other frames that carry no stream state do. "An ALTSVC frame on stream 0 with
 * empty (length 0) "Origin" information is invalid and MUST be ignored. An ALTSVC frame on a stream other than stream 0
 * containing non-empty "Origin" information is invalid and MUST be ignored." A frame on a stream we never opened has no
 * origin to apply to and is ignored as well. Whether a stream 0 Origin is authoritative for the connection is the driver's
 * to decide (section 4: such an association "MUST be ignored").
 */
internal fun H2ConnectionCore.onAltSvc(
    f: Frame.AltSvc,
    now: Long,
) {
    glitch(now, "ALTSVC")
    val id = f.streamId
    when {
        id == 0 && f.origin.isEmpty() -> return
        id != 0 && (f.origin.isNotEmpty() || peerInitiated(id) || isIdle(id) || notYetSent(id)) -> return
    }
    emit(H2Event.AltSvc(id, f.origin.ifEmpty { null }, f.value))
}

internal fun H2ConnectionCore.onRstStream(
    f: Frame.RstStream,
    now: Long,
) {
    val id = f.streamId
    if (isIdle(id) && streams[id] == null) throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "RST_STREAM on idle stream $id")
    // Rapid Reset: a server counts every RST_STREAM of the client (nghttp2_session.c session_update_stream_reset_ratelim);
    // a client does not (a server may answer early and reset with NO_ERROR, section 8.1)
    if (!client && !resets.take(now)) calm("stream resets above ${settings.resetsPerSecond}/s (burst ${settings.resetBurst})")
    val s = streams[id] ?: return
    if (s.state == StreamState.CLOSED) {
        // closed on our side by an END_STREAM still in the queue: nothing more goes out on a reset stream (section 6.4)
        dropQueued(s)
        // a stream we reset stays one we reset (the peer's RST_STREAM crossed ours): its late frames are still discarded,
        // never answered with a second RST_STREAM (section 5.4.2: ours was "the last frame" we can send on it)
        if (recentlyClosed[id] != true) rememberClosed(id, weReset = false)
        if (s.released) removeStream(s)
        return
    }
    val code = Http2ErrorCode.of(f.errorCode)
    closeStream(s, weReset = false)
    emit(H2Event.StreamReset(id, code, byPeer = true, notProcessed = code == Http2ErrorCode.REFUSED_STREAM))
}

internal fun H2ConnectionCore.onSettings(
    f: Frame.Settings,
    now: Long,
) {
    if (f.ack) {
        // RFC 9113 has no rule for an ACK that acknowledges nothing; nghttp2 ("SETTINGS: unexpected ACK") and Go end the
        // connection with PROTOCOL_ERROR, which section 5.4.1 allows for any protocol error
        if (settingsUnacked == 0) throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "SETTINGS ACK without SETTINGS outstanding")
        settingsUnacked--
        if (settingsSentAt >= 0) rttNanos = maxOf(1, now - settingsSentAt)
        ourSettingsAcknowledged()
        return
    }
    // the first one is the peer's connection preface (RFC 9113 section 3.4: "MUST" be its first frame, [onFrame] holds it
    // to that), owed by every connection: no glitch. Every later SETTINGS frame costs one (CVE-2019-9515)
    if (peerPrefaceSettingsTaken) glitch(now, "SETTINGS") else peerPrefaceSettingsTaken = true
    // SETTINGS_HEADER_TABLE_SIZE: the smallest and the last value of this frame (RFC 7541 section 4.2: both are signalled),
    // applied to the encoder with our acknowledgement below
    var tableMin = -1L
    var tableLast = -1L
    for (i in f.ids.indices) {
        val v = f.values[i]
        when (f.ids[i]) {
            SettingId.HEADER_TABLE_SIZE -> {
                tableMin = if (tableMin < 0) v else minOf(tableMin, v)
                tableLast = v
            }

            SettingId.ENABLE_PUSH -> {
                if (v > 1) throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "SETTINGS_ENABLE_PUSH = $v")
                // section 6.5.2: a server never sends 1
                if (client && v != 0L) throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "SETTINGS_ENABLE_PUSH = 1 from a server")
            }

            SettingId.MAX_CONCURRENT_STREAMS -> {
                peerMaxConcurrent = v
            }

            SettingId.INITIAL_WINDOW_SIZE -> {
                if (v > H2.MAX_WINDOW) throw H2ConnectionError(Http2ErrorCode.FLOW_CONTROL_ERROR, "SETTINGS_INITIAL_WINDOW_SIZE = $v")
                val delta = v - peerInitialWindow
                peerInitialWindow = v
                // our acknowledgement goes at once: queued DATA not written yet is charged again against the new window
                if (delta < 0) unchargeQueuedData()
                // section 6.9.2: "all stream flow-control windows that it maintains" move by the difference, possibly below zero
                // ("MUST NOT send new flow-controlled frames until it receives WINDOW_UPDATE frames that cause the flow-control
                // window to become positive"): every stream not closed, a half-closed (local) one too (nghttp2 and Go adjust
                // every stream they hold), and a closed one whose last DATA is still queued
                for (s in streams.values) {
                    if (!maintainsSendWindow(s)) continue
                    s.sendWindow += delta
                    if (s.sendWindow + chargedQueued(s) > H2.MAX_WINDOW) {
                        throw H2ConnectionError(Http2ErrorCode.FLOW_CONTROL_ERROR, "stream ${s.id} window above 2^31 - 1")
                    }
                }
                if (delta > 0) {
                    for (s in writers.toList()) tryWake(s)
                    unstall()
                }
            }

            SettingId.MAX_FRAME_SIZE -> {
                if (v < H2.MIN_MAX_FRAME_SIZE ||
                    v > H2.MAX_MAX_FRAME_SIZE
                ) {
                    throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "SETTINGS_MAX_FRAME_SIZE = $v")
                }
                peerMaxFrameSize = v.toInt()
            }

            SettingId.MAX_HEADER_LIST_SIZE -> {
                peerMaxHeaderListSize = v
            }

            SettingId.ENABLE_CONNECT_PROTOCOL -> {
                // RFC 8441 section 3: "The value of the parameter MUST be 0 or 1", and "A sender MUST NOT send a
                // SETTINGS_ENABLE_CONNECT_PROTOCOL parameter with the value of 0 after previously sending a value of 1": a
                // server that takes it back would leave our Extended CONNECT streams malformed, so it is a connection error
                // (as in nghttp2); a server is not affected by the parameter at all
                if (v > 1) throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "SETTINGS_ENABLE_CONNECT_PROTOCOL = $v")
                if (client && peerEnableConnectProtocol && v == 0L) {
                    throw H2ConnectionError(
                        Http2ErrorCode.PROTOCOL_ERROR,
                        "SETTINGS_ENABLE_CONNECT_PROTOCOL taken back (RFC 8441 section 3)",
                    )
                }
                peerEnableConnectProtocol = v == 1L
            }

            SettingId.NO_RFC7540_PRIORITIES -> {
                if (v > 1) throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "SETTINGS_NO_RFC7540_PRIORITIES = $v")
                // RFC 9218 section 2.1: "Senders MUST NOT change the SETTINGS_NO_RFC7540_PRIORITIES value after the first
                // SETTINGS frame. Receivers that detect a change MAY treat it as a connection error of type PROTOCOL_ERROR";
                // one the first SETTINGS left out is 0 from then on (as nghttp2 does)
                if (peerNoRfc7540PrioritiesFixed && (v == 1L) != peerNoRfc7540Priorities) {
                    throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "SETTINGS_NO_RFC7540_PRIORITIES changed to $v")
                }
                peerNoRfc7540Priorities = v == 1L
            }

            else -> {} // section 6.5.2: unknown settings are ignored
        }
    }
    peerNoRfc7540PrioritiesFixed = true
    // section 6.5.3: "Once all values have been processed, the recipient MUST immediately emit a SETTINGS frame with the
    // ACK flag set": it goes ahead of every field block and DATA frame [poll] writes from now on
    queueControl(FrameEncoder.settingsAck())
    if (tableMin >= 0) {
        // RFC 7541 section 6.3: the encoder's limit is the last value "received from the decoder and acknowledged by the
        // encoder"; the smallest value of the frame first, so it is signalled too (section 4.2), as nghttp2 requires
        hpackOut.setPeerMaxTableSize(tableMin)
        hpackOut.setPeerMaxTableSize(tableLast)
    }
    emit(H2Event.SettingsChanged)
}

/** Section 6.5.3: our values hold once acknowledged; a smaller value than the protocol's initial one tightens only now. */
private fun H2ConnectionCore.ourSettingsAcknowledged() {
    concurrencyLimitAcknowledged = true // our only SETTINGS frame carries SETTINGS_MAX_CONCURRENT_STREAMS
    hpackIn.setMaxTableSize(settings.headerTableSize) // section 4.3.1
    val ours = settings.initialStreamWindow.toLong()
    if (ours != recvInitialWindow) {
        val delta = ours - recvInitialWindow
        recvInitialWindow = ours
        for (s in streams.values) s.recv.adjust(delta, ours)
    }
}

internal fun H2ConnectionCore.onPing(
    f: Frame.Ping,
    now: Long,
) {
    if (!f.ack) {
        // a PING after DATA or HEADERS of ours is free (a gRPC client's bandwidth probe follows our DATA; grpc-go's server
        // resets its ping strikes when it writes them, http2_server.go:279-281, :906-910); PINGs with nothing of ours
        // in between are glitches
        if (!wroteSincePing) glitch(now, "PING")
        wroteSincePing = false
        // section 6.7: the same payload back, ahead of any other frame, the answers in the order of their PINGs
        if (controlQueued >= settings.maxControlFramesQueued) {
            calm("more than ${settings.maxControlFramesQueued} control frames queued")
        }
        pingAnswers.addLast(FrameEncoder.ping(true, f.payload))
        return
    }
    val sent = pingsOut.remove(f.payload) ?: return
    rttNanos = maxOf(1, now - sent)
    emit(H2Event.PingAck(f.payload, now - sent))
    if (f.payload == gracefulPing) finishGracefulGoAway()
}

internal fun H2ConnectionCore.onGoAway(f: Frame.GoAway) {
    // section 6.8: "Endpoints MUST NOT increase the value they send in the last stream identifier", and the identifier names a
    // stream the receiver initiated, or is 0: a server's GOAWAY that raises it or names an even (server) stream is a connection
    // error of type PROTOCOL_ERROR (section 5.4.1), as in nghttp2 ("GOAWAY: invalid last_stream_id") and in our HTTP/3 (RFC
    // 9114 section 5.2, H3_ID_ERROR). A client's GOAWAY may not raise it either; its parity is not checked: Go's
    // ClientConn.Shutdown sends its own next (odd) stream ID (x/net http2 transport.go sendGoAway), and refusing that would
    // reset the requests the shutdown waits for, while a server's value names pushes we never make
    val last = f.lastStreamId
    if (client && last and 1 == 0 && last != 0) {
        throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "GOAWAY last stream $last is not one we could have opened")
    }
    if (last > peerLastStreamId) {
        throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "GOAWAY last stream raised from $peerLastStreamId to $last")
    }
    goAwayReceived = true
    // streams above it were not processed and may be retried
    peerLastStreamId = last
    val code = Http2ErrorCode.of(f.errorCode)
    emit(H2Event.GoAway(peerLastStreamId, code, f.debug.copyOf(minOf(f.debug.size, 1_024))))
    // and "Receivers of a GOAWAY frame MUST NOT open additional streams": a stream whose HEADERS are still queued was never
    // opened for the peer, whatever its ID; it goes the same way (never written, retry-safe)
    val refused = streams.values.filter { it.local && (it.id > peerLastStreamId || !it.headersSent) && it.state != StreamState.CLOSED }
    for (s in refused) {
        closeStream(s, weReset = false)
        emit(H2Event.StreamReset(s.id, Http2ErrorCode.REFUSED_STREAM, byPeer = true, notProcessed = true))
    }
    maybeFinished()
}

internal fun H2ConnectionCore.onWindowUpdate(
    f: Frame.WindowUpdate,
    now: Long,
) {
    val id = f.streamId
    // section 10.5: "Providing tiny increments to flow control in WINDOW_UPDATE frames" and "Large numbers of small or empty
    // frames" are abuses, and "Implementations SHOULD track the use of these features and set limits on their use". Each
    // DATA frame we write on a window allows one tiny increment to it (a reader credits what it read, however little);
    // beyond those, a tiny increment is a glitch. Larger increments are bounded by the window: 2^31 - 1 is reached after
    // at most 2^21 of them
    if (f.increment in 1 until H2ConnectionCore.TINY_CREDIT) {
        val s = if (id == 0) null else streams[id]
        val allowed =
            when {
                id == 0 -> {
                    connectionTinyAllowance--
                }

                s != null -> {
                    s.tinyAllowance--
                }

                else -> {
                    closedTinyAllowance[id]?.also { if (it > 1) closedTinyAllowance[id] = it - 1 else closedTinyAllowance.remove(id) }
                        ?: 0
                }
            }
        if (id == 0) connectionTinyAllowance = maxOf(connectionTinyAllowance, 0)
        if (s != null) s.tinyAllowance = maxOf(s.tinyAllowance, 0)
        if (allowed <= 0) glitch(now, "WINDOW_UPDATE of ${f.increment}")
    }
    if (id == 0) {
        if (f.increment == 0) throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "WINDOW_UPDATE of 0 on the connection")
        connSendWindow += f.increment
        sendCredited += f.increment
        // section 6.9.1, against the window as the peer sees it: DATA queued but not written yet is still in it
        if (peerViewOfConnectionWindow > H2.MAX_WINDOW) {
            throw H2ConnectionError(Http2ErrorCode.FLOW_CONTROL_ERROR, "connection window above 2^31 - 1")
        }
        unstall(takeConnection = true) // DATA waiting for the connection window first, then the writers
        for (s in blockedOnConnection.toList()) tryWake(s)
        return
    }
    val s = streams[id]
    if (s == null) {
        if (isIdle(id)) throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "WINDOW_UPDATE on idle stream $id")
        // allowed (section 5.1) and common: Go's client credits every 4 KiB it reads, also while it still reads a body whose stream is already closed on our side
        // (transport.go:2261-2265); not a glitch (nghttp2 does not count it either)
        return
    }
    if (f.increment == 0) return streamError(id, Http2ErrorCode.PROTOCOL_ERROR, "WINDOW_UPDATE of 0", now) // section 6.9
    // section 6.9.1: "If a sender receives a WINDOW_UPDATE that causes a flow-control window to exceed this maximum, it MUST
    // terminate either the stream or the connection", for every window we maintain, a half-closed (local) stream's too (as
    // nghttp2 and Go do; SETTINGS_INITIAL_WINDOW_SIZE moves it as well, so our record matches the peer's). A closed stream
    // the application has not released yet keeps no window: its updates are ignored, as for one already gone (section 5.1)
    if (!maintainsSendWindow(s)) return
    s.sendWindow += f.increment
    if (s.sendWindow + chargedQueued(s) > H2.MAX_WINDOW) {
        return streamError(id, Http2ErrorCode.FLOW_CONTROL_ERROR, "stream window above 2^31 - 1", now)
    }
    tryWake(s)
    unstall()
}

/**
 * RFC 9218 section 7.1. A client "MUST respond with a connection error of type PROTOCOL_ERROR". A server checks the
 * prioritized stream: 0 and push streams (we never push: every one is idle) are PROTOCOL_ERROR; an open request takes
 * the value; an idle one keeps the latest (section 7: "Servers SHOULD buffer the most recently received PRIORITY_UPDATE
 * frame and apply it once the referenced stream is opened") as long as those and the active streams stay within our
 * SETTINGS_MAX_CONCURRENT_STREAMS, else PROTOCOL_ERROR; a stream that can send nothing more ("half-closed (local)" or
 * "closed") drops it. Each frame spends a glitch token, as PRIORITY does. The frame's stream 0 and length were checked
 * by the decoder.
 */
internal fun H2ConnectionCore.onPriorityUpdate(
    f: Frame.PriorityUpdate,
    now: Long,
) {
    if (client) throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "PRIORITY_UPDATE from the server")
    glitch(now, "PRIORITY_UPDATE")
    val id = f.prioritizedStreamId
    if (id == 0) throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "PRIORITY_UPDATE for stream 0")
    if (!peerInitiated(id)) throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "PRIORITY_UPDATE for idle push stream $id")
    val s = streams[id]
    if (s != null) {
        if (s.state == StreamState.OPEN || s.state == StreamState.HALF_CLOSED_REMOTE) emit(H2Event.PriorityUpdate(id, f.value))
        return
    }
    if (!isIdle(id)) return // closed
    if (id !in earlyPriority) {
        var active = 0
        for (o in streams.values) if (!o.local && o.state != StreamState.CLOSED) active++
        if (active + earlyPriority.size + 1 > settings.maxConcurrentStreams) {
            throw H2ConnectionError(
                Http2ErrorCode.PROTOCOL_ERROR,
                "PRIORITY_UPDATE: ${earlyPriority.size + 1} prioritized idle and $active active streams above ${settings.maxConcurrentStreams}",
            )
        }
    }
    earlyPriority.remove(id) // the latest one, in the order of arrival
    earlyPriority[id] = f.value
}

/** Server: stream [id] opened: its early PRIORITY_UPDATE value, and the idle streams below it are closed now (RFC 9113 section 5.1.1). */
internal fun H2ConnectionCore.takeEarlyPriority(id: Int): String? {
    if (earlyPriority.isEmpty()) return null
    val v = earlyPriority.remove(id)
    val it = earlyPriority.keys.iterator()
    while (it.hasNext()) if (it.next() < id) it.remove()
    return v
}
