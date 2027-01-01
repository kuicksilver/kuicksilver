// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class)

package io.kuicksilver.quic.stream

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.flow.RecvFlowController
import io.kuicksilver.quic.flow.SendFlowController
import io.kuicksilver.quic.flow.StreamLimits
import io.kuicksilver.quic.recovery.SentFrames
import io.kuicksilver.quic.wire.FrameEncoder
import io.kuicksilver.quic.wire.QuicWireException
import io.kuicksilver.quic.wire.VarInt
import io.kuicksilver.quic.wire.WireWriter
import io.kuicksilver.tls.TlsRole
import kotlin.time.Duration

internal enum class ControlKind {
    ResetStream,
    ResetStreamAt,
    StopSending,
    MaxStreamData,
    StreamDataBlocked,
    DataBlocked,
    MaxData,
    MaxStreamsBidi,
    MaxStreamsUni,
    StreamsBlockedBidi,
    StreamsBlockedUni,
}

/** Control frames whose [ControlFrame.a] is an application error code, not a limit: a repeat never changes it. */
private val CODE_KINDS = setOf(ControlKind.ResetStream, ControlKind.ResetStreamAt, ControlKind.StopSending)

/** A pending control frame: [a]/[b] carry the code, limit or final size; [c] the reliable size of RESET_STREAM_AT. */
internal class ControlFrame {
    var kind: ControlKind = ControlKind.MaxData
    var id: Long = 0
    var a: Long = 0
    var b: Long = 0
    var c: Long = 0
}

/**
 * A control frame made with the first connection and never queued: [StreamManager] reads it when it is made, so `ControlFrame` is
 * loaded with the connection and not at the trap of a compiled method that names it (the packet builder's control-frame loop) at a
 * step the JIT picks, which a connection that queues no control frame for long (datagrams only) hits in its steady state (as
 * `NO_GROUPS` loads `GroupTable`, 19481828a).
 */
private val CONTROL_FRAME_LOADED = ControlFrame()

/** Every stream of a connection, both directions, with the connection-level flow control and stream limits (RFC 9000 sections 2–4). */
internal class StreamManager(
    private val role: TlsRole,
    private val config: QuicConfig,
    private val connFlow: RecvFlowController,
    private val connSend: SendFlowController,
    private val limits: StreamLimits,
) {
    private class Entry(
        val id: Long,
    ) {
        var send: SendStream? = null
        var recv: RecvStream? = null
        var countedClosed = false

        /** The runtime follows the bytes this stream's send buffer released ([sendReleased]); one event is queued. */
        var watchSend = false
        var sendNoted = false

        /** Reused per stream: a readable/writable notification per packet must not allocate. */
        val readable = ConnectionEvent.StreamReadable(id)
        val writable = ConnectionEvent.StreamWritable(id)
    }

    private val streams = HashMap<Long, Entry>()
    private val scheduler = StreamScheduler()
    private val budget = RangeBudget(config.limits.reassemblyRangesPerConnection, config.maxConnectionWindow)
    private val ringBudget = SendRingBudget(config.maxSendBuffer)
    private val control = ArrayDeque<ControlFrame>()
    private val controlPool = ArrayList<ControlFrame>() // frames come back through releaseControlFrame: no allocation per MAX_DATA

    init {
        check(CONTROL_FRAME_LOADED.id == 0L) // loads ControlFrame now ([CONTROL_FRAME_LOADED]); never queued, never written
    }

    private fun queueControl(
        kind: ControlKind,
        id: Long,
        a: Long,
        b: Long = 0,
        reliable: Long = 0,
    ) {
        val c =
            controlPool.removeLastOrNull() ?: ControlFrame()
        c.kind = kind
        c.id = id
        c.a = a
        c.b = b
        c.c = reliable
        control += c
    }

    /**
     * STREAM frames of ours with [STEP] new bytes or with the last of what was written, unless the peer's credit cut it short; and limits
     * we raised for the peer.
     */
    private var steps = 0L

    /**
     * The steps the connection made on our side: [steps], and the streams opened by either side. They bound how many flow-control frames
     * an honest peer has to send (`core.ControlAllowance`).
     */
    val progress: Long get() = steps + limits.opened

    /** The streams open now, by either side. */
    val openStreams: Int get() = streams.size

    /** Queues the raised [limit] of the connection or of stream [id]. */
    private fun grant(
        kind: ControlKind,
        id: Long,
        limit: Long,
    ) {
        steps++
        queueOnce(kind, id, limit)
    }

    /** Queues [kind] for [id] unless one is already waiting; a waiting limit then takes the larger value: one frame says the latest. */
    private fun queueOnce(
        kind: ControlKind,
        id: Long,
        a: Long,
        b: Long = 0,
        reliable: Long = 0,
    ) {
        for (i in 0 until control.size) {
            val c = control[i]
            if (c.kind == kind && c.id == id) {
                // a limit carries the latest (largest) value; a reset's or stop's error code stays its first one
                if (kind !in CODE_KINDS && a > c.a) c.a = a
                return
            }
        }
        queueControl(kind, id, a, b, reliable)
    }

    /** The peer sent `reset_stream_at`: [resetAt] may use RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset). */
    var peerResetStreamAt = false

    /** Test hook: send RESET_STREAM_AT although the peer did not offer it. */
    internal var forceResetStreamAtForTest = false

    /** Test hook: changes each RESET_STREAM_AT frame before it is written. */
    internal var tamperResetStreamAtForTest: ((ControlFrame) -> Unit)? = null

    /**
     * The code of the RESET_STREAM (or RESET_STREAM_AT) that ended the last [read] answering -1, or null when that read
     * found the peer's FIN: the end of a reset stream is no end of its data. Read right after [read], on the same thread.
     */
    var lastReadResetCode: Long? = null
        private set

    val events: ArrayDeque<ConnectionEvent> = ArrayDeque()
    private val nextIndex = longArrayOf(0, 0) // [bidi, uni]
    private var peerBidiLocal = 0L
    private var peerBidiRemote = 0L
    private var peerUni = 0L
    private var connReceived = 0L
    internal val connReceivedForTest: Long get() = connReceived
    private val range = SendRange()
    private val scratch = ByteArray(2048)
    var sendBufferedBytes: Long = 0
        private set
    val reassemblyRanges: Int get() = budget.used
    var now: TimeMark = TimeMark(0)
    var smoothedRtt: Duration = config.initialRtt

    fun applyPeerParameters(
        initialMaxStreamDataBidiLocal: Long,
        initialMaxStreamDataBidiRemote: Long,
        initialMaxStreamDataUni: Long,
        maxStreamsBidi: Long,
        maxStreamsUni: Long,
    ) {
        peerBidiLocal = initialMaxStreamDataBidiLocal
        peerBidiRemote = initialMaxStreamDataBidiRemote
        peerUni = initialMaxStreamDataUni
        limits.onPeerMaxStreams(true, maxStreamsBidi)
        limits.onPeerMaxStreams(false, maxStreamsUni)
    }

    fun isOpen(id: Long): Boolean = streams.containsKey(id)

    // ---- 0-RTT (RFC 9000 section 7.4.1, ADR-0015) ----
    private val early = HashSet<Long>()

    /**
     * Client: 0-RTT was attempted and the server's answer is not known yet. The final size of a half of a stream of ours is
     * held until then in [heldUntilAnswer], with the stream's StreamFinished after it, in order: a rejection, an acceptance
     * the connection fails for lower limits, or the end of the connection drops them (the size never stood), and the
     * runtime, which still holds the stream, fails it (EarlyDataRejected, or the connection's loss). [settleHeldUntilAnswer]
     * ends it.
     */
    var zeroRttPending = false

    /**
     * Streams with an event in [heldUntilAnswer]: their StreamFinished is held after it ([reportFinished]). Made by the first
     * hold, as the queue is: a connection that never holds (a server, a client without 0-RTT) has neither.
     */
    private var heldIds: HashSet<Long>? = null

    /** A StreamFinished raised before the final size of a half the stream has (the fuzzer's invariant; must stay 0). */
    private var finishedBeforeFinalSize = 0

    fun markReceivedEarly(id: Long) {
        if (streams.containsKey(id)) early += id
    }

    fun receivedEarly(id: Long): Boolean = early.isNotEmpty() && id in early // asked per read: no boxed ID without 0-RTT

    /**
     * Bytes [id] could still send now without waiting for a MAX_STREAM_DATA or MAX_DATA: the smaller of its own and the
     * connection's credit, less what it already holds unsent. 0 for a stream that cannot send.
     */
    fun sendCredit(id: Long): Long {
        val s = streams[id]?.send ?: return 0
        if (!s.takesWrites) return 0
        if (sendLimit[id] == null) return 0
        return writeRoom(id, s)
    }

    /** When the peer last acknowledged a packet with stream data or a datagram; 0 before the first. */
    var connMovedAt = TimeMark(0)
        private set

    /**
     * [connMovedAt] when the last of the connection's credit was used: later acknowledgments are of data sent before that. The
     * next movement of a writer refused for that credit is the MAX_DATA that raises it ([onMaxData]).
     */
    private var movedAtCreditEnd = TimeMark(0)

    /** The peer acknowledged a packet with application data. */
    fun noteMoved() {
        connMovedAt = now
    }

    /**
     * When the data of [id]'s sending half last moved, for a bound on its sender's wait: the peer acknowledged some of it, or
     * acknowledged other data of the connection while [id] had data waiting for its turn behind it (RFC 9218 section 10),
     * for room in the shared send buffer or for credit of the connection that other streams were using. That wait is no
     * stall of the peer's: the peer takes what it is sent. Nor is one for spent credit that the peer then raises: a
     * MAX_STREAM_DATA for [id], or a MAX_DATA for whatever stream takes the new credit first, moves a writer refused for
     * it. A stream the peer gives no credit moves only by its own data, and no stream moves on a connection whose peer
     * acknowledges nothing or, with the connection's credit spent, raises no MAX_DATA. A peer that only raises MAX_DATA
     * moves the writers for a time the congestion window bounds: one that comes while streams still have credited data to
     * send moves nobody, and what each one lets out stays in flight. By small steps of credit that can take many rounds:
     * there is no minimum rate here, as for a peer that acknowledges little at a time (docs/spec/rfc/9000.md, section
     * 21.6). Sending alone moves nothing: a packet into a dead path is sent too. 0 before any did, and for a stream
     * without a sending half.
     */
    fun sendMovedAt(id: Long): TimeMark = streams[id]?.send?.let(::movedAt) ?: TimeMark(0)

    private fun movedAt(s: SendStream): TimeMark {
        val others =
            when {
                s.hasPending -> connMovedAt

                // the credit for it is there ([writeRoom]): it waits for the scheduler
                s.creditRefused -> return s.movedAt

                s.bufferRefused -> connMovedAt

                s.connRefused -> if (connSend.available > 0) connMovedAt else movedAtCreditEnd

                else -> return s.movedAt
            }
        return if (s.movedAt > others) s.movedAt else others // no maxOf: it boxes a value class, here once per packet
    }

    /** Before [s] stops waiting for its turn or for room: what moved while it waited stays counted. */
    private fun keepMoved(s: SendStream) {
        s.movedAt = movedAt(s)
    }

    /** The highest offset received on [id]'s receiving half (RFC 9000 section 4.5), or -1 when it has none (or is gone). */
    fun highestReceived(id: Long): Long = streams[id]?.recv?.highest ?: -1

    /** From now on, bytes released from [id]'s send buffer raise its StreamWritable ([noteSendReleased]). */
    fun watchSend(id: Long) {
        streams[id]?.watchSend = true
    }

    /**
     * The bytes of [id]'s sending half released from the send buffer so far (acknowledged, or dropped by a reset), or -1 for
     * a stream without one; the next release raises an event again.
     */
    fun sendReleased(id: Long): Long {
        val e = streams[id] ?: return -1
        e.sendNoted = false
        val s = e.send ?: return -1
        return s.enqueuedTotal - s.buffered
    }

    /** Bytes of [id]'s send buffer were released: a watched stream gets one StreamWritable until the runtime reads the count. */
    private fun noteSendReleased(id: Long) {
        val e = streams[id] ?: return
        if (e.watchSend && !e.sendNoted) {
            e.sendNoted = true
            events += e.writable
        }
    }

    /**
     * Everything of our half of [id] went out at least once, its FIN included ("Data Sent" or "Data Recvd", RFC 9000 section
     * 3.1): from here on only acknowledgements and retransmissions are left of it. Also true for a stream that is gone.
     */
    fun sentAll(id: Long): Boolean {
        val s = (streams[id] ?: return true).send ?: return true
        return s.state == SendState.DataSent || s.state == SendState.DataRecvd
    }

    /**
     * Everything of our half of [id] and its FIN are in the send buffer, or went out already: what is left of it needs no
     * writer and no credit (a write takes no more than the peer's, [writeRoom]), only its turn and the peer's
     * acknowledgements. Also true for a stream that is gone.
     */
    fun finHandedOver(id: Long): Boolean = streams[id]?.send?.finQueued ?: true

    /** The peer acknowledged all of our half of [id], its FIN included ("Data Recvd"). Also true for a stream that is gone. */
    fun sendAcknowledged(id: Long): Boolean = streams[id]?.send?.let { it.state == SendState.DataRecvd } ?: true

    /** The receiving part of [id] holds or held every byte up to the FIN ("Data Recvd" or "Data Read", RFC 9000 section 3.2). */
    fun receivedAll(id: Long): Boolean = streams[id]?.recv?.state.let { it == RecvState.DataRecvd || it == RecvState.DataRead }

    /** After an accepted 0-RTT: streams we opened take the server's new initial limits (they only grow). */
    fun raiseLocalSendLimits(
        bidiRemote: Long,
        uni: Long,
    ) {
        for ((id, limit) in sendLimit) {
            if (!StreamIds.isLocal(id, role)) continue
            if (limit.onMaxUpdate(
                    if (StreamIds.isBidi(id)) bidiRemote else uni,
                ) > 0
            ) {
                streams[id]?.send?.let {
                    if (it.hasPending) scheduler.reschedule(it)
                    wakeCreditRefused(it) // a writer the old credit held back
                }
            }
        }
    }

    /**
     * How many times a rejected 0-RTT dropped our streams ([resetForRejectedZeroRtt]; at most once per connection). A
     * runtime wrapper made under an older count names a dropped stream, whatever stream its ID names now: the IDs restart.
     */
    var zeroRttResets: Int = 0
        private set

    /**
     * Client, after a rejected 0-RTT (RFC 9001 section 4.6.2: the client "MUST reset the state of all streams"): every stream we
     * opened is dropped without a frame (the server never saw it), with its buffered data, its pending control frames and
     * events; stream IDs start again at 0, the stream counts and the connection's send credit start again from the server's
     * new transport parameters (RFC 9000 section 7.4.1), as ngtcp2's `conn_discard_early_data_state`. Returns how many
     * streams were dropped.
     */
    fun resetForRejectedZeroRtt(
        maxData: Long,
        maxStreamsBidi: Long,
        maxStreamsUni: Long,
    ): Int {
        var dropped = 0
        val it = streams.values.iterator()
        while (it.hasNext()) {
            val e = it.next()
            if (!StreamIds.isLocal(e.id, role)) continue
            e.send?.let { s ->
                sendBufferedBytes -= dropUnsent(s) { s.reset() }
                scheduler.remove(s)
                leaveGroup(s)
                s.connBlocked = false
            }
            e.recv?.discardBuffered()
            sendLimit.remove(e.id)
            early -= e.id
            resetsUnacked?.remove(e.id)
            it.remove()
            dropped++
        }
        connBlocked.clear()
        // a RESET_STREAM of a dropped stream is dropped with it (below), and nothing of it is reported finished any more
        resetsUnacked?.removeAll { StreamIds.isLocal(it, role) }
        resetAtSuperseded?.removeAll { StreamIds.isLocal(it, role) }
        retiredFinal?.removeIf { StreamIds.isLocal(it, role) } // our stream IDs are used again
        finishedAwaitingResetAck?.removeAll { StreamIds.isLocal(it, role) }
        retiredAwaitingAck?.removeAll { StreamIds.isLocal(it, role) }
        dropEmptyResetSets()
        bufferRefused?.removeAll { (!streams.containsKey(it.id)).also { gone -> if (gone) it.bufferRefused = false } }
        connRefused?.removeAll { (!streams.containsKey(it.id)).also { gone -> if (gone) it.connRefused = false } }
        dropEmptyRefusedSets()
        connUnsent = streams.values.sumOf { e -> e.send?.let { unsentOf(it) } ?: 0L }
        for (i in control.indices.reversed()) {
            val c = control[i]
            // stream frames of the dropped streams, and blocked reports whose limits no longer hold
            val stale =
                when (c.kind) {
                    ControlKind.DataBlocked, ControlKind.StreamsBlockedBidi, ControlKind.StreamsBlockedUni -> true
                    ControlKind.MaxData, ControlKind.MaxStreamsBidi, ControlKind.MaxStreamsUni -> false
                    else -> StreamIds.isLocal(c.id, role)
                }
            if (stale) releaseControlFrame(control.removeAt(i))
        }
        events.removeAll { ev ->
            val id =
                when (ev) {
                    is ConnectionEvent.StreamReadable -> ev.id
                    is ConnectionEvent.StreamWritable -> ev.id
                    is ConnectionEvent.StreamReset -> ev.id
                    is ConnectionEvent.StopSendingReceived -> ev.id
                    is ConnectionEvent.StreamFinished -> ev.id
                    is ConnectionEvent.StreamFinalSize -> ev.id
                    else -> return@removeAll false
                }
            StreamIds.isLocal(id, role)
        }
        nextIndex[0] = 0
        nextIndex[1] = 0
        openBlocked[0] = false
        openBlocked[1] = false
        limits.resetLocalOpened()
        limits.resetPeerMaxStreams(true, maxStreamsBidi)
        limits.resetPeerMaxStreams(false, maxStreamsUni)
        connSend.restart(maxData)
        zeroRttResets++
        return dropped
    }

    /** Receive window of stream [id] and of the connection (test hooks: auto-tuning). */
    internal fun recvWindowForTest(id: Long): Long = streams[id]?.recv?.flow?.window ?: -1

    internal val connWindowForTest: Long get() = connFlow.window

    /** Probe: the bytes credited back to the connection's window so far ([connReceivedForTest]: what the peer was charged). */
    internal val connCreditedForTest: Long get() = connFlow.consumedForTest

    /** Test hook: the reassembly buffer bytes allocated across the receiving halves of every stream. */
    internal fun receiveCapacityForTest(): Long = streams.values.sumOf { (it.recv?.capacityForTest ?: 0).toLong() }

    /** Bytes the send rings of all live streams hold allocated (threat-model 3.2). */
    internal fun sendCapacityForTest(): Long = streams.values.sumOf { (it.send?.capacityForTest ?: 0).toLong() }

    /** Sets the floor of the connection's receive window ([RecvFlowController.setFloor]); a MAX_DATA goes out when it grew. */
    fun setConnectionWindowFloor(bytes: Long) {
        if (connFlow.setFloor(bytes)) grant(ControlKind.MaxData, 0, connFlow.limit)
    }

    /** The connection-level limit we advertised (our last MAX_DATA). */
    val connectionLimit: Long get() = connFlow.limit

    fun takeControlFrame(): ControlFrame? = control.removeFirstOrNull()

    fun pushBackControlFrame(c: ControlFrame) {
        control.addFirst(c)
    }

    /** The builder wrote [c]; the object is reused. */
    fun releaseControlFrame(c: ControlFrame) {
        controlPool += c
    }

    fun hasControlFrames(): Boolean = control.isNotEmpty()

    fun hasStreamData(): Boolean = scheduler.next() != null

    /** Stream data or a FIN waits to be sent again after a loss. */
    fun hasRetransmitData(): Boolean = scheduler.nextRetransmit() != null

    /**
     * Fuzzing probe (stateful connection fuzzer): the first broken flow-control or stream-state invariant, or null. Data
     * received on the connection and on each stream stays within what we advertised, data we sent within what the peer
     * allowed, a final size bounds what was received, every byte a stream received was charged to the connection, and the peer
     * opened no more streams than we granted.
     */
    internal fun invariantViolationForTest(): String? {
        if (finishedBeforeFinalSize > 0) return "$finishedBeforeFinalSize streams finished before the final size of a half was reported"
        if (connReceived > connFlow.limit) return "connection received $connReceived beyond the advertised ${connFlow.limit}"
        // the memory bound (RFC 9000 section 4.1): what is unread and what the peer may still send stay within the largest window
        if (connFlow.limit - connFlow.consumedForTest > config.maxConnectionWindow) {
            return "the peer may have ${connFlow.limit - connFlow.consumedForTest} bytes unread, above ${config.maxConnectionWindow}"
        }
        var streamsReceived = 0L
        for (e in streams.values) streamsReceived += e.recv?.highest ?: 0L
        if (streamsReceived > connReceived) return "streams received $streamsReceived, the connection was charged $connReceived"
        // conservation of the connection's credit (RFC 9000 section 4.1): no byte is credited back that the peer was not
        // charged, and none twice; both totals count from the start of the connection, so retired streams stay in them
        if (connFlow.consumedForTest > connReceived) {
            return "connection credited ${connFlow.consumedForTest} bytes back, the peer was charged $connReceived"
        }
        for ((id, e) in streams) {
            val r = e.recv ?: continue
            if (r.connCredited > r.highest) return "stream $id credited ${r.connCredited} bytes back of ${r.highest} received"
        }
        if (connSend.used > connSend.maxLimit) return "connection sent ${connSend.used} beyond the peer's ${connSend.maxLimit}"
        // each stream may hold one range beyond the gap limit: the readable one at its read offset
        if (budget.used < 0 || budget.used > budget.max + streams.size) return "reassembly ranges ${budget.used} outside 0..${budget.max}"
        // the allocation of the reassembly buffers: counted exactly, and within the budget plus twice what each stream still holds
        var allocated = 0L
        var allowed = budget.maxBytes
        for (e in streams.values) {
            val r = e.recv ?: continue
            allocated += r.capacityForTest
            allowed += 2L * maxOf(r.bufferedSpanForTest, Reassembler.MIN_WINDOW).toLong()
        }
        if (allocated != budget.bytes) return "reassembly buffers hold $allocated bytes, counted ${budget.bytes}"
        if (allocated > allowed) return "reassembly buffers hold $allocated bytes, above $allowed"
        if (sendBufferedBytes < 0) return "negative send buffer $sendBufferedBytes"
        // the allocation of the send rings: counted exactly, and within the budget plus the bound of what each stream still holds
        val rings = sendCapacityForTest()
        val most = ringBudget.maxBytes + streams.values.sumOf { e -> e.send?.let { SendStream.ringBound(it.buffered) } ?: 0L }
        if (rings != ringBudget.bytes) return "send rings hold $rings bytes, counted ${ringBudget.bytes}"
        if (rings > most) return "send rings hold $rings bytes, above $most"
        val unsent = streams.values.sumOf { e -> e.send?.let { unsentOf(it) } ?: 0L }
        if (unsent != connUnsent) return "streams hold $unsent bytes unsent, counted $connUnsent"
        if (connSend.used + connUnsent > connSend.maxLimit) {
            return "${connSend.used} bytes sent and $connUnsent unsent beyond the peer's MAX_DATA ${connSend.maxLimit}"
        }
        for ((id, e) in streams) {
            val w = e.send?.written ?: continue
            val l = sendLimit[id]?.maxLimit ?: continue
            if (w > l) return "stream $id holds $w bytes beyond the peer's MAX_STREAM_DATA $l"
        }
        for ((id, e) in streams) {
            e.recv?.let { r ->
                if (r.highest > r.flow.limit) return "stream $id received ${r.highest} beyond the advertised ${r.flow.limit}"
                if (r.finalSize >= 0 &&
                    r.highest > r.finalSize
                ) {
                    return "stream $id received ${r.highest} beyond its final size ${r.finalSize}"
                }
            }
            e.send?.let { snd ->
                val limit = sendLimit[id]
                if (limit != null &&
                    snd.sentEnd > limit.maxLimit
                ) {
                    return "stream $id sent ${snd.sentEnd} beyond the peer's ${limit.maxLimit}"
                }
                // RESET_STREAM_AT drops what follows the reliable size, sent or not
                if (snd.sentEnd > snd.written && snd.reliableSize < 0) {
                    return "stream $id sent ${snd.sentEnd} beyond what was written (${snd.written})"
                }
                // a reported final size never changes (RFC 9000 section 4.5): a later reset carries it, and no byte follows it
                val reported = snd.reportedFinalSize
                if (reported >= 0) {
                    val reset = snd.state == SendState.ResetSent || snd.state == SendState.ResetRecvd || snd.state == SendState.ResetAt
                    val now = if (reset) snd.finalSizeForReset else snd.written
                    if (now != reported || snd.sentEnd > reported) return "stream $id reported final size $reported, now $now"
                }
            }
        }
        for (bidi in booleanArrayOf(true, false)) {
            val opened = limits.peerStreamsOpened(bidi)
            val granted = limits.peerMaxStreamsGranted(bidi)
            if (opened > granted) return "peer opened $opened ${if (bidi) "bidi" else "uni"} streams, granted $granted"
        }
        return null
    }

    /** The number of [bidi] or unidirectional streams the peer may open, as our last MAX_STREAMS (or transport parameter) said. */
    internal fun peerMaxStreamsGranted(bidi: Boolean): Long = limits.peerMaxStreamsGranted(bidi)

    /** The ID of the first bidirectional stream of the peer's beyond every one it opened so far (RFC 9000 section 2.1). */
    internal fun firstUnseenPeerBidi(): Long = limits.peerStreamsOpened(bidi = true) * 4 + if (role == TlsRole.Client) 1 else 0

    /** The number of [bidi] or unidirectional streams we may open in total, as the peer's last MAX_STREAMS (or transport parameter) said. */
    internal fun localMaxStreamsAllowed(bidi: Boolean): Long = limits.peerMaxStreams(bidi)

    /** How many more [bidi] or unidirectional streams we may open now, without waiting for the peer's MAX_STREAMS. */
    internal fun localStreamsOpenable(bidi: Boolean): Long = limits.peerMaxStreams(bidi) - limits.localOpened(bidi)

    /** Test hook: how far stream [id] has sent new data, -1 for no such sending half. */
    internal fun sentEndForTest(id: Long): Long = streams[id]?.send?.sentEnd ?: -1

    /** Test hook: the acknowledged (released) prefix of stream [id], -1 for no such sending half. */
    internal fun releasedForTest(id: Long): Long = streams[id]?.send?.releasedUpTo ?: -1

    /** The state of [id]'s sending half, or null (a test hook). */
    internal fun sendStateForTest(id: Long): String? = streams[id]?.send?.state?.name

    /** Fuzzing probe: (streams, queued control frames, pending events) held by this manager. */
    internal fun sizesForTest(): IntArray =
        intArrayOf(streams.size, control.size, events.size, sendLimit.size, early.size, (held?.size ?: 0) + (heldIds?.size ?: 0))

    /**
     * Client: events held back until the server answers our 0-RTT, facts about a stream that stand only if the server took
     * the 0-RTT that carried them. [settleHeldUntilAnswer] reports them at an acceptance and drops them at a rejection or at
     * the end of the connection. Every hold puts its events here rather than in a list of its own, so the 0-RTT invariant
     * ([heldUntilZeroRttAnswerForTest]) covers it: the final sizes of our streams and their StreamFinished
     * ([zeroRttPending]).
     */
    internal val heldUntilAnswer: MutableList<ConnectionEvent>
        get() = held ?: ArrayList<ConnectionEvent>().also { held = it }

    /** [heldUntilAnswer], once something was held. */
    private var held: ArrayList<ConnectionEvent>? = null

    /** Stream [id] has an event held for the server's answer to our 0-RTT ([heldUntilAnswer]). */
    fun heldForAnswer(id: Long): Boolean = heldIds?.contains(id) == true

    /** Holds [e], about stream [id], for the server's answer to our 0-RTT. */
    private fun hold(
        e: ConnectionEvent,
        id: Long,
    ) {
        heldUntilAnswer += e
        (heldIds ?: HashSet<Long>().also { heldIds = it }) += id
    }

    /**
     * The server answered our 0-RTT ([accepted]), or the connection ended or failed before the answer stood (false): what
     * was held is reported in order or dropped, and nothing is held any more. Called once per outcome.
     *
     * At an acceptance, a stream that retired before the answer with its reset still unacknowledged is offered again by
     * [takeRetiredAwaitingAck], after its held size: the runtime skipped it at its retirement to keep the wrapper for the
     * answer, and lets the wrapper go now that the size stood, instead of at the acknowledgment, which a peer may never send
     * (only the completion of its `done` waits for that). The RESET_STREAM needs nothing of the wrapper: a lost one goes
     * again with the code and final size it carries (RFC 9000 section 13.3). A rejection drops those streams with the rest
     * ([resetForRejectedZeroRtt]), and the end of the connection ends every wrapper.
     */
    fun settleHeldUntilAnswer(accepted: Boolean) {
        zeroRttPending = false
        val ids = heldIds
        heldIds = null
        if (accepted && ids != null) {
            finishedAwaitingResetAck?.let { waiting ->
                val offered = retiredAwaitingAck ?: ArrayList<Long>().also { retiredAwaitingAck = it }
                // the ones not taken since their retirement are offered already: offered once, in one pass over each set
                val already = if (offered.isEmpty()) emptySet() else offered.toHashSet()
                for (id in ids) {
                    if (id in waiting && id !in already) offered += id
                }
            }
        }
        val h = held ?: return
        held = null
        if (accepted) events += h
    }

    /**
     * Fuzzing probe (0-RTT): events still held for the server's answer, and the streams they name; 0 once it is known or the
     * connection ended.
     */
    internal fun heldUntilZeroRttAnswerForTest(): Int = (held?.size ?: 0) + (heldIds?.size ?: 0)

    /**
     * Fuzzing probe (0-RTT), while the client still runs on the remembered transport parameters: no limit it uses, and
     * nothing it sent, exceeds them (RFC 9000 section 7.4.1: "a client MUST only use remembered transport parameters;
     * importantly, it MUST NOT use updated values that it learns from the server's updated transport parameters"), or the
     * violation.
     */
    internal fun rememberedLimitViolationForTest(
        maxData: Long,
        bidiRemote: Long,
        uni: Long,
        maxStreamsBidi: Long,
        maxStreamsUni: Long,
    ): String? {
        if (connSend.maxLimit > maxData || connSend.used > maxData) {
            return "connection limit ${connSend.maxLimit} (used ${connSend.used}) above the remembered $maxData"
        }
        for ((id, limit) in sendLimit) {
            if (!StreamIds.isLocal(id, role)) continue
            val cap = if (StreamIds.isBidi(id)) bidiRemote else uni
            val sent = streams[id]?.send?.sentEnd ?: 0L
            if (limit.maxLimit > cap || sent > cap) return "stream $id limit ${limit.maxLimit} (sent $sent) above the remembered $cap"
        }
        if (nextIndex[0] > maxStreamsBidi || nextIndex[1] > maxStreamsUni) {
            return "opened ${nextIndex[0]} bidi / ${nextIndex[1]} uni streams, remembered $maxStreamsBidi / $maxStreamsUni"
        }
        return null
    }

    /** Fuzzing probe: the IDs of every stream in the map. */
    internal fun streamIdsForTest(): List<Long> = streams.keys.toList()

    /**
     * Fuzzing probe (0-RTT), right after [resetForRejectedZeroRtt] and before the application opened a stream again: what of
     * the dropped streams is still held anywhere in this manager (a stream, its send limit, a queued frame or event, credit
     * on the connection, buffered bytes, a scheduler or blocked-list entry), or null.
     */
    internal fun zeroRttResidueForTest(): String? {
        streams.keys.firstOrNull { StreamIds.isLocal(it, role) }?.let { return "stream $it of ours outlived the rejected 0-RTT" }
        sendLimit.keys.firstOrNull { StreamIds.isLocal(it, role) }?.let { return "send limit of dropped stream $it" }
        early.firstOrNull { StreamIds.isLocal(it, role) }?.let { return "dropped stream $it still marked early" }
        for (c in control) {
            val connectionLevel =
                c.kind == ControlKind.MaxData || c.kind == ControlKind.MaxStreamsBidi || c.kind == ControlKind.MaxStreamsUni
            if (!connectionLevel && (StreamIds.isLocal(c.id, role) || c.kind == ControlKind.DataBlocked)) {
                return "queued ${c.kind} for dropped stream ${c.id}"
            }
        }
        for (e in events) {
            val id =
                io.kuicksilver.quic.core
                    .streamEventIdForTest(e) ?: continue
            if (StreamIds.isLocal(id, role)) return "queued ${e::class.simpleName} for dropped stream $id"
        }
        if (connSend.used != 0L) return "${connSend.used} bytes of connection credit still charged to the dropped streams"
        if (sendBufferedBytes != 0L) return "$sendBufferedBytes bytes of the dropped streams still buffered"
        if (connBlocked.isNotEmpty() || !bufferRefused.isNullOrEmpty() || !connRefused.isNullOrEmpty()) {
            return "a dropped stream is still on a blocked list"
        }
        scheduler.next()?.let { return "the scheduler still holds dropped stream ${it.id}" }
        val awaitingAck = resetsUnacked.orEmpty() + finishedAwaitingResetAck.orEmpty() + retiredAwaitingAck.orEmpty()
        awaitingAck.firstOrNull { StreamIds.isLocal(it, role) }?.let {
            return "dropped stream $it still waits for its reset's acknowledgment"
        }
        if (held != null || heldIds != null) return "events still held for the answer to the rejected 0-RTT"
        return null
    }

    /**
     * Fuzzing probe: the connection's send credit is at least what the streams in the map consumed (each its highest offset
     * sent; streams that left the map consumed theirs too), or the violation.
     */
    internal fun sendCreditViolationForTest(): String? {
        var sum = 0L
        for (e in streams.values) sum += e.send?.sentEnd ?: 0L
        return if (sum > connSend.used) "streams sent $sum, the connection was charged ${connSend.used}" else null
    }

    /** Range comparisons made by the send half of stream [id] (complexity tests). */
    internal fun sendRangeStepsForTest(id: Long): Long = streams[id]?.send?.rangeStepsForTest ?: -1

    /** How often a stream was handed to the scheduler, for the complexity tests. */
    internal val schedulerTouchesForTest: Long get() = scheduler.addsForTest

    /**
     * Peer bidirectional streams keep their MAX_STREAMS credit after they finished, until [releasePeerCredit] (see
     * [holdPeerBidiCredit]). Off unless the application asks; as msquic's `QUIC_STREAM_OPEN_FLAG_DELAY_ID_FC_UPDATES` and
     * quic-go's `RequireStreamCreditRelease`.
     */
    private var holdPeerBidi = false

    /**
     * Peer bidirectional streams whose credit is held: live ones and finished ones not yet released (never more than we
     * granted). Made by [holdPeerBidiCredit]: a connection that never holds credit has neither set.
     */
    private var creditHeld: HashSet<Long>? = null

    /** [creditHeld] streams that finished: their credit returns when they are released. Made by the first one. */
    private var creditDue: HashSet<Long>? = null

    /** [id]'s credit is held from now on. */
    private fun holdCredit(id: Long) {
        (creditHeld ?: HashSet<Long>().also { creditHeld = it }) += id
    }

    /** Held stream [id] finished: its credit returns at its release, unless that came first ([returnCredit] then). */
    private fun creditDueOrReturn(id: Long) {
        if (creditHeld?.contains(id) == true) {
            (creditDue ?: HashSet<Long>().also { creditDue = it }) += id
            return
        }
        returnCredit(id)
    }

    /**
     * From now on, a bidirectional stream the peer opens counts toward the limit we grant it (MAX_STREAMS, RFC 9000 section
     * 4.6) until [releasePeerCredit], also once both its halves are done: HTTP/3 releases a request stream when its handler
     * ended, so a peer that resets its requests at once cannot run more handlers than it may open streams (Rapid Reset,
     * CVE-2023-44487). Streams the peer opened before and that are still counted are held too.
     */
    fun holdPeerBidiCredit() {
        if (holdPeerBidi) return
        holdPeerBidi = true
        for (e in streams.values) if (!StreamIds.isLocal(e.id, role) && StreamIds.isBidi(e.id) && !e.countedClosed) holdCredit(e.id)
    }

    /** The application is done with peer stream [id]: once the stream finished (now or later) its credit returns. Idempotent. */
    fun releasePeerCredit(id: Long) {
        if (creditHeld?.remove(id) != true) return
        if (creditDue?.remove(id) == true) returnCredit(id)
    }

    /** Streams whose credit is held now, and how many of those already finished (test and fuzzing probe). */
    internal fun heldCreditForTest(): IntArray = intArrayOf(creditHeld?.size ?: 0, creditDue?.size ?: 0)

    private fun newEntry(id: Long): Entry {
        val local = StreamIds.isLocal(id, role)
        val bidi = StreamIds.isBidi(id)
        val e = Entry(id)
        if (holdPeerBidi && !local && bidi) holdCredit(id)
        if (local ||
            bidi
        ) {
            e.send =
                SendStream(id, StreamPriority.Default, ringBudget).also { s ->
                    sendLimit[id] =
                        SendFlowController(
                            if (!bidi) {
                                peerUni
                            } else if (local) {
                                peerBidiRemote
                            } else {
                                peerBidiLocal
                            },
                        )
                }
        }
        if (!local ||
            bidi
        ) {
            e.recv =
                RecvStream(
                    id,
                    Reassembler(config.limits.reassemblyRangesPerStream, budget),
                    RecvFlowController(config.initialStreamWindow, config.maxStreamWindow),
                )
        }
        streams[id] = e
        return e
    }

    private val sendLimit = HashMap<Long, SendFlowController>()

    /** An [open] of that type ([0] bidi, [1] uni) was refused at the peer's limit; MAX_STREAMS then raises StreamsAvailable. */
    private val openBlocked = BooleanArray(2)

    /** STREAMS_BLOCKED reports [open] queued so far: a caller that sees it grow has a frame to send (RFC 9000 section 4.6). */
    var blockedOpenReports = 0L
        private set

    fun open(
        bidi: Boolean,
        priority: StreamPriority,
    ): Long {
        if (!limits.canOpenLocal(bidi)) {
            openBlocked[if (bidi) 0 else 1] = true
            limits.takeStreamsBlocked(bidi).let {
                if (it >=
                    0
                ) {
                    queueControl(if (bidi) ControlKind.StreamsBlockedBidi else ControlKind.StreamsBlockedUni, 0, it)
                    blockedOpenReports++
                }
            }
            return -1
        }
        val i = if (bidi) 0 else 1
        val id = StreamIds.of(role, bidi, nextIndex[i])
        nextIndex[i]++
        limits.onLocalOpened(bidi)
        newEntry(id).send!!.priority = priority
        return id
    }

    /**
     * The entry a frame for [id] refers to, opening peer streams on the way (RFC 9000 section 3.2). Null when the stream
     * was already closed and retired: frames for closed streams are ignored (section 3; a spurious retransmit must not
     * fail the connection). A locally initiated stream the application never opened is STREAM_STATE_ERROR.
     */
    private fun peerStream(
        id: Long,
        frameType: Long,
        receiving: Boolean,
    ): Entry? {
        val bidi = StreamIds.isBidi(id)
        val local = StreamIds.isLocal(id, role)
        // the missing half of a unidirectional stream, live, retired or not yet opened (RFC 9000 sections 19.4, 19.5, 19.8, 19.10,
        // 19.13): STREAM, RESET_STREAM and STREAM_DATA_BLOCKED on our send-only stream, MAX_STREAM_DATA and STOP_SENDING on our
        // receive-only one
        if (!bidi && receiving == local) {
            throw QuicWireException(
                TransportError.STREAM_STATE_ERROR,
                frameType,
                "frame 0x${frameType.toString(16)} on our ${if (local) "send" else "receive"}-only stream $id",
            )
        }
        streams[id]?.let { return it }
        val i = if (bidi) 0 else 1
        if (local) {
            if (StreamIds.index(id) < nextIndex[i]) return null
            throw QuicWireException(TransportError.STREAM_STATE_ERROR, frameType, "stream $id was not opened by us")
        }
        if (StreamIds.index(id) < nextPeerIndex[i]) return null
        limits.onPeerStream(id)
        // opening a stream opens every lower-numbered stream of the same kind (RFC 9000 section 3.2)
        var index = nextPeerIndex[i]
        while (index <=
            StreamIds.index(id)
        ) {
            val sid =
                StreamIds.of(
                    if (role ==
                        TlsRole.Client
                    ) {
                        TlsRole.Server
                    } else {
                        TlsRole.Client
                    },
                    bidi,
                    index,
                )
            ; if (!streams.containsKey(sid)) {
                newEntry(sid)
                events += ConnectionEvent.StreamOpened(sid)
            }
            index++
        }
        nextPeerIndex[i] = index
        return streams[id]!!
    }

    private val nextPeerIndex = longArrayOf(0, 0)

    /** True when the frame brought new bytes or the end of the stream. */
    fun onStream(
        id: Long,
        offset: Long,
        data: PacketBuffer,
        off: Int,
        len: Int,
        fin: Boolean,
    ): Boolean {
        val e = peerStream(id, 0x08, receiving = true) ?: return retiredData(id, offset + len, fin).let { false }
        val r = e.recv ?: throw QuicWireException(TransportError.STREAM_STATE_ERROR, 0x08, "STREAM frame on our send-only stream $id")
        val before = r.readable
        val wasWhole = r.state == RecvState.DataRecvd
        val finalBefore = r.finalSize
        val highestBefore = r.highest
        connReceived += r.onData(offset, data, off, len, fin, connFlow, connReceived) // checks both windows before it changes anything
        reportReceivedFinal(id, r, finalBefore)
        if (r.stopped) {
            creditConnection(r.abandon())
            // nothing to read, but the runtime learns the highest offset received (receivedOffset)
            if (r.highest > highestBefore) events += e.readable
            if (r.finished) maybeClose(id)
        } // nothing will read a stopped stream: its bytes go straight back to the connection window, and the FIN retires it
        // also when a FIN alone completes a stream whose bytes are not all read: the runtime learns the stream is whole; and
        // when data arrived beyond a gap: nothing more to read, but the highest offset received grew (receivedOffset)
        else if (r.readable > before ||
            (fin && r.readable == 0) ||
            (!wasWhole && r.state == RecvState.DataRecvd) ||
            r.highest > highestBefore
        ) {
            events += e.readable
        }
        creditPastUnread()
        return r.lastFrameNew
    }

    fun onResetStream(
        id: Long,
        code: Long,
        finalSize: Long,
    ) {
        val e =
            peerStream(id, 0x04, receiving = true) ?: return retiredReset(id, finalSize, 0x04)
        val r =
            e.recv ?: throw QuicWireException(TransportError.STREAM_STATE_ERROR, 0x04, "RESET_STREAM on our send-only stream $id")
        val was = r.state
        val finalBefore = r.finalSize
        connReceived += r.onReset(code, finalSize, connFlow, connReceived)
        reportReceivedFinal(id, r, finalBefore)
        creditConnection(r.abandon())
        // once, on the move to Reset Recvd: a repeat (a retransmission) or a reset after all data was read changes nothing to report
        if (was != RecvState.ResetRecvd && r.state == RecvState.ResetRecvd) events += ConnectionEvent.StreamReset(id, code)
        if (r.stopped) maybeClose(id) // a stopped half has no reader to surface the reset to
    }

    /** RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset section 4); the decoder checked reliable size <= final size. */
    fun onResetStreamAt(
        id: Long,
        code: Long,
        finalSize: Long,
        reliableSize: Long,
    ) {
        val e = peerStream(id, 0x24, receiving = true) ?: return retiredReset(id, finalSize, 0x24)
        val r =
            e.recv ?: throw QuicWireException(TransportError.STREAM_STATE_ERROR, 0x24, "RESET_STREAM_AT on our send-only stream $id")
        val finalBefore = r.finalSize
        connReceived += r.onResetAt(code, finalSize, reliableSize, connFlow, connReceived)
        reportReceivedFinal(id, r, finalBefore)
        if (r.takeResetAtReached()) {
            resetAtSurfaced(e, r)
        } else {
            creditPastUnread() // the final size is charged now, the bytes up to the reliable size are still to be read
            if (r.readable > 0) events += e.readable
        }
    }

    /**
     * The final sizes of the streams retired most recently ([RetiredFinalSizes]); made by the first retirement of a stream
     * with a receiving half.
     */
    private var retiredFinal: RetiredFinalSizes? = null

    /** Probe: how many retired streams' final sizes are kept. */
    internal val retiredFinalSizesForTest: Int get() = retiredFinal?.size ?: 0

    /**
     * A STREAM frame ending at [end] for the retired stream [id]: within the final size it retired with it is a late
     * retransmission and ignored; beyond it, or with a FIN elsewhere, it is FINAL_SIZE_ERROR "even after a stream is
     * closed" (RFC 9000 section 4.5). A stream retired too long ago to be remembered is ignored.
     */
    private fun retiredData(
        id: Long,
        end: Long,
        fin: Boolean,
    ) {
        val final = retiredFinal?.finalSizeOf(id) ?: return
        if (final >= 0 && (end > final || (fin && end != final))) {
            throw QuicWireException(
                TransportError.FINAL_SIZE_ERROR,
                0x08,
                "closed stream $id: data beyond its final size $final, or the size changed",
            )
        }
    }

    /** A RESET_STREAM or RESET_STREAM_AT ([frameType]) for the retired stream [id]: its final size cannot change (section 4.5). */
    private fun retiredReset(
        id: Long,
        finalSize: Long,
        frameType: Long,
    ) {
        val final = retiredFinal?.finalSizeOf(id) ?: return
        if (final >= 0 && finalSize != final) {
            throw QuicWireException(
                TransportError.FINAL_SIZE_ERROR,
                frameType,
                "closed stream $id: reset final size $finalSize, it was $final",
            )
        }
    }

    /** The reliable bytes of a RESET_STREAM_AT were read (or none were left): the reset reaches the application now. */
    private fun resetAtSurfaced(
        e: Entry,
        r: RecvStream,
    ) {
        creditConnection(r.abandon())
        events += ConnectionEvent.StreamReset(e.id, r.resetCode, afterData = true)
        if (r.stopped) maybeClose(e.id)
    }

    fun onStopSending(
        id: Long,
        code: Long,
    ) {
        val e =
            peerStream(id, 0x05, receiving = false) ?: return
        val s =
            e.send ?: throw QuicWireException(TransportError.STREAM_STATE_ERROR, 0x05, "STOP_SENDING on our receive-only stream $id")
        if (s.state == SendState.ResetSent || s.state == SendState.DataRecvd) return
        val finalSize = s.finalSizeForReset
        val resetCode = codeAfterResetAt(s, code)
        supersedeResetAt(id, s)
        abandonSend(id, s)
        queueControl(ControlKind.ResetStream, id, resetCode, finalSize)
        // the stop before the final size it fixes: whoever follows the events ends the stream's output with the peer's code
        // first, so an observer woken by the size never finds the output still open and no cause to tell (the runtime's
        // sentFinalSize woke WebTransport's stream pump, which then read the output's cause from another thread)
        events += ConnectionEvent.StopSendingReceived(id, code)
        reportSentFinal(s, finalSize)
        resetUnacked(id)
        maybeClose(id)
    }

    /** By how much the frame raised the limit: 0 also for a stream that is gone. */
    fun onMaxStreamData(
        id: Long,
        max: Long,
    ): Long {
        val e =
            peerStream(id, 0x11, receiving = false) ?: return 0
        val s =
            e.send ?: throw QuicWireException(TransportError.STREAM_STATE_ERROR, 0x11, "MAX_STREAM_DATA on our receive-only stream $id")
        val grew = sendLimit[id]!!.onMaxUpdate(max)
        if (grew == 0L) return 0 // like MAX_DATA: a frame that raises nothing costs no work
        if (s.hasPending) scheduler.add(s)
        if (s.sentEnd < s.written) events += e.writable // data was waiting for this credit
        wakeCreditRefused(s) // a writer was refused for it
        return grew
    }

    /** Connection-level credit for bytes the application consumed or will never read. */
    private fun creditConnection(bytes: Long) {
        if (bytes >
            0
        ) {
            connFlow.onConsumed(bytes, now, smoothedRtt).let { if (it >= 0) grant(ControlKind.MaxData, 0, it) }
            creditPastUnread()
        }
    }

    /**
     * On a client, data the application leaves unread must not hold the credit the connection's other streams need: the
     * connection's limit moves past it, up to `maxConnectionWindow` unread in all ([RecvFlowController.makeRoom]). A server's
     * follows the reading alone: there the peer decides how many requests are open, and what they hold is the server's memory.
     */
    private fun creditPastUnread() {
        if (role != TlsRole.Client) return
        connFlow.makeRoom(connReceived).let { if (it >= 0) grant(ControlKind.MaxData, 0, it) }
    }

    /** Streams that ran out of connection-level credit, rescheduled by the next MAX_DATA that raises it (and only by that). */
    private val connBlocked = ArrayList<SendStream>()

    /** By how much the frame raised the connection's limit. */
    fun onMaxData(max: Long): Long {
        val spent = connSend.available <= 0
        val grew = connSend.onMaxUpdate(max)
        if (grew == 0L) return 0 // RFC 9000 section 21.6: a frame that raises nothing must not cost a pass over the streams
        // the credit a refused writer waited for came, whoever takes it now ([sendMovedAt])
        if (spent) connRefused?.forEach { if (!it.creditRefused) it.movedAt = now }
        // writers refused for the connection's credit may take the new credit
        wakeAll(buffer = false)
        for (i in connBlocked.indices) {
            val s = connBlocked[i]
            s.connBlocked = false
            val e = streams[s.id] ?: continue
            if (e.send !== s) continue
            if (s.hasPending) scheduler.add(s)
            if (s.sentEnd < s.written) events += e.writable
        }
        connBlocked.clear()
        return grew
    }

    private fun blockedOnConnection(s: SendStream) {
        if (s.connBlocked) return
        if (connBlocked.size >= 2 * streams.size + 16) { // drop streams closed while waiting, so the list stays bounded by the live ones
            connBlocked.removeAll { (streams[it.id]?.send !== it).also { gone -> if (gone) it.connBlocked = false } }
        }
        s.connBlocked = true
        connBlocked += s
    }

    fun onMaxStreams(
        bidi: Boolean,
        max: Long,
    ): Boolean {
        val grew = limits.onPeerMaxStreams(bidi, max)
        val i = if (bidi) 0 else 1
        if (grew && openBlocked[i]) {
            openBlocked[i] = false
            events += if (bidi) availableBidi else availableUni
        }
        return grew
    }

    private val availableBidi = ConnectionEvent.StreamsAvailable(true)
    private val availableUni = ConnectionEvent.StreamsAvailable(false)

    /**
     * STREAMS_BLOCKED from the peer: below the limit we granted, our MAX_STREAMS was lost or is still in flight, so it goes out
     * again; at that limit, streams that closed since our last MAX_STREAMS are announced now instead of at the next half
     * window (RFC 9000 section 4.6: the frame tells us the peer "wishes to open a stream but is unable to do so"). Within an RTT of
     * the last answer a report below our limit is answered again only when the limit grew since: whatever limits the peer
     * names, it learns nothing from a second copy.
     */
    fun onStreamsBlocked(
        bidi: Boolean,
        limit: Long,
        now: TimeMark,
        smoothedRtt: Duration,
    ) {
        val granted = limits.peerMaxStreamsGranted(bidi)
        if (granted > limit) {
            val i = if (bidi) 0 else 2
            val last = streamsBlockedAnswer ?: longArrayOf(-1L, 0L, -1L, 0L).also { streamsBlockedAnswer = it }
            if (granted == last[i] && !blockedReportDue(TimeMark(last[i + 1]), now, smoothedRtt)) return
            last[i] = granted
            last[i + 1] = now.nanos
            queueMaxStreams(bidi)
        } else if (granted == limit && limits.onPeerBlockedAtGranted(bidi) >= 0) {
            queueMaxStreams(bidi)
        }
    }

    /**
     * The limit our last answer to a STREAMS_BLOCKED gave and when that was, for bidirectional and then for unidirectional streams;
     * made by the first answer.
     */
    private var streamsBlockedAnswer: LongArray? = null

    /** When the peer's last DATA_BLOCKED arrived. */
    private var dataBlockedSeenAt = TimeMark.NEVER

    /**
     * DATA_BLOCKED from the peer (RFC 9000 sections 4.1 and 19.12). Below the limit we granted, our MAX_DATA was lost or is still in
     * flight: the current one goes out at once rather than after our PTO backoff. A repeat from less than an RTT ago is not
     * answered (the answer to the previous one is still in flight), so a flood buys at most one MAX_DATA per RTT, whatever
     * limits it names. Nor is a repeat a glitch until there are very many (`ControlAllowance`): quiche
     * reports DATA_BLOCKED on every `stream_send` that finds the window short, in almost every packet of a download (interop run
     * 20261015-005204).
     */
    fun onDataBlocked(
        limit: Long,
        now: TimeMark,
        smoothedRtt: Duration,
    ) {
        if (!blockedReportDue(dataBlockedSeenAt, now, smoothedRtt)) return
        dataBlockedSeenAt = now
        if (limit < connFlow.limit) queueOnce(ControlKind.MaxData, 0, connFlow.limit)
    }

    /** STREAM_DATA_BLOCKED from the peer (RFC 9000 sections 4.1 and 19.13), answered like [onDataBlocked] with the stream's MAX_STREAM_DATA. */
    fun onStreamDataBlocked(
        id: Long,
        limit: Long,
        now: TimeMark,
        smoothedRtt: Duration,
    ) {
        val e = peerStream(id, 0x15, receiving = true) ?: return
        val r =
            e.recv ?: throw QuicWireException(TransportError.STREAM_STATE_ERROR, 0x15, "STREAM_DATA_BLOCKED on our send-only stream $id")
        if (!blockedReportDue(r.blockedSeenAt, now, smoothedRtt)) return
        r.blockedSeenAt = now
        // once the final size is known no more credit is needed (RFC 9000 section 13.3)
        if (limit < r.flow.limit && r.finalSize < 0) queueOnce(ControlKind.MaxStreamData, id, r.flow.limit)
    }

    private fun blockedReportDue(
        last: TimeMark,
        now: TimeMark,
        smoothedRtt: Duration,
    ): Boolean = last == TimeMark.NEVER || now - last >= smoothedRtt

    private fun queueMaxStreams(bidi: Boolean) {
        val kind = if (bidi) ControlKind.MaxStreamsBidi else ControlKind.MaxStreamsUni
        for (i in 0 until control.size) {
            if (control[i].kind == kind) {
                control[i].a = limits.peerMaxStreamsGranted(bidi)
                return
            } // one queued frame carries the latest limit
        }
        queueControl(kind, 0, limits.peerMaxStreamsGranted(bidi))
    }

    fun write(
        id: Long,
        data: ByteArray,
        off: Int,
        len: Int,
        fin: Boolean,
    ): Int {
        val s = streams[id]?.send ?: throw IllegalStateException("stream $id is not writable")
        check(s.state != SendState.ResetSent && s.state != SendState.ResetAt) { "stream $id was reset" }
        val accepted = minOf(len.toLong(), writeRoom(id, s)).toInt()
        if (accepted <= 0 && !fin) {
            if (len > 0) refuse(id, s)
            return 0
        }
        s.enqueue(data, off, accepted, fin && accepted == len)
        sendBufferedBytes += accepted
        connUnsent += accepted
        if (s.hasPending) scheduler.add(s)
        if (accepted < len) refuse(id, s)
        return accepted
    }

    /**
     * Bytes written to streams and not yet sent once; with what was sent ([connSend]'s use) they never exceed the peer's
     * MAX_DATA ([writeRoom]). Kept as bytes come and go: [write], a first send in [writeStreamFrame], and what a reset drops
     * ([dropUnsent]).
     */
    private var connUnsent = 0L

    /** Bytes written to streams and never sent, all within the peer's credit: they could leave now. */
    val unsentBytes: Long get() = connUnsent

    /** [s]'s bytes written and never sent. */
    private fun unsentOf(s: SendStream): Long = (s.written - s.sentEnd).coerceAtLeast(0)

    /** Runs [change] on [s] (a reset of it) and takes the unsent bytes it dropped off [connUnsent]. */
    private inline fun <T> dropUnsent(
        s: SendStream,
        change: () -> T,
    ): T {
        val before = unsentOf(s)
        val r = change()
        connUnsent -= before - unsentOf(s)
        return r
    }

    /**
     * What [s] may take now: no byte beyond the peer's credit for the stream (MAX_STREAM_DATA) or the connection (MAX_DATA,
     * counting what other streams hold unsent; RFC 9000 section 4.1), and no more than the shared send buffer has room for,
     * as quinn's `write_limit` and stream `write`. A stream whose peer stops reading it (without STOP_SENDING) thus holds
     * only bytes the peer took or may take, which are sent and acknowledged; it never fills the buffer the other streams
     * share, and the HTTP/3 control and QPACK streams need no room set aside. Its writer waits ([refuse]) instead.
     */
    private fun writeRoom(
        id: Long,
        s: SendStream,
    ): Long {
        val buffer = config.maxSendBuffer - sendBufferedBytes
        val stream = sendLimit[id]?.let { it.maxLimit - s.written } ?: Long.MAX_VALUE
        val conn = connSend.maxLimit - connSend.used - connUnsent
        return minOf(buffer, stream, conn).coerceAtLeast(0)
    }

    /**
     * A write to [s] took fewer bytes than offered: StreamWritable follows once room comes (acknowledgements free the buffer,
     * MAX_STREAM_DATA or MAX_DATA raise the credit, a reset drops unsent bytes). A sender blocked by the peer's limit says so
     * (RFC 9000 section 4.1: it "SHOULD send a STREAM_DATA_BLOCKED or DATA_BLOCKED frame to indicate to the receiver that it
     * has data to write but is blocked by flow control limits"), once all its credit is sent; until then [writeStreamFrame]
     * does it as the last credited byte goes out. The writer waits for what held it back, and only that wakes it: the
     * stream's credit (MAX_STREAM_DATA, no set), the connection's ([connRefused]: MAX_DATA, or a reset dropping unsent
     * bytes), or the buffer's room ([bufferRefused]: acknowledgements and resets). A writer held at its own credit is not
     * woken by every acknowledgement, so hundreds of stalled streams cost nothing per ACK. Constant time.
     */
    private fun refuse(
        id: Long,
        s: SendStream,
    ) {
        val limit = sendLimit[id]
        val stream = limit?.let { it.maxLimit - s.written } ?: Long.MAX_VALUE
        val conn = connSend.maxLimit - connSend.used - connUnsent
        val buffer = config.maxSendBuffer - sendBufferedBytes
        if (limit != null && stream <= 0) {
            s.creditRefused = true
            reportStreamBlocked(s, limit)
        }
        if (conn <= 0 && !s.connRefused) {
            s.connRefused = true
            (connRefused ?: LinkedHashSet<SendStream>().also { connRefused = it }) += s
            reportConnBlocked()
        }
        // the buffer only when it is what held the write back: a stream at its credit waits for the credit
        if (buffer <= minOf(stream, conn) && !s.bufferRefused) {
            s.bufferRefused = true
            (bufferRefused ?: LinkedHashSet<SendStream>().also { bufferRefused = it }) += s
        }
    }

    /**
     * STREAM_DATA_BLOCKED for [s] at its limit, once per limit, when all of its credit was sent ([SendFlowController.takeBlocked]);
     * blocked at a limit reported before (that writer gave up), [s] joins the repeats again ([repeatBlockedReports]).
     */
    private fun reportStreamBlocked(
        s: SendStream,
        limit: SendFlowController,
    ) {
        val at = limit.takeBlocked()
        if (at >= 0) {
            queueControl(ControlKind.StreamDataBlocked, s.id, at)
            blockedEpoch++
        } else if (!limit.stillBlockedAt(limit.maxLimit)) {
            return // credit left to send
        } else if (!s.streamBlockedListed) {
            blockedAgain = true
        }
        if (!s.streamBlockedListed) {
            s.streamBlockedListed = true
            streamBlocked += s
        }
    }

    /** DATA_BLOCKED at the connection's limit, once per limit, when all of its credit was sent; at one reported before, the repeats go on. */
    private fun reportConnBlocked() {
        val at = connSend.takeBlocked()
        if (at >= 0) {
            queueControl(ControlKind.DataBlocked, 0, at)
            blockedEpoch++
        } else if (connSend.stillBlockedAt(connSend.maxLimit)) {
            blockedAgain = true
        }
    }

    /**
     * Writers refused for the connection's credit (MAX_DATA); woken by MAX_DATA or by a reset that drops unsent bytes. Made by
     * the first refused writer and let go once empty, as [bufferRefused]: an idle connection holds neither set.
     */
    private var connRefused: LinkedHashSet<SendStream>? = null

    /** Writers refused for room in the shared send buffer; woken when acknowledgements or resets release some. */
    private var bufferRefused: LinkedHashSet<SendStream>? = null

    /** The refused sets that hold no writer any more are let go. */
    private fun dropEmptyRefusedSets() {
        if (connRefused?.isEmpty() == true) connRefused = null
        if (bufferRefused?.isEmpty() == true) bufferRefused = null
    }

    /**
     * The writer refused on [id] gave up without bytes left to write (a cancelled wait for credit): the stream no longer
     * counts as blocked, so no STREAM_DATA_BLOCKED or DATA_BLOCKED is repeated for it, and it leaves the refused sets. A
     * writer whose flush was cancelled with bytes still in its output does not call this: those bytes still wait for credit.
     */
    fun writerGone(id: Long) {
        val s = streams[id]?.send ?: return
        keepMoved(s)
        s.creditRefused = false
        leaveRefusedSets(s)
    }

    /** [s] leaves the refused sets it is in; a set left empty is let go. */
    private fun leaveRefusedSets(s: SendStream) {
        if (s.connRefused) {
            s.connRefused = false
            connRefused?.remove(s)
        }
        if (s.bufferRefused) {
            s.bufferRefused = false
            bufferRefused?.remove(s)
        }
        dropEmptyRefusedSets()
    }

    /** Some live writer waits for the connection's credit (the refused set loses streams that ended). */
    private fun connWriteRefused(): Boolean {
        val set = connRefused ?: return false
        set.removeAll { o -> (streams[o.id]?.send !== o || !o.takesWrites).also { gone -> if (gone) o.connRefused = false } }
        dropEmptyRefusedSets()
        return set.isNotEmpty()
    }

    /**
     * The room [write] gives [id] now ([writeRoom]); 0 for a stream that cannot take writes. With [register], a stream without
     * room is refused as a write would be: StreamWritable follows when room comes, and the blocked reports go out.
     */
    fun writeRoom(
        id: Long,
        register: Boolean,
    ): Long {
        val s = streams[id]?.send ?: return 0
        if (!s.takesWrites) return 0
        val room = writeRoom(id, s)
        if (room == 0L && register) refuse(id, s)
        return room
    }

    fun read(
        id: Long,
        into: ByteArray,
        off: Int,
        len: Int,
    ): Int {
        val e = streams[id] ?: return 0 // not opened yet (peer-initiated) or already finished: nothing to read
        val r = e.recv ?: throw IllegalStateException("stream $id is not readable")
        val wasReset = r.state == RecvState.ResetRecvd || r.state == RecvState.ResetRead
        val n = r.read(into, off, len)
        lastReadResetCode = if (n < 0 && wasReset) r.resetCode else null
        if (n > 0) {
            r.connCredited += n
            creditConnection(n.toLong())
            r.flow.onConsumed(n.toLong(), now, smoothedRtt).let {
                if (it >=
                    0
                ) {
                    // RFC 9000 section 13.3: no more stream credit once the final size is known
                    if (r.finalSize < 0) grant(ControlKind.MaxStreamData, id, it)
                    if (connFlow.ensureWindowAtLeast(r.flow.window * 3 / 2)) grant(ControlKind.MaxData, 0, connFlow.limit)
                }
            } // connection window ≥ 1.5 × stream window
        }
        // after the bytes of this read were credited: what the reset abandons is the rest, each byte credited once
        if (r.takeResetAtReached()) resetAtSurfaced(e, r)
        if (n < 0) maybeClose(id)
        return n
    }

    /** For stream limits a peer stream counts as closed when both halves are done and the application consumed it (RFC 9000 sections 3.3 and 4.6) — counting earlier would let a peer open unread streams without bound. */
    private fun countClosed(e: Entry) {
        if (e.countedClosed || StreamIds.isLocal(e.id, role)) return
        e.countedClosed = true
        // a held stream's credit waits for its release
        creditDueOrReturn(e.id)
    }

    private fun returnCredit(id: Long) {
        limits.onPeerStreamClosed(StreamIds.isBidi(id)).let {
            if (it >=
                0
            ) {
                queueControl(if (StreamIds.isBidi(id)) ControlKind.MaxStreamsBidi else ControlKind.MaxStreamsUni, 0, it)
            }
        }
    }

    /** Whether the sending half of stream [id] is open: neither its reset was queued nor its FIN sent, and it still exists. */
    fun isSendOpen(id: Long): Boolean = streams[id]?.send?.let { it.reportedFinalSize < 0 } ?: false

    /**
     * Reports the final size of [s]'s sending half once, when it can no longer change (RFC 9000 section 4.5); held while
     * the server's answer to our 0-RTT is pending ([zeroRttPending]).
     */
    private fun reportSentFinal(
        s: SendStream,
        size: Long,
    ) {
        if (s.reportedFinalSize >= 0) return
        s.reportedFinalSize = size
        val e = ConnectionEvent.StreamFinalSize(s.id, sending = true, size = size)
        if (zeroRttPending && StreamIds.isLocal(s.id, role)) {
            hold(e, s.id)
        } else {
            events += e
        }
    }

    /** Reports the final size of the receiving half [r] of stream [id] when a frame just fixed it ([before] was unknown). */
    private fun reportReceivedFinal(
        id: Long,
        r: RecvStream,
        before: Long,
    ) {
        if (before < 0 && r.finalSize >= 0) {
            val e = ConnectionEvent.StreamFinalSize(id, sending = false, size = r.finalSize)
            // 1-RTT packets that waited for their keys are read when the keys come, before the handshake completes and the
            // 0-RTT answer is settled: a stream of ours is held like its sending half, a stream of the server's never drops
            if (zeroRttPending && StreamIds.isLocal(id, role)) {
                hold(e, id)
            } else {
                events += e
            }
        }
    }

    private fun maybeClose(id: Long) {
        val e = streams[id] ?: return
        val sendDone = e.send?.let { it.state == SendState.DataRecvd || it.state == SendState.ResetSent } ?: true
        val recvDone = e.recv?.finished ?: true
        if (sendDone &&
            recvDone
        ) {
            // a peer stream that ended with our unacknowledged reset counts as closed at the acknowledgment
            // ([onResetAcked]): a peer that leaves our resets unacknowledged cannot have more of them than it may open
            if (resetsUnacked?.contains(id) != true) countClosed(e)
            e.recv?.discardBuffered() // nothing is left to read: its kept buffer leaves the idle budget
            e.recv?.let { r -> if (r.finalSize >= 0) (retiredFinal ?: RetiredFinalSizes().also { retiredFinal = it }).add(id, r.finalSize) }
            streams.remove(id)
            sendLimit.remove(id)
            e.send?.let {
                scheduler.remove(it)
                leaveGroup(it)
                leaveRefusedSets(it) // no writer of a closed stream is woken: it keeps no set alive
            }
            if ((e.send?.reportedFinalSize ?: 0L) < 0 || (e.recv?.finalSize ?: 0L) < 0) finishedBeforeFinalSize++
            reportFinished(id)
        }
    }

    fun reset(
        id: Long,
        code: Long,
    ) {
        val s =
            streams[id]?.send ?: return
        // RFC 9000 section 3.1: the sender abandons a stream from "the "Ready", "Send", or "Data Sent" states"; once every
        // byte and the FIN were acknowledged (Data Recvd) there is nothing to abandon, so no RESET_STREAM goes
        if (s.state == SendState.ResetSent || s.state == SendState.DataRecvd) return
        val finalSize = s.finalSizeForReset
        val resetCode = codeAfterResetAt(s, code)
        supersedeResetAt(id, s)
        abandonSend(id, s)
        queueControl(ControlKind.ResetStream, id, resetCode, finalSize)
        reportSentFinal(s, finalSize)
        resetUnacked(id)
        maybeClose(id)
    }

    /**
     * Drops what [s] (the sending half of [id]) still holds for a RESET_STREAM, ours or the answer to STOP_SENDING: its buffer
     * and its place in the schedule. Nothing of it waits for flow credit afterwards ([SendStream.reset]), so neither
     * STREAM_DATA_BLOCKED nor DATA_BLOCKED is reported for it again ([stillStreamBlocked], [stillConnBlocked]; RFC 9000
     * section 3.1: "A sender MUST NOT send a STREAM or STREAM_DATA_BLOCKED frame for a stream in the "Reset Sent" state or any
     * terminal state").
     */
    private fun abandonSend(
        id: Long,
        s: SendStream,
    ) {
        sendBufferedBytes -= dropUnsent(s) { s.reset() }
        noteSendReleased(id)
        scheduler.remove(s)
        wakeAfterReset()
    }

    /**
     * The code of a RESET_STREAM for [s]: after our RESET_STREAM_AT the one it carried, since "the initiator MUST NOT change
     * the Application Error Code in subsequent RESET_STREAM_AT or RESET_STREAM frames" (draft-ietf-quic-reliable-stream-reset
     * section 5.2); otherwise [code].
     */
    private fun codeAfterResetAt(
        s: SendStream,
        code: Long,
    ): Long = if (s.state == SendState.ResetAt) s.resetAtCode else code

    /**
     * RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset section 3): the first [reliable] bytes (at most what was
     * written) are still delivered, the rest is dropped. Without the peer's `reset_stream_at` it is a RESET_STREAM.
     * Nothing happens for an unknown or reset stream; a stream already reset with RESET_STREAM_AT is not reset again with it.
     */
    fun resetAt(
        id: Long,
        code: Long,
        reliable: Long,
    ) {
        val s = streams[id]?.send ?: return
        if (s.state == SendState.ResetSent || s.state == SendState.ResetAt || s.state == SendState.DataRecvd) return
        if (!peerResetStreamAt && !forceResetStreamAtForTest) return reset(id, code)
        val r = reliable.coerceIn(0, s.written)
        // the reliable bytes not sent yet stay counted: they are within the stream's credit and still take the connection's
        sendBufferedBytes -= dropUnsent(s) { s.resetAt(r, code) }
        noteSendReleased(id)
        wakeAfterReset()
        if (s.hasPending) scheduler.add(s) else scheduler.remove(s)
        announceResetAtIfDue(s)
    }

    /**
     * Queues the RESET_STREAM_AT of [s] once all its reliable bytes were sent: its final size is then within the credit
     * the peer gave (draft-ietf-quic-reliable-stream-reset-11 section 4), so the frame never needs credit of its own.
     */
    private fun announceResetAtIfDue(s: SendStream) {
        if (!s.resetAtDue) return
        val finalSize = s.announceResetAt()
        queueControl(ControlKind.ResetStreamAt, s.id, s.resetAtCode, finalSize, s.reliableSize)
        reportSentFinal(s, finalSize)
        resetUnacked(s.id)
        if (s.releasedUpTo >= s.reliableSize) {
            s.onAcked(0, 0) // nothing more to acknowledge: the stream is ResetSent now
            maybeClose(s.id)
        }
    }

    fun stopSending(
        id: Long,
        code: Long,
    ) {
        val r =
            streams[id]?.recv ?: return
        if (r.stopped) return
        r.stopped = true
        r.discardBuffered()
        creditConnection(r.abandon())
        if (r.wantsStopSending) queueControl(ControlKind.StopSending, id, code)
        if (r.finished) maybeClose(id)
    }

    fun setPriority(
        id: Long,
        p: StreamPriority,
    ) {
        val s = streams[id]?.send ?: return
        s.priority = p
        if (s.schedQueue >= 0) scheduler.reschedule(s)
    }

    /** The priority the scheduler sends stream [id] with (a test hook); null without a sending half. */
    internal fun priorityForTest(id: Long): StreamPriority? = streams[id]?.send?.priority

    /** The scheduling groups by id, each while it has a stream ([setGroup]); made by the first, let go with the last. */
    private var groups: HashMap<Long, SchedGroup>? = null

    /**
     * Puts stream [id] into scheduling group [groupId] (a WebTransport session: its CONNECT stream's id): the groups of one
     * urgency take turns frame by frame, and RFC 9218's order holds within each ([StreamScheduler]).
     */
    fun setGroup(
        id: Long,
        groupId: Long,
    ) {
        val s = streams[id]?.send ?: return
        if (s.group?.id == groupId) return
        if (s.tunnel) return // a tunnel keeps its own turn (RFC 9218 section 10.1), outside any group
        val scheduled = s.schedQueue >= 0
        if (scheduled) scheduler.remove(s)
        leaveGroup(s)
        val g = (groups ?: HashMap<Long, SchedGroup>().also { groups = it }).getOrPut(groupId) { SchedGroup(groupId) }
        g.members++
        s.group = g
        if (scheduled || s.hasPending) scheduler.add(s)
    }

    /** [s] leaves its scheduling group; the group goes with its last stream. */
    private fun leaveGroup(s: SendStream) {
        val g = s.group ?: return
        s.group = null
        if (--g.members == 0) {
            val all = groups ?: return
            all.remove(g.id)
            if (all.isEmpty()) groups = null
        }
    }

    /** The scheduling groups with a stream (a test hook). */
    internal val groupCountForTest: Int get() = groups?.size ?: 0

    /** Which of the state made by its first entry the manager holds now (a test hook: an idle connection holds none). */
    internal val lazyStateHeldForTest: List<String>
        get() = listOfNotNull(connRefused?.let { "connRefused" }, bufferRefused?.let { "bufferRefused" }, groups?.let { "groups" })

    /** Marks stream [id] as carrying a tunnel: it gets a share of the frames whatever its urgency (RFC 9218 section 10.1). */
    fun markTunnel(id: Long) {
        val s = streams[id]?.send ?: return
        if (s.group != null) {
            // a tunnel takes its own turn, not its group's
            val scheduled = s.schedQueue >= 0
            if (scheduled) scheduler.remove(s)
            leaveGroup(s)
            scheduler.markTunnel(s)
            if (scheduled) scheduler.add(s)
            return
        }
        scheduler.markTunnel(s)
    }

    /** RFC 9218 urgency of [s] for comparing with a datagram's: the critical streams (control, QPACK) come before urgency 0. */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    private fun urgencyOf(s: SendStream): Int = if (s.priority === StreamPriority.Critical) -1 else s.priority.urgency

    /**
     * Writes one STREAM frame for the next scheduled stream into [w]; records it in [frames]. False when nothing can be sent,
     * or when the next stream is not more urgent than [below] (a datagram's urgency: [urgencyOf] below it). With [retransmitOnly]
     * only streams with bytes or a FIN to retransmit are taken, in scheduling order ([StreamScheduler.nextRetransmit]).
     */
    fun writeStreamFrame(
        w: WireWriter,
        frames: SentFrames,
        below: Int = Int.MAX_VALUE,
        retransmitOnly: Boolean = false,
    ): Boolean {
        while (true) {
            val s = (if (retransmitOnly) scheduler.nextRetransmit() else scheduler.next()) ?: return false
            // only streams more urgent than [below] (a datagram's urgency, DatagramSender.nextUrgency): the stream stays scheduled
            if (below != Int.MAX_VALUE && urgencyOf(s) >= below) return false
            val limit = sendLimit[s.id]!!
            val overhead = FrameEncoder.streamOverhead(s.id, s.nextOffset, w.remaining)
            val space = w.remaining - overhead
            if (space <= 0) return false
            // flow credit applies to new data only (offsets beyond what was ever sent)
            var allowed = space
            if (!s.hasRetransmit) allowed = minOf(allowed.toLong(), limit.available, connSend.available).toInt()
            if (!s.nextRange(maxOf(allowed, 0), range) || (range.length == 0 && !range.fin)) {
                if (!s.hasRetransmit &&
                    s.sentEnd < s.written
                ) {
                    reportStreamBlocked(s, limit)
                    if (connSend.available <= 0) blockedOnConnection(s)
                    reportConnBlocked()
                }
                scheduler.remove(s)
                continue
            }
            val newBytes = maxOf(0L, range.offset + range.length - s.sentEnd)
            if (newBytes > 0) {
                limit.consume(newBytes)
                connSend.consume(newBytes)
                // a frame that ends where the peer's credit ends is as small as the peer makes it: it must not pay for the next raise
                val whole = s.sentEnd + newBytes == s.written && limit.available > 0 && connSend.available > 0
                if (newBytes >= STEP || whole) steps++
                connUnsent -= newBytes
                if (connSend.available <= 0) movedAtCreditEnd = connMovedAt
                // the last credited byte goes out while a writer waits for more: blocked (RFC 9000 section 4.1)
                if (s.creditRefused && limit.available <= 0) reportStreamBlocked(s, limit)
                if (!connRefused.isNullOrEmpty() && connSend.available <= 0) reportConnBlocked()
            }
            FrameEncoder.streamHeader(w, s.id, range.offset, range.length, range.fin, withLength = true)
            val buf = if (range.length <= scratch.size) scratch else ByteArray(range.length)
            s.copy(range.offset, buf, 0, range.length)
            w.bytes(buf, 0, range.length)
            frames.addStream(s.id, range.offset, range.length, range.fin)
            keepMoved(s)
            s.markSent(range.offset, range.length, range.fin)
            // the FIN went out: every byte was written before it and a later reset carries the same size (sentEnd == written)
            if (range.fin) reportSentFinal(s, s.written)
            announceResetAtIfDue(s)
            scheduler.onSent(s)
            return true
        }
    }

    /** Bumped whenever a new DATA_BLOCKED / STREAM_DATA_BLOCKED limit is reported: the core restarts its repeat timer. */
    var blockedEpoch: Int = 0
        private set

    /** Data was held up again at a limit already reported: the core's repeat timer may have stopped since. */
    var blockedAgain: Boolean = false
        private set

    /** [blockedAgain], cleared. */
    fun takeBlockedAgain(): Boolean = blockedAgain.also { blockedAgain = false }

    /** Streams that reported STREAM_DATA_BLOCKED; pruned by [flowBlocked] once they are no longer blocked. */
    private val streamBlocked = ArrayList<SendStream>()

    /** [s] has data that waits for the peer's MAX_STREAM_DATA: written and unsent, or a writer refused at its credit. */
    private fun waitsForStreamCredit(s: SendStream): Boolean = s.sentEnd < s.written || (s.creditRefused && s.takesWrites)

    private fun stillStreamBlocked(s: SendStream): Boolean {
        val e = streams[s.id] ?: return false
        if (e.send !== s || !waitsForStreamCredit(s)) return false
        val limit = sendLimit[s.id] ?: return false
        return limit.stillBlockedAt(limit.maxLimit)
    }

    /**
     * A reported DATA_BLOCKED still holds: some stream on [connBlocked] still has new data waiting for MAX_DATA. Streams that no
     * longer wait (reset, reset at a reliable size already sent, closed) leave the list here, whatever took their data away.
     */
    private fun stillConnBlocked(): Boolean {
        connBlocked.removeAll { s -> (streams[s.id]?.send !== s || !s.hasUnsent).also { gone -> if (gone) s.connBlocked = false } }
        return (connBlocked.isNotEmpty() || connWriteRefused()) && connSend.stillBlockedAt(connSend.maxLimit)
    }

    /** True while some data waits for credit the peer has not given: a reported DATA_BLOCKED or STREAM_DATA_BLOCKED still holds. */
    fun flowBlocked(): Boolean {
        var i = 0
        while (i < streamBlocked.size) {
            val s = streamBlocked[i]
            if (stillStreamBlocked(s)) {
                i++
            } else {
                s.streamBlockedListed = false
                streamBlocked[i] = streamBlocked[streamBlocked.size - 1]
                streamBlocked.removeAt(streamBlocked.size - 1)
            }
        }
        return streamBlocked.isNotEmpty() || stillConnBlocked()
    }

    /**
     * Queues every report that still holds again (RFC 9000 section 4.1): a sender with nothing in flight cannot learn that the
     * receiver's MAX_DATA / MAX_STREAM_DATA was lost, so it asks again rather than wait on the receiver's PTO backoff.
     */
    fun repeatBlockedReports() {
        if (flowBlocked()) {
            for (i in streamBlocked.indices) {
                val s = streamBlocked[i]
                queueOnce(ControlKind.StreamDataBlocked, s.id, sendLimit[s.id]!!.maxLimit)
            }
            if (stillConnBlocked()) queueOnce(ControlKind.DataBlocked, 0, connSend.maxLimit)
        }
    }

    /** Streams whose [write] took fewer bytes than offered; each gets StreamWritable once acknowledgements free buffer room. */

    /**
     * Streams whose RESET_STREAM or RESET_STREAM_AT we sent and the peer has not acknowledged yet. This and the two below
     * are made by their first entry: a connection that never resets a stream holds none of them.
     */
    private var resetsUnacked: HashSet<Long>? = null

    /** Retired streams whose StreamFinished waits for the acknowledgment of their reset. */
    private var finishedAwaitingResetAck: HashSet<Long>? = null

    /** Streams retired since the last [takeRetiredAwaitingAck] whose StreamFinished waits for a reset's acknowledgment. */
    private var retiredAwaitingAck: ArrayList<Long>? = null

    /** We sent a RESET_STREAM or RESET_STREAM_AT for [id]: it waits for the peer's acknowledgment. */
    private fun resetUnacked(id: Long) {
        (resetsUnacked ?: HashSet<Long>().also { resetsUnacked = it }) += id
    }

    /**
     * Streams whose RESET_STREAM_AT a RESET_STREAM of ours followed ([reset], the answer to STOP_SENDING): the reliable
     * bytes are dropped, so only the RESET_STREAM ends the stream at the peer. The acknowledgment of the earlier
     * RESET_STREAM_AT settles nothing for them, and a lost copy of it is not sent again.
     */
    private var resetAtSuperseded: HashSet<Long>? = null

    /**
     * A RESET_STREAM is about to follow the RESET_STREAM_AT of [s] ([resetAtSuperseded]); nothing for any other stream. A
     * RESET_STREAM_AT still waiting in the queue is dropped: sent after all, in another packet than the RESET_STREAM and
     * arriving behind it, it would name a larger Reliable Size than the reset before it (draft-ietf-quic-reliable-stream-reset
     * section 5.2: the Reliable Size is never increased).
     */
    private fun supersedeResetAt(
        id: Long,
        s: SendStream,
    ) {
        if (s.state != SendState.ResetAt) return
        (resetAtSuperseded ?: HashSet<Long>().also { resetAtSuperseded = it }) += id
        for (i in control.indices.reversed()) {
            val c = control[i]
            if (c.id == id && c.kind == ControlKind.ResetStreamAt) releaseControlFrame(control.removeAt(i))
        }
    }

    /**
     * Streams retired with a StreamFinished still to come (their reset unacknowledged): the runtime lets go of their
     * channels and ticker now and keeps only the completion of `done` for the StreamFinished. Null when there are none.
     */
    fun takeRetiredAwaitingAck(): List<Long>? {
        val r = retiredAwaitingAck
        retiredAwaitingAck = null
        return if (r.isNullOrEmpty()) null else r
    }

    /** The three sets above once they are empty: let go, so a connection that reset a stream once keeps none of them. */
    private fun dropEmptyResetSets() {
        if (resetsUnacked?.isEmpty() == true) resetsUnacked = null
        if (resetAtSuperseded?.isEmpty() == true) resetAtSuperseded = null
        if (finishedAwaitingResetAck?.isEmpty() == true) finishedAwaitingResetAck = null
        if (retiredAwaitingAck?.isEmpty() == true) retiredAwaitingAck = null
    }

    /**
     * Probe: stream [id] retired with its reset unacknowledged and was offered by [takeRetiredAwaitingAck] while nothing holds
     * it for the 0-RTT answer: a runtime wrapper still kept for it outlives what it was kept for.
     */
    internal fun retiredAndOfferedForTest(id: Long): Boolean =
        finishedAwaitingResetAck?.contains(id) == true && !heldForAnswer(id) && retiredAwaitingAck?.contains(id) != true

    /** (streams with an unacknowledged reset, retired ones among them waiting to be reported finished), a probe. */
    internal fun resetAcksPendingForTest(): IntArray = intArrayOf(resetsUnacked?.size ?: 0, finishedAwaitingResetAck?.size ?: 0)

    /** How many of the three reset-tracking sets are allocated now, a probe. */
    internal fun resetSetsHeldForTest(): Int =
        listOfNotNull(resetsUnacked, finishedAwaitingResetAck, retiredAwaitingAck, resetAtSuperseded).size

    /**
     * The one place StreamFinished is raised, from retirement ([maybeClose]) and from a reset's acknowledgment
     * ([onResetAcked]); the acknowledgment path never adds the event itself. In order: (1) our reset of [id] is not
     * acknowledged yet: the report waits for it (RFC 9000 section 3.1, "Reset Recvd"); (2) a stream with a final size held
     * for our 0-RTT answer ([heldIds]) has it held after that size, in [heldUntilAnswer]: the runtime must still hold the
     * stream when the size stands or falls; (3) the event.
     */
    private fun reportFinished(id: Long) {
        if (resetsUnacked?.contains(id) == true) {
            if ((finishedAwaitingResetAck ?: HashSet<Long>().also { finishedAwaitingResetAck = it }).add(id)) {
                (retiredAwaitingAck ?: ArrayList<Long>().also { retiredAwaitingAck = it }) += id
            }
            return
        }
        val e = ConnectionEvent.StreamFinished(id)
        if (heldForAnswer(id)) heldUntilAnswer += e else events += e
    }

    /** Our RESET_STREAM or RESET_STREAM_AT of [id] was acknowledged: a stream retired meanwhile counts as closed and is reported. */
    private fun onResetAcked(id: Long) {
        if (resetsUnacked?.remove(id) != true) return
        resetAtSuperseded?.remove(id)
        // the sending part is in "Reset Recvd": a copy queued again for a packet declared lost meanwhile is not sent
        // (RFC 9000 section 3.1: "A sender MUST NOT send any of these frames from a terminal state")
        for (i in control.indices.reversed()) {
            val c = control[i]
            if (c.id == id && (c.kind == ControlKind.ResetStream || c.kind == ControlKind.ResetStreamAt)) {
                releaseControlFrame(control.removeAt(i))
            }
        }
        val retired = finishedAwaitingResetAck?.remove(id) == true
        dropEmptyResetSets()
        if (!retired) return
        countClosedRetired(id)
        reportFinished(id)
    }

    /** [countClosed] for a peer stream already retired (its entry is gone); called once, from [onResetAcked]. */
    private fun countClosedRetired(id: Long) {
        if (StreamIds.isLocal(id, role)) return
        creditDueOrReturn(id)
    }

    fun onFramesAcked(f: SentFrames) {
        for (i in 0 until f.idCount) {
            val kind = f.idKind[i]
            if (kind == SentFrames.ID_RESET_STREAM) {
                onResetAcked(f.idValue[i])
            } else if (kind == SentFrames.ID_RESET_STREAM_AT && resetAtSuperseded?.contains(f.idValue[i]) != true) {
                onResetAcked(f.idValue[i])
            }
        }
        val bufferedBefore = sendBufferedBytes
        if (f.streamCount > 0) noteMoved()
        for (i in 0 until f.streamCount) {
            val s =
                streams[f.streamId[i]]?.send ?: continue
            if (s.state ==
                SendState.ResetSent
            ) {
                continue // reset() already released the buffer
            }
            s.movedAt = now
            val released = s.onAcked(f.streamOffset[i], f.streamLength[i], f.streamFin[i])
            sendBufferedBytes -= released
            if (released > 0) noteSendReleased(s.id)
            if (s.state == SendState.DataRecvd || s.state == SendState.ResetSent) maybeClose(s.id)
        }
        if (sendBufferedBytes < bufferedBefore) wakeAll(buffer = true)
    }

    /**
     * Room came for the writers refused for it ([bufferRefused] with [buffer], else [connRefused]: the connection's credit):
     * each learns it once, the most urgent first (RFC 9218), so they run in that order and take the room in it. The set is
     * let go; one still without room is refused again.
     */
    private fun wakeAll(buffer: Boolean) {
        val set = (if (buffer) bufferRefused else connRefused) ?: return
        if (buffer) bufferRefused = null else connRefused = null
        val woken = if (set.size == 1) set.toList() else set.sortedBy { urgencyOf(it) }
        for (s in woken) {
            keepMoved(s)
            if (buffer) s.bufferRefused = false else s.connRefused = false
            wake(s)
        }
    }

    /** The peer raised [s]'s own credit: its writer, if one was refused for it, learns it. */
    private fun wakeCreditRefused(s: SendStream) {
        if (!s.creditRefused) return
        s.movedAt = now // the credit it waited for came ([sendMovedAt])
        s.creditRefused = false
        wake(s)
    }

    /** One StreamWritable for a live stream. */
    private fun wake(s: SendStream) {
        val e = streams[s.id] ?: return
        if (e.send === s && s.state != SendState.ResetSent) events += e.writable
    }

    /** A reset released buffer room and dropped unsent bytes (connection credit): both kinds of refused writers may go on. */
    private fun wakeAfterReset() {
        wakeAll(buffer = true)
        wakeAll(buffer = false)
    }

    fun onFramesLost(f: SentFrames) {
        for (i in 0 until f.streamCount) {
            val s =
                streams[f.streamId[i]]?.send ?: continue
            s.onLost(f.streamOffset[i], f.streamLength[i], f.streamFin[i])
            if (s.hasPending) scheduler.reschedule(s)
        }
        for (i in 0 until f.idCount) {
            when (f.idKind[i]) {
                SentFrames.ID_MAX_STREAM_DATA -> {
                    streams[f.idValue[i]]?.recv?.let {
                        if (it.finalSize <
                            0
                        ) {
                            queueOnce(ControlKind.MaxStreamData, f.idValue[i], it.flow.limit)
                        }
                    }
                }

                // RFC 9000 section 13.3: a reset "is sent until acknowledged". Once one copy was acknowledged the sending part
                // is in "Reset Recvd", from which no RESET_STREAM is sent (section 3.1): an earlier copy declared lost after
                // that (the probe's copy was acknowledged first) is not queued again
                SentFrames.ID_RESET_STREAM -> {
                    if (resetsUnacked?.contains(f.idValue[i]) == true) {
                        queueOnce(ControlKind.ResetStream, f.idValue[i], f.idExtra[i], f.idExtra2[i])
                    }
                }

                // a lost RESET_STREAM_AT goes again with its reliable size, under the same rule, and not once a RESET_STREAM
                // of ours followed it: that one ends the stream at the peer whichever arrives first
                SentFrames.ID_RESET_STREAM_AT -> {
                    if (resetsUnacked?.contains(f.idValue[i]) == true && resetAtSuperseded?.contains(f.idValue[i]) != true) {
                        queueOnce(ControlKind.ResetStreamAt, f.idValue[i], f.idExtra[i], f.idExtra2[i], f.idExtra3[i])
                    }
                }

                // final size travels with the frame: the stream may be retired by now
                SentFrames.ID_STOP_SENDING -> {
                    if (streams[f.idValue[i]]?.recv?.wantsStopSending == true) {
                        queueOnce(ControlKind.StopSending, f.idValue[i], f.idExtra[i])
                    }
                }

                // still blocked at the reported limit with data waiting: the report goes again (RFC 9000 section 13.3 lets it be
                // dropped, but a lost one leaves a sender with nothing in flight waiting on the receiver's PTO backoff)
                SentFrames.ID_STREAM_DATA_BLOCKED -> {
                    val s = streams[f.idValue[i]]?.send
                    if (s != null && waitsForStreamCredit(s) && sendLimit[f.idValue[i]]?.stillBlockedAt(f.idExtra[i]) == true) {
                        queueOnce(ControlKind.StreamDataBlocked, f.idValue[i], f.idExtra[i])
                    }
                }
            }
        }
        onConnectionFramesLost(f)
    }

    /**
     * The connection-level part of [onFramesLost]: DATA_BLOCKED, STREAMS_BLOCKED, MAX_DATA and MAX_STREAMS go again with
     * their current values. Alone for the 0-RTT packets of a rejected 0-RTT, whose streams are reset, not resent.
     */
    fun onConnectionFramesLost(f: SentFrames) {
        if (f.flags and SentFrames.DATA_BLOCKED != 0 && stillConnBlocked()) {
            queueOnce(ControlKind.DataBlocked, 0, connSend.maxLimit)
        }
        if (f.flags and SentFrames.STREAMS_BLOCKED_BIDI != 0) {
            limits.stillStreamsBlocked(true).let { if (it >= 0) queueOnce(ControlKind.StreamsBlockedBidi, 0, it) }
        }
        if (f.flags and SentFrames.STREAMS_BLOCKED_UNI != 0) {
            limits.stillStreamsBlocked(false).let { if (it >= 0) queueOnce(ControlKind.StreamsBlockedUni, 0, it) }
        }
        if (f.flags and SentFrames.MAX_DATA != 0) queueOnce(ControlKind.MaxData, 0, connFlow.limit)
        if (f.flags and SentFrames.MAX_STREAMS_BIDI != 0) queueMaxStreams(true) // with the current limit, which may have grown since
        if (f.flags and SentFrames.MAX_STREAMS_UNI != 0) queueMaxStreams(false)
    }

    /** Varint size helper for the packet builder. */
    fun controlOverhead(c: ControlFrame): Int =
        1 + VarInt.size(c.id) + VarInt.size(c.a) +
            (if (c.kind == ControlKind.ResetStream || c.kind == ControlKind.ResetStreamAt) VarInt.size(c.b) else 0) +
            (if (c.kind == ControlKind.ResetStreamAt) VarInt.size(c.c) else 0)
}

/** New bytes that make a STREAM frame a step of ours (`StreamManager.progress`) even when more was written. */
private const val STEP = 1_024
