// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.quic.core

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.recovery.SpaceId
import io.kuicksilver.quic.wire.AckFrameView
import io.kuicksilver.quic.wire.FrameHandler
import io.kuicksilver.quic.wire.QuicWireException
import io.kuicksilver.tls.TlsRole

/** Frame dispatch of the receive path: each decoded frame of a [PacketReceiver] packet goes to its handler in the connection (RFC 9000 section 12.4). */

/** Handshake header, legacy_version, random and the legacy_session_id length byte of a ClientHello. */
private const val HELLO_PREFIX = 39

/** HandshakeType client_hello (RFC 8446 section 4). */
private const val TLS_CLIENT_HELLO = 1

/** HandshakeType key_update (RFC 8446 section 4). */
private const val TLS_KEY_UPDATE = 24

/** AlertDescription unexpected_message (RFC 8446 section 6). */
private const val TLS_UNEXPECTED_MESSAGE = 10

/**
 * A CRYPTO stream as TLS handshake messages (RFC 8446 section 4: a type byte and a 24-bit length): hands the first [watched] bytes
 * of each message to [onByte] with the message's type and the position in it, and skips the rest. The bytes arrive in order and
 * may break anywhere; none are kept.
 */
private class TlsMessages(
    private val watched: Int,
    private val onByte: (type: Int, position: Int, value: Int) -> Unit,
) {
    private var type = 0
    private var length = 0
    private var position = 0

    fun read(
        bytes: ByteArray,
        n: Int,
    ) {
        var i = 0
        while (i < n) {
            if (position >= 4 && position >= watched) {
                val skip = minOf(4 + length - position, n - i)
                position += skip
                i += skip
            } else {
                val b = bytes[i++].toInt() and 0xff
                if (position == 0) {
                    type = b
                    length = 0
                } else if (position < 4) {
                    length = (length shl 8) or b
                }
                if (position < watched) onByte(type, position, b)
                position++
            }
            if (position >= 4 && position == 4 + length) position = 0
        }
    }
}

@OptIn(ExperimentalKuicksilverApi::class)
internal class FrameDispatcher(
    private val c: ConnectionCore,
    private val r: PacketReceiver,
) : FrameHandler {
    private fun violation(msg: String): Nothing = throw QuicWireException(TransportError.PROTOCOL_VIOLATION, r.reader.frameType, msg)

    override fun padding(count: Int) {}

    override fun ping() {}

    override fun ack(ack: AckFrameView) {
        if (r.space == SpaceId.Application && c.role == TlsRole.Client) c.checkAckAfterRejection(ack)
        if (r.inOneRtt) c.keyPhase?.checkAckInPacket(ack.largest, r.reader.frameType)
        val before = c.loss.elicitingAcked
        c.loss.onAck(r.space, ack, r.now, r.arrivedAt)
        if (c.loss.elicitingAcked != before) progress = true
        c.checkPmtuBlackHoles()
    }

    override fun resetStream(
        id: Long,
        code: Long,
        finalSize: Long,
    ) {
        c.streams.onResetStream(id, code, finalSize)
    }

    override fun stopSending(
        id: Long,
        code: Long,
    ) {
        c.streams.onStopSending(id, code)
    }

    override fun resetStreamAt(
        id: Long,
        code: Long,
        finalSize: Long,
        reliableSize: Long,
    ) {
        // known only to a peer we offered `reset_stream_at` (draft-ietf-quic-reliable-stream-reset section 3)
        if (!c.config.resetStreamAt) {
            throw QuicWireException(TransportError.FRAME_ENCODING_ERROR, r.reader.frameType, "unknown frame type 0x24")
        }
        c.streams.onResetStreamAt(id, code, finalSize, reliableSize)
    }

    override fun crypto(
        offset: Long,
        data: PacketBuffer,
        off: Int,
        len: Int,
    ) {
        if (r.level == 0 && len > 0 && !c.cryptoStreams.isRetransmission(0, offset, len)) r.newInitialCrypto = true
        c.cryptoStreams.onData(r.level, offset, data, off, len, c.handshake.done)
        // RFC 9369 section 4.1: the server sends CRYPTO only in the negotiated version, so a client's Initial CRYPTO fixes it
        if (r.level == 0 && c.role == TlsRole.Client) c.clientVersionFixed = true
        c.cryptoStreams.deliver(r.level) { bytes, n ->
            if (r.level == 0 && c.role == TlsRole.Server) checkClientHello(bytes, n)
            if (r.level == 3) postHandshakeMessages.read(bytes, n)
            c.handshake.provide(r.level, bytes, n)
            c.tlsDirty = true
        }
    }

    private var clientHellos: TlsMessages? = null
    private var helloVersion = 0

    /**
     * RFC 9001 section 8.4: "A server SHOULD treat the receipt of a TLS ClientHello with a non-empty legacy_session_id
     * field as a connection error of type PROTOCOL_VIOLATION" (TLS would only fail the handshake later, on an alert). It holds
     * for every ClientHello of the Initial stream, the second one after a HelloRetryRequest included.
     */
    private fun checkClientHello(
        bytes: ByteArray,
        n: Int,
    ) {
        val messages = clientHellos ?: TlsMessages(HELLO_PREFIX, ::onClientHelloByte).also { clientHellos = it }
        messages.read(bytes, n)
    }

    private fun onClientHelloByte(
        type: Int,
        position: Int,
        value: Int,
    ) {
        if (position == 4) helloVersion = value shl 8
        if (position == 5) helloVersion += value
        if (position != HELLO_PREFIX - 1 || type != TLS_CLIENT_HELLO) return
        if (helloVersion == 0x0303 && value != 0) violation("ClientHello with a legacy_session_id")
    }

    /**
     * RFC 9001 section 6: "Endpoints MUST treat the receipt of a TLS KeyUpdate message as a connection error of type 0x010a,
     * equivalent to a fatal TLS alert of unexpected_message". Checked here, ahead of the TLS stack, so the rule holds whatever
     * [io.kuicksilver.tls.QuicCrypto] provides it (ksl's OpenSSL refuses one too).
     */
    private val postHandshakeMessages =
        TlsMessages(1) { type, _, _ ->
            if (type == TLS_KEY_UPDATE) {
                throw QuicWireException(TransportError.crypto(TLS_UNEXPECTED_MESSAGE), r.reader.frameType, "TLS KeyUpdate message")
            }
        }

    override fun newToken(
        token: PacketBuffer,
        off: Int,
        len: Int,
    ) {
        if (c.role == TlsRole.Server) violation("NEW_TOKEN from a client") // RFC 9000 section 19.7
        c.onNewToken(token, off, len)
    }

    // ---- glitches: frames that cost work and change nothing spend a token (RFC 9000 section 21.9); duplicate STREAM/CRYPTO data does not: an honest sender
    // retransmits what a lost ACK left unconfirmed (RFC 9002 section 6.2.4), and a 10 MiB transfer at 5% loss showed hundreds of such repeats ----
    override fun stream(
        id: Long,
        offset: Long,
        data: PacketBuffer,
        off: Int,
        len: Int,
        fin: Boolean,
    ) {
        if (c.streams.onStream(id, offset, data, off, len, fin)) progress = true
        if (r.inZeroRtt) c.streams.markReceivedEarly(id)
    }

    // RFC 9000 section 4.1: "A sender MUST ignore any MAX_STREAM_DATA or MAX_DATA frames that do not increase flow control limits", and
    // section 4.6 the same of MAX_STREAMS; such frames are what a retransmission or a reordering leaves. Ignored, and counted: section
    // 21.9 names "sending small increments to flow control limits" as abuse ([ControlAllowance])
    override fun maxData(max: Long) {
        if (c.streams.onMaxData(max) < TINY_RAISE) countUnproductive()
    }

    override fun maxStreamData(
        id: Long,
        max: Long,
    ) {
        if (c.streams.onMaxStreamData(id, max) < TINY_RAISE) countUnproductive()
    }

    override fun maxStreams(
        bidi: Boolean,
        max: Long,
    ) {
        c.streams.onMaxStreams(bidi, max)
        countUnproductive() // also one that raises the limit: each stream of ours that closes makes one due, and no more
    }

    /** The frames of the packet being processed that [ControlAllowance] counts, and the type of the last one. */
    private var unproductive = 0
    var lastUnproductive = 0L
        private set

    /** The packet carried new bytes or the end of a stream, or acknowledged an ack-eliciting packet of ours for the first time. */
    private var progress = false
    private var controlAllowance: ControlAllowance? = null

    fun startPacket() {
        unproductive = 0
        progress = false
    }

    private fun countUnproductive() {
        unproductive++
        lastUnproductive = r.reader.frameType
    }

    /**
     * How many of the packet's [unproductive] frames cost a glitch token (RFC 9000 section 21.9): none of [FREE_BESIDE_PROGRESS] in a
     * packet that moves the connection on (quiche puts a DATA_BLOCKED in almost every packet of a download), and of the others those
     * beyond the [ControlAllowance], whatever limits they name.
     */
    fun unproductiveBeyondAllowance(now: TimeMark): Int {
        val n = unproductive - if (progress) FREE_BESIDE_PROGRESS else 0
        if (n <= 0) return 0
        val allowance = controlAllowance ?: ControlAllowance().also { controlAllowance = it }
        return allowance.excess(now, n, c.streams.progress, c.streams.openStreams)
    }

    // a report below the limit we granted is answered with the current limit at once, but not again within an RTT, so a flood buys no
    // more than one small frame of each kind (and for each stream) per RTT
    override fun dataBlocked(limit: Long) {
        countUnproductive()
        c.streams.onDataBlocked(limit, r.now, c.rtt.smoothed)
    }

    override fun streamDataBlocked(
        id: Long,
        limit: Long,
    ) {
        countUnproductive()
        c.streams.onStreamDataBlocked(id, limit, r.now, c.rtt.smoothed)
    }

    override fun streamsBlocked(
        bidi: Boolean,
        limit: Long,
    ) {
        countUnproductive()
        c.streams.onStreamsBlocked(bidi, limit, r.now, c.rtt.smoothed)
    }

    override fun newConnectionId(
        seq: Long,
        retirePriorTo: Long,
        cid: PacketBuffer,
        cidOff: Int,
        cidLen: Int,
        resetTokenOff: Int,
    ) {
        c.onNewConnectionId(seq, retirePriorTo, cid, cidOff, cidLen, resetTokenOff)
    }

    override fun retireConnectionId(seq: Long) {
        // RFC 9000 section 19.16: the sequence number "MUST NOT refer to the Destination Connection ID field of the packet in which
        // the frame is contained. The peer MAY treat this as a connection error of type PROTOCOL_VIOLATION" (ngtcp2, quic-go,
        // picoquic); looked up only for this rare frame
        if (r.packetDcidSeq() == seq) violation("RETIRE_CONNECTION_ID for the packet's own Destination Connection ID")
        c.onRetireConnectionId(seq)
    }

    override fun pathChallenge(data: Long) {
        c.onPathChallenge(data, r.socket, r.from!!)
    }

    override fun pathResponse(data: Long) {
        c.onPathResponse(data)
    }

    override fun connectionClose(
        application: Boolean,
        code: Long,
        frameType: Long,
        reason: PacketBuffer,
        off: Int,
        len: Int,
    ) {
        val bytes = ByteArray(minOf(len, 1024))
        reason.copyTo(bytes, off, 0, bytes.size)
        c.peerClosed(application, code, frameType, bytes)
    }

    override fun handshakeDone() {
        if (c.role == TlsRole.Server) violation("HANDSHAKE_DONE from a client")
        // RFC 9000 section 19.20: "Servers MUST NOT send a HANDSHAKE_DONE frame before completing the handshake", which for
        // a server is the client's Finished (RFC 9001 section 4.1.2). While our own handshake has not completed we have sent
        // no Finished, so the frame cannot be true. Taken, it confirmed a handshake that then never completed: the connection
        // left the handshake state and its timer with no event for the application. ngtcp2 and picoquic close the same way
        if (c.state == ConnectionState.Handshaking) violation("HANDSHAKE_DONE before the handshake completed")
        if (!c.handshakeDoneReceived) {
            c.handshakeDoneReceived = true
            c.confirmHandshake()
        }
    }

    override fun datagram(
        data: PacketBuffer,
        off: Int,
        len: Int,
    ) {
        val max = c.config.maxDatagramFrameSize
        if (max == 0L) violation("DATAGRAM frame without max_datagram_frame_size")
        val lengthField =
            if (r.reader.frameType == 0x31L) {
                io.kuicksilver.quic.wire.VarInt
                    .size(len.toLong())
            } else {
                0 // type 0x30 has no Length field
            }
        // RFC 9221 section 3: the whole frame, header included
        if (len + 1 + lengthField > max) violation("DATAGRAM frame larger than our max_datagram_frame_size $max")
        c.onDatagramFrame(data, off, len)
    }

    private companion object {
        /** One blocked report of each kind, or one limit of each kind, beside the data or the new acknowledgement of a packet. */
        const val FREE_BESIDE_PROGRESS = 3

        /**
         * A MAX_DATA or MAX_STREAM_DATA that raises its limit by fewer bytes is tiny, as in HTTP/2 (`H2ConnectionCore.TINY_CREDIT`):
         * quic-go, ngtcp2, quinn and msquic wait for an eighth of the window or more, or credit one STREAM frame of ours.
         */
        const val TINY_RAISE = 1_024
    }
}

/**
 * The frames of a packet that reaches a closing connection (RFC 9000 section 10.2.1): only the peer's CONNECTION_CLOSE is acted on
 * (section 10.2.2, the move to draining), and on a client a NEW_TOKEN, kept for the next connection to the server (a client that
 * closes right after the handshake would otherwise lose the token the server sent with HANDSHAKE_DONE; at most
 * `ConnectionCore.NEW_TOKENS_KEPT`, as before the close). STREAM data, CID and path frames, ACKs and the rest are parsed (a malformed
 * frame ends the scan) and dropped, so a peer that keeps sending after our close costs no buffering, no state and no events.
 */
internal class ClosingFrames(
    private val c: ConnectionCore,
) : FrameHandler {
    override fun padding(count: Int) {}

    override fun ping() {}

    override fun ack(ack: AckFrameView) {}

    override fun resetStream(
        id: Long,
        code: Long,
        finalSize: Long,
    ) {}

    override fun stopSending(
        id: Long,
        code: Long,
    ) {}

    override fun resetStreamAt(
        id: Long,
        code: Long,
        finalSize: Long,
        reliableSize: Long,
    ) {}

    override fun crypto(
        offset: Long,
        data: PacketBuffer,
        off: Int,
        len: Int,
    ) {}

    override fun newToken(
        token: PacketBuffer,
        off: Int,
        len: Int,
    ) {
        if (c.role == TlsRole.Client) c.onNewToken(token, off, len)
    }

    override fun stream(
        id: Long,
        offset: Long,
        data: PacketBuffer,
        off: Int,
        len: Int,
        fin: Boolean,
    ) {}

    override fun maxData(max: Long) {}

    override fun maxStreamData(
        id: Long,
        max: Long,
    ) {}

    override fun maxStreams(
        bidi: Boolean,
        max: Long,
    ) {}

    override fun dataBlocked(limit: Long) {}

    override fun streamDataBlocked(
        id: Long,
        limit: Long,
    ) {}

    override fun streamsBlocked(
        bidi: Boolean,
        limit: Long,
    ) {}

    override fun newConnectionId(
        seq: Long,
        retirePriorTo: Long,
        cid: PacketBuffer,
        cidOff: Int,
        cidLen: Int,
        resetTokenOff: Int,
    ) {}

    override fun retireConnectionId(seq: Long) {}

    override fun pathChallenge(data: Long) {}

    override fun pathResponse(data: Long) {}

    override fun connectionClose(
        application: Boolean,
        code: Long,
        frameType: Long,
        reason: PacketBuffer,
        off: Int,
        len: Int,
    ) {
        val bytes = ByteArray(minOf(len, 1024))
        reason.copyTo(bytes, off, 0, bytes.size)
        c.peerClosed(application, code, frameType, bytes)
    }

    override fun handshakeDone() {}

    override fun datagram(
        data: PacketBuffer,
        off: Int,
        len: Int,
    ) {}
}
