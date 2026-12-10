// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.quic.core

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.recovery.SpaceId
import io.kuicksilver.quic.wire.AckFrameView
import io.kuicksilver.quic.wire.FrameHandler
import io.kuicksilver.quic.wire.QuicWireException
import io.kuicksilver.tls.TlsRole

/** Frame dispatch of the receive path: each decoded frame of a [PacketReceiver] packet goes to its handler in the connection (RFC 9000 section 12.4). */

/** Handshake header, legacy_version, random and the legacy_session_id length byte of a ClientHello. */
private const val HELLO_PREFIX = 39

/** HandshakeType key_update (RFC 8446 section 4). */
private const val TLS_KEY_UPDATE = 24

/** AlertDescription unexpected_message (RFC 8446 section 6). */
private const val TLS_UNEXPECTED_MESSAGE = 10

@OptIn(ExperimentalKuicksilverApi::class)
internal class FrameDispatcher(
    private val c: ConnectionCore,
    private val r: PacketReceiver,
) : FrameHandler {
    private val lastStreamsBlocked = longArrayOf(-1L, -1L)

    private fun violation(msg: String): Nothing = throw QuicWireException(TransportError.PROTOCOL_VIOLATION, r.reader.frameType, msg)

    override fun padding(count: Int) {}

    override fun ping() {}

    override fun ack(ack: AckFrameView) {
        if (r.space == SpaceId.Application && c.role == TlsRole.Client) c.checkAckAfterRejection(ack)
        if (r.inOneRtt) c.keyPhase?.checkAckInPacket(ack.largest, r.reader.frameType)
        c.loss.onAck(r.space, ack, r.now, r.arrivedAt)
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
        // RFC 9002 section 6.2.3: "When a server receives an Initial packet containing duplicate CRYPTO data, it can assume the
        // client did not receive all of the server's CRYPTO data sent in Initial packets, or the client's estimated RTT is too
        // small"
        val repeated = r.level == 0 && c.role == TlsRole.Server && c.cryptoStreams.isRetransmission(0, offset, len)
        c.cryptoStreams.onData(r.level, offset, data, off, len, c.handshake.done)
        if (repeated) c.retransmitHandshakeEarly()
        // RFC 9369 section 4.1: the server sends CRYPTO only in the negotiated version, so a client's Initial CRYPTO fixes it
        if (r.level == 0 && c.role == TlsRole.Client) c.clientVersionFixed = true
        c.cryptoStreams.deliver(r.level) { bytes, n ->
            if (r.level == 0 && c.role == TlsRole.Server) checkClientHello(bytes, n)
            if (r.level == 3) checkPostHandshakeMessages(bytes, n)
            c.handshake.provide(r.level, bytes, n)
            c.tlsDirty = true
        }
    }

    private var helloPrefix: ByteArray? = ByteArray(HELLO_PREFIX)
    private var helloPrefixLength = 0

    /**
     * RFC 9001 section 8.4: "A server SHOULD treat the receipt of a TLS ClientHello with a non-empty legacy_session_id
     * field as a connection error of type PROTOCOL_VIOLATION" (TLS would only fail the handshake later, on an alert).
     * The length byte follows the handshake header (4), legacy_version 0x0303 (2) and random (32); the first 39 bytes
     * of the Initial stream are collected until they are all there.
     */
    private fun checkClientHello(
        bytes: ByteArray,
        n: Int,
    ) {
        val prefix = helloPrefix ?: return
        val take = minOf(n, HELLO_PREFIX - helloPrefixLength)
        bytes.copyInto(prefix, helloPrefixLength, 0, take)
        helloPrefixLength += take
        if (helloPrefixLength < HELLO_PREFIX) return
        helloPrefix = null
        val tlsClientHello = prefix[0].toInt() == 1 && prefix[4].toInt() == 3 && prefix[5].toInt() == 3
        if (tlsClientHello && prefix[HELLO_PREFIX - 1].toInt() != 0) violation("ClientHello with a legacy_session_id")
    }

    // the 1-RTT CRYPTO stream as TLS handshake messages (RFC 8446 section 4: a type byte and a 24-bit length): header bytes still
    // missing, the length being read, and the body bytes left of the current message
    private var messageHeaderLeft = 4
    private var messageLength = 0
    private var messageBodyLeft = 0

    /**
     * RFC 9001 section 6: "Endpoints MUST treat the receipt of a TLS KeyUpdate message as a connection error of type 0x010a,
     * equivalent to a fatal TLS alert of unexpected_message". Checked here, ahead of the TLS stack, so the rule holds whatever
     * [io.kuicksilver.tls.QuicCrypto] provides it (ksl's OpenSSL refuses one too); the bytes arrive in order and may break anywhere.
     */
    private fun checkPostHandshakeMessages(
        bytes: ByteArray,
        n: Int,
    ) {
        var i = 0
        while (i < n) {
            if (messageBodyLeft > 0) {
                val skip = minOf(messageBodyLeft, n - i)
                messageBodyLeft -= skip
                i += skip
                continue
            }
            val b = bytes[i++].toInt() and 0xff
            if (messageHeaderLeft == 4) {
                if (b == TLS_KEY_UPDATE) {
                    throw QuicWireException(TransportError.crypto(TLS_UNEXPECTED_MESSAGE), r.reader.frameType, "TLS KeyUpdate message")
                }
                messageLength = 0
            } else {
                messageLength = (messageLength shl 8) or b
            }
            if (--messageHeaderLeft == 0) {
                messageHeaderLeft = 4
                messageBodyLeft = messageLength
            }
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
        c.streams.onStream(id, offset, data, off, len, fin)
        if (r.inZeroRtt) c.streams.markReceivedEarly(id)
    }

    // a MAX_DATA / MAX_STREAM_DATA / MAX_STREAMS that raises nothing is an honest retransmission or reordering (quic-go repeats MAX_STREAMS per packet until acknowledged: 1040 of them in one multiplexing run); it costs nothing and spends nothing
    override fun maxData(max: Long) {
        c.streams.onMaxData(max)
    }

    override fun maxStreamData(
        id: Long,
        max: Long,
    ) {
        c.streams.onMaxStreamData(id, max)
    }

    override fun maxStreams(
        bidi: Boolean,
        max: Long,
    ) {
        c.streams.onMaxStreams(bidi, max)
    }

    // a stale DATA_BLOCKED / STREAM_DATA_BLOCKED is answered with the current limit at once, at most once per RTT, so a flood
    // buys at most one small frame per RTT; an unanswered repeat spends no glitch token: quiche repeats DATA_BLOCKED in almost
    // every packet of a download, as quic-go repeats MAX_STREAMS
    override fun dataBlocked(limit: Long) {
        c.streams.onDataBlocked(limit, r.now, c.rtt.smoothed)
    }

    override fun streamDataBlocked(
        id: Long,
        limit: Long,
    ) {
        c.streams.onStreamDataBlocked(id, limit, r.now, c.rtt.smoothed)
    }

    override fun streamsBlocked(
        bidi: Boolean,
        limit: Long,
    ) {
        val i = if (bidi) 0 else 1
        if (limit ==
            lastStreamsBlocked[i]
        ) {
            c.glitch(r.reader.frameType)
        }
        lastStreamsBlocked[i] = limit
        c.streams.onStreamsBlocked(bidi, limit)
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
        c.onPathChallenge(data, r.socket, r.from!!, r.datagramLength)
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
