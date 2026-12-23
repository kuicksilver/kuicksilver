// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class)

package io.kuicksilver.quic.core

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.endpoint.FreshStart
import io.kuicksilver.quic.endpoint.SipHash
import io.kuicksilver.quic.endpoint.ZeroRttReplayRegister
import io.kuicksilver.quic.wire.AckFrameView
import io.kuicksilver.quic.wire.QuicWireException
import io.kuicksilver.quic.wire.TransportParameters
import io.kuicksilver.quic.wire.TransportParametersCodec
import io.kuicksilver.quic.wire.WireWriter
import io.kuicksilver.tls.Aead
import io.kuicksilver.tls.EarlyDataAdmission
import io.kuicksilver.tls.EarlyDataState
import io.kuicksilver.tls.QuicSessionTicket
import io.kuicksilver.tls.TlsRole

// 0-RTT in the core (RFC 9000 sections 4.6.1, 7.4.1; RFC 9001 sections 4.6, 4.9.3; ADR-0015): the client's remembered
// transport parameters, acceptance and rejection, and the server's early-data context and replay register.

/**
 * A server's 0-RTT setup: [context] binds tickets to this configuration (RFC 9001 section 4.6.3), [register] is the
 * replay register (RFC 9846 section 8.2; the process's one in production) and [clock] the time it is kept in (the
 * process's monotonic clock in production; null: the connection's clock, for tests in virtual time) and [wallClock] the
 * wall clock in milliseconds OpenSSL judges ticket ages by (null: [clock]'s, no steps). [freshStart]: the process's start,
 * when its ticket keys are not its own alone; null when no other process can have accepted a ticket of them.
 */
internal class ServerEarlyData(
    val context: ByteArray,
    val register: ZeroRttReplayRegister,
    val clock: (() -> io.kuicksilver.quic.TimeMark)? = null,
    val wallClock: (() -> Long)? = null,
    val freshStart: FreshStart? = null,
) {
    companion object {
        /**
         * The context: the ALPN list, the transport parameters a client may rely on in 0-RTT (RFC 9000 section 7.4.1:
         * the limits, idle timeout, `max_udp_payload_size`, `disable_active_migration`, `max_datagram_frame_size`,
         * `reset_stream_at`) and the application's blob (HTTP/3 SETTINGS), as two SipHash-64 values. The ticket is encrypted and authenticated, so the
         * digest only has to tell configurations apart; any change refuses 0-RTT once.
         */
        fun of(
            quic: QuicConfig,
            alpn: List<String>,
            application: ByteArray?,
            register: ZeroRttReplayRegister,
            clock: (() -> io.kuicksilver.quic.TimeMark)? = null,
            wallClock: (() -> Long)? = null,
            freshStart: FreshStart? = null,
        ): ServerEarlyData {
            val b = PacketBuffer.allocate(512 + (application?.size ?: 0))
            try {
                val w = WireWriter(b, 0, b.capacity)
                for (a in alpn) {
                    val bytes = a.encodeToByteArray()
                    w.varint(bytes.size.toLong())
                    w.bytes(bytes, 0, bytes.size)
                }
                w.varint(quic.initialConnectionWindow)
                w.varint(quic.initialStreamWindow)
                w.varint(quic.maxBidiStreams)
                w.varint(quic.maxUniStreams)
                w.varint(quic.activeConnectionIdLimit.toLong())
                w.varint(quic.maxIdleTimeout.inWholeMilliseconds)
                w.varint(quic.maxUdpPayloadSize.toLong())
                w.varint(if (quic.allowMigration) 0 else 1)
                w.varint(quic.maxDatagramFrameSize)
                // draft-ietf-quic-reliable-stream-reset section 3: a server that accepts 0-RTT "MUST NOT disable this extension"
                w.varint(if (quic.resetStreamAt) 1 else 0)
                val app = application ?: ByteArray(0)
                w.varint(app.size.toLong())
                w.bytes(app, 0, app.size)
                val n = w.pos
                val ctx = ByteArray(16)
                val h0 = SipHash.hash24(0x6b75696b73696c76L, 0x30727474636f6e74L, b, 0, n)
                val h1 = SipHash.hash24(0x0123456789abcdefL, 0x7fedcba987654321L, b, 0, n)
                for (i in 0 until 8) {
                    ctx[i] = (h0 ushr (8 * i)).toByte()
                    ctx[8 + i] = (h1 ushr (8 * i)).toByte()
                }
                return ServerEarlyData(ctx, register, clock, wallClock, freshStart)
            } finally {
                b.close()
            }
        }
    }
}

/**
 * What a ticket remembers: the QUIC version of the connection that received it (RFC 9369 section 5: the negotiated one),
 * the negotiated ALPN, the server's encoded transport parameters and what the application keeps with them (HTTP/3: the
 * server's SETTINGS, RFC 9114 section 7.2.4.2), as `[version u32][alpn length u8][alpn][parameters length u32][parameters]
 * [application]`.
 */
internal fun rememberedBlob(
    version: Int,
    alpn: String?,
    tp: ByteArray,
    application: ByteArray? = null,
): ByteArray {
    val a = (alpn ?: "").encodeToByteArray()
    val v = byteArrayOf((version ushr 24).toByte(), (version ushr 16).toByte(), (version ushr 8).toByte(), version.toByte())
    val n = tp.size
    val len = byteArrayOf((n ushr 24).toByte(), (n ushr 16).toByte(), (n ushr 8).toByte(), n.toByte())
    return v + byteArrayOf(a.size.toByte()) + a + len + tp + (application ?: ByteArray(0))
}

internal fun rememberedVersion(blob: ByteArray): Int =
    ((blob[0].toInt() and 0xff) shl 24) or ((blob[1].toInt() and 0xff) shl 16) or ((blob[2].toInt() and 0xff) shl 8) or
        (blob[3].toInt() and 0xff)

internal fun rememberedAlpn(blob: ByteArray): String = blob.decodeToString(5, 5 + (blob[4].toInt() and 0xff))

/** Where the parameters' length sits, and the length, or null when [blob] is too short for them. */
private fun tpBounds(blob: ByteArray): IntRange? {
    if (blob.size < 5) return null
    val at = 5 + (blob[4].toInt() and 0xff)
    if (at + 4 > blob.size) return null
    val n =
        ((blob[at].toInt() and 0xff) shl 24) or ((blob[at + 1].toInt() and 0xff) shl 16) or
            ((blob[at + 2].toInt() and 0xff) shl 8) or (blob[at + 3].toInt() and 0xff)
    if (n < 0 || n > blob.size - at - 4) return null // at + 4 + n would overflow Int for a length near 2^31
    return (at + 4) until (at + 4 + n)
}

internal fun rememberedTp(blob: ByteArray): ByteArray = blob.copyOfRange(tpBounds(blob)!!.first, tpBounds(blob)!!.last + 1)

/** What the application keeps with the ticket ([rememberedBlob]); null when nothing (or no well-formed blob). */
internal fun rememberedApplication(blob: ByteArray): ByteArray? {
    val r = tpBounds(blob) ?: return null
    val from = r.last + 1
    return if (from >= blob.size) null else blob.copyOfRange(from, blob.size)
}

/**
 * The version, ALPN and server transport parameters a ticket remembers ([rememberedBlob]), or null when [blob] does not
 * hold them.
 */
internal fun rememberedParameters(blob: ByteArray): Triple<Int, String, TransportParameters>? {
    tpBounds(blob) ?: return null // the application can set the blob
    val tp =
        try {
            TransportParametersCodec.decode(rememberedTp(blob), TlsRole.Server)
        } catch (_: QuicWireException) {
            return null
        }
    return Triple(rememberedVersion(blob), rememberedAlpn(blob), tp)
}

internal fun withTp(
    blob: ByteArray,
    tp: ByteArray,
): ByteArray = rememberedBlob(rememberedVersion(blob), rememberedAlpn(blob), tp, rememberedApplication(blob))

/**
 * [blob] with [application] kept after its parameters, or null when [blob] is no blob of ours (`remembered` is public:
 * an application may have set anything there), which is then left as it is.
 */
internal fun withApplication(
    blob: ByteArray,
    application: ByteArray?,
): ByteArray? {
    tpBounds(blob) ?: return null
    return rememberedBlob(rememberedVersion(blob), rememberedAlpn(blob), rememberedTp(blob), application)
}

/** Server: hands the TLS session the context and an admission backed by the replay register at its clock. */
internal fun ConnectionCore.enableServerEarlyData(early: ServerEarlyData) {
    val core = this
    handshake.session.enableEarlyData(
        early.context,
        object : EarlyDataAdmission {
            override fun admit(ticketId: ByteArray): Boolean {
                val now = early.clock?.invoke() ?: core.now
                val wall = early.wallClock?.invoke() ?: (now.nanos / 1_000_000)
                if (early.freshStart?.overlapsWindow(now, wall) == true) return false
                return early.register.admit(ticketId, now, wall)
            }

            override fun release(ticketId: ByteArray) = early.register.release(ticketId)
        },
    )
}

/**
 * Client, before the first [ConnectionCore.poll]: resumes [ticket] and, when it allows early data and remembers the
 * server's transport parameters, applies them as the limits of 0-RTT (RFC 9000 section 7.4.1). True when 0-RTT is on. A
 * ticket from a connection of another QUIC version than ours is closed unused (RFC 9369 section 5).
 */
internal fun ConnectionCore.useTicket(ticket: QuicSessionTicket): Boolean {
    check(role == TlsRole.Client && earlyMode != EarlyDataState.Disabled) { "0-RTT needs a client core with early data" }
    val blob = ticket.remembered
    val stored = blob?.let { rememberedParameters(it) }
    // RFC 9369 section 5: "Clients MUST NOT use a session ticket ... from a QUIC version 1 connection to initiate a QUIC
    // version 2 connection, and vice versa": a ticket of another version is not resumed at all
    if (stored != null && stored.first != version.version) {
        ticket.close()
        return false
    }
    if (!handshake.session.resume(ticket)) return false
    resumptionOffered = true
    if (stored == null) return false
    val (_, alpn, tp) = stored
    if (!handshake.session.enableEarlyData(null, null)) return false
    remembered = tp
    streams.zeroRttPending = true
    rememberedAlpn = alpn
    rememberedApplication = blob.let(::rememberedApplication)
    // section 7.4.1: never the remembered ack_delay_exponent, max_ack_delay, connection IDs, preferred_address or reset token
    streams.applyPeerParameters(
        tp.initialMaxStreamDataBidiLocal,
        tp.initialMaxStreamDataBidiRemote,
        tp.initialMaxStreamDataUni,
        tp.initialMaxStreamsBidi,
        tp.initialMaxStreamsUni,
    )
    streams.onMaxData(tp.initialMaxData)
    streams.peerResetStreamAt = tp.resetStreamAt && config.resetStreamAt // the remembered offer; the new one from 1-RTT on
    applyPeerMaxUdpPayloadSize() // the remembered max_udp_payload_size bounds the 0-RTT flight and the Initials with it
    return true
}

/**
 * The connection may still send 0-RTT packets: a 0-RTT write key, no 1-RTT one yet, and the key below its AEAD confidentiality
 * limit. RFC 9001 section 6.6: "If the total number of encrypted packets with the same key exceeds the confidentiality
 * limit for the selected AEAD, the endpoint MUST stop using those keys"; a key update, the way on for 1-RTT, does not exist
 * for early data (RFC 9846 section 5.5: "implementations MUST NOT exceed the limits when sending early data"). What is left
 * waits for 1-RTT.
 */
internal val ConnectionCore.zeroRttWritable: Boolean get() = writeKeys[1] != null && writeKeys[3] == null && !zeroRttLimitReached

/** The 0-RTT key sealed as many packets as its AEAD allows (AES-GCM 2^23; ChaCha20's 2^62 is out of reach). */
private val ConnectionCore.zeroRttLimitReached: Boolean get() {
    val key = writeKeys[1] ?: return false
    if (key.aead == Aead.CHACHA20_POLY1305) return false
    return zeroRttPacketsSealed >= (testZeroRttConfidentialityLimit ?: config.limits.confidentialityLimitAesGcm)
}

/**
 * Client, at handshake completion: the server's answer to our 0-RTT (RFC 9001 section 4.6.2). Accepted: the new limits
 * and max_datagram_frame_size must not be lower than the remembered ones (RFC 9000 section 7.4.1, RFC 9221 section 3;
 * PROTOCOL_VIOLATION, as quic-go). Rejected: "all connection characteristics that the client assumed might be incorrect
 * ... The client therefore MUST reset the state of all streams" (section 4.6.2). The 0-RTT packets leave flight without a
 * congestion signal, nothing they carried for a stream is sent again, every stream we opened is dropped (the runtime fails
 * it with [QuicException.StreamError.EarlyDataRejected]) and the server's new limits replace the remembered ones; the
 * application decides what to send again, as ngtcp2 and quic-go leave it to theirs. Under [EarlyDataState.Required], or when the handshake chose
 * another ALPN than the ticket's, the connection closes with [QuicException.ConnectionLost.ZeroRttRejected] instead.
 */
internal fun ConnectionCore.settleZeroRtt() {
    val old = remembered ?: return
    remembered = null
    // onHandshakeDone requires the peer's transport parameters first (requirePeerTransportParameters): every path from here
    // settles what was held for the answer exactly once
    val tp = checkNotNull(peerTp) { "0-RTT answer without the server's transport parameters" }
    val accepted = handshake.session.earlyDataAccepted == true
    earlyAccepted = accepted
    if (accepted) {
        val lower =
            tp.activeConnectionIdLimit < old.activeConnectionIdLimit ||
                tp.initialMaxData < old.initialMaxData ||
                tp.initialMaxStreamDataBidiLocal < old.initialMaxStreamDataBidiLocal ||
                tp.initialMaxStreamDataBidiRemote < old.initialMaxStreamDataBidiRemote ||
                tp.initialMaxStreamDataUni < old.initialMaxStreamDataUni ||
                tp.initialMaxStreamsBidi < old.initialMaxStreamsBidi ||
                tp.initialMaxStreamsUni < old.initialMaxStreamsUni ||
                // RFC 9221 section 3: the ticket stores max_datagram_frame_size, so a smaller one is a PROTOCOL_VIOLATION as well
                tp.maxDatagramFrameSize < old.maxDatagramFrameSize ||
                // a remembered reset_stream_at the server dropped is a lower capability too (quic-go treats it so)
                (old.resetStreamAt && !tp.resetStreamAt)
        if (lower) {
            // the connection fails: the streams of the 0-RTT data fail with it, what was held for the answer never reported
            streams.settleHeldUntilAnswer(false)
            fail(TransportError.PROTOCOL_VIOLATION, 0, "server accepted 0-RTT with transport parameters below the remembered ones", null)
            return
        }
        // what was held for the answer stands now (the final sizes of streams sent in 0-RTT), reported in order
        streams.settleHeldUntilAnswer(true)
        // section 7.4.1: the new limits apply from 1-RTT on, also to the streams opened in 0-RTT
        applyPeerLimits(tp)
        streams.raiseLocalSendLimits(tp.initialMaxStreamDataBidiRemote, tp.initialMaxStreamDataUni)
        return
    }
    // rejected: the streams sent in 0-RTT go (below, or with the connection), what was held for the answer never stood
    streams.settleHeldUntilAnswer(false)
    val goOn = earlyMode != EarlyDataState.Required && (rememberedAlpn ?: "") == (negotiatedAlpn ?: "")
    // connection-level frames (MAX_DATA, MAX_STREAMS) go again with their current values; stream data never
    discardZeroRttPackets { p -> if (goOn) streams.onConnectionFramesLost(p.frames) }
    if (!goOn) {
        closeZeroRttRejected()
        return
    }
    applyPeerLimits(tp)
    streams.resetForRejectedZeroRtt(tp.initialMaxData, tp.initialMaxStreamsBidi, tp.initialMaxStreamsUni)
    events += ConnectionEvent.EarlyDataRejected
}

/**
 * Client, an ACK frame of the Application space: after the server rejected our 0-RTT, an acknowledgment of a 0-RTT packet is a
 * PROTOCOL_VIOLATION (RFC 9001 section 4.6.2: "a client SHOULD treat receipt of an acknowledgment for a 0-RTT packet as a connection
 * error of type PROTOCOL_VIOLATION, if it is able to detect the condition"). Every 0-RTT packet numbers below every 1-RTT one (0-RTT
 * stops once the 1-RTT key exists, [zeroRttWritable]), so the range from the first to the last 0-RTT packet holds no other.
 */
internal fun ConnectionCore.checkAckAfterRejection(ack: AckFrameView) {
    if (earlyAccepted != false || zeroRttLastPn < 0) return
    for (i in 0 until ack.rangeCount) {
        if (ack.smallest(i) <= zeroRttLastPn && ack.largest(i) >= zeroRttFirstPn) {
            throw QuicWireException(TransportError.PROTOCOL_VIOLATION, 0x02, "acknowledgment of a 0-RTT packet after 0-RTT was rejected")
        }
    }
}

/** Closes with NO_ERROR locally reported as [QuicException.ConnectionLost.ZeroRttRejected]. */
internal fun ConnectionCore.closeZeroRttRejected() {
    val reason = "0-RTT rejected".encodeToByteArray()
    closeFrame = ConnectionCore.CloseFrame(false, TransportError.NO_ERROR, 0, reason)
    enterClosing(QuicException.ConnectionLost.ZeroRttRejected())
}

/** Server: the first 1-RTT packet arrived; the 0-RTT read key goes within 3 PTO (RFC 9001 section 4.9.3). */
internal fun ConnectionCore.onFirstOneRttFromClient() {
    if (role != TlsRole.Server || readKeys[1] == null || zeroRttReadDiscardAt != io.kuicksilver.quic.TimeMark.NEVER) return
    zeroRttReadDiscardAt = now + pto() * 3
}

internal fun ConnectionCore.discardZeroRttKeys() {
    readKeys[1]?.close()
    readKeys[1] = null
    writeKeys[1]?.close()
    writeKeys[1] = null
    zeroRttReadDiscardAt = io.kuicksilver.quic.TimeMark.NEVER
    receiver.dropBufferedLevel(1)
}
