// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.quic.core

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.PathId
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.VersionProfile
import io.kuicksilver.quic.crypto.PacketProtection
import io.kuicksilver.quic.recovery.SpaceId
import io.kuicksilver.quic.stream.ReassemblyFull
import io.kuicksilver.quic.wire.AckFrameView
import io.kuicksilver.quic.wire.FrameDecoder
import io.kuicksilver.quic.wire.PacketHeaderCodec
import io.kuicksilver.quic.wire.PacketHeaderView
import io.kuicksilver.quic.wire.PacketType
import io.kuicksilver.quic.wire.QuicWireException
import io.kuicksilver.quic.wire.VersionNegotiationPacket
import io.kuicksilver.quic.wire.WireReader
import io.kuicksilver.tls.TlsRole

/** The reader's buffer until the first packet: one for the process, since nothing closes a receiver. */
private val NO_PACKET = PacketBuffer.allocate(1)

/** The receive path of a connection: header parsing, key selection, decryption, frames handed to [FrameDispatcher] (RFC 9000 sections 12–13). */
@OptIn(ExperimentalKuicksilverApi::class)
internal class PacketReceiver(
    private val c: ConnectionCore,
) {
    internal companion object {
        /**
         * The largest Retry token a client takes (RFC 9000 sections 17.2.5.2, 14.1): with 20-byte connection IDs its Initial still
         * leaves room for CRYPTO in 1200 bytes. A larger token cannot be sent, so its Retry is dropped.
         */
        const val MAX_RETRY_TOKEN = 1024

        private const val FIRST_NONE = 0
        private const val FIRST_HANDLED = 1
        private const val FIRST_FAILED = 2

        /** Ours but no longer to be opened (its space's keys are gone): checked as section 10.3.1 asks, no invalid reset. */
        private const val FIRST_STALE = 3

        private const val OUTCOME_NONE = 0
        private const val OUTCOME_DUPLICATE = 1
        private const val OUTCOME_DISCARDED_SPACE = 2

        /** Authenticated, but it reached the server's original address after the connection moved to its preferred one. */
        private const val OUTCOME_LEFT_ADDRESS = 3

        /** Authenticated, from a new client address the server did not take (`ConnectionCore.admitsPacketFrom`): dropped unprocessed. */
        private const val OUTCOME_PATH_REFUSED = 4
    }

    private val hv = PacketHeaderView()
    private val mask = ByteArray(5)
    private val ackView = AckFrameView()
    private val frames = FrameDispatcher(c, this)
    private val closingFrames = ClosingFrames(c)
    internal val reader = WireReader(NO_PACKET, 0, 0)
    internal var now = TimeMark(0)

    /** A CRYPTO frame of the packet being processed, an Initial, brought data we did not have; cleared before each packet's frames. */
    var newInitialCrypto = false

    /**
     * When the packet being processed arrived: [now], or for a packet held for its keys and fed again ([replayBuffered]) the
     * time it came in. An ACK it carries is an RTT sample from then: the wait for keys is a local delay (RFC 9002 section 5.3). Its
     * own acknowledgement counts its ACK Delay from then (RFC 9000 section 13.2.5).
     */
    internal var arrivedAt = TimeMark(0)
    internal var space = SpaceId.Initial
    private var packetType = PacketType.Initial
    internal var level = 0

    /** A packet held for its keys, with the context of the datagram it arrived in (restored when it is fed again). */
    private class Buffered(
        val level: Int,
        val bytes: ByteArray,
        val from: InetSocketAddress,
        val socket: PathId,
        val local: InetSocketAddress?,
        val ecn: io.kuicksilver.quic.Ecn,
        val datagramLength: Int,
        val arrivedAt: TimeMark,
        val seq: Long,
        var credited: Boolean,
    )

    private val buffered = ArrayList<Buffered>()
    val bufferedCount: Int get() = buffered.size

    /** Bytes of packets held for keys that have not arrived yet. */
    val bufferedBytes: Long get() {
        var n = 0L
        for (b in buffered) n += b.bytes.size
        return n
    }

    internal var socket: PathId = PathId.Initial

    /** Our address the current datagram was sent to, when the socket reports it ([io.kuicksilver.quic.PacketBatch.localAddress]). */
    internal var local: InetSocketAddress? = null
    internal var from: InetSocketAddress? = null
    internal var datagramLength = 0

    /** The number of the packet being processed, once it was decrypted (-1 before). */
    internal var packetNumber = -1L

    /** Datagrams handed to [onDatagram] so far: tells packets of one datagram from those of the next. */
    internal var datagramSeq = 0L

    /** The datagram the packet being processed came in: [datagramSeq], or a held packet's own while it is fed again. */
    internal var creditSeq = 0L

    /**
     * The bytes of datagram [creditSeq] already count toward the anti-amplification budget of a path at its source: RFC 9000 section 8.1
     * counts each byte received from an address once, so a path made later for a packet of it (by the gate, or for a held packet fed
     * again once the path that held the address is gone) is not credited them again.
     */
    internal var datagramCredited = false

    /**
     * Initial or Handshake packets fed again by [replayBuffered] that counted toward a handshake-time move's accounting: none should
     * (see the call in processPacket), for the fuzz invariants.
     */
    internal var replayedHandshakeCounted = 0L

    /** The packets being fed again by [replayBuffered], whose datagrams [markDatagramCredited] may mark too. */
    private var replaying: List<Buffered>? = null

    /** Test probe: held packets are being fed again ([replayBuffered]), so the packet being processed was held, possibly from this datagram. */
    internal val replayingForTest: Boolean get() = replaying != null

    /** What a path made now for the packet being processed may be credited: the datagram's bytes, or nothing once they counted. */
    val datagramCredit: Int get() = if (datagramCredited) 0 else datagramLength

    /** The bytes of datagram [creditSeq] were credited to a path at its source: every packet of it, held or fed again, knows. */
    fun markDatagramCredited() {
        datagramCredited = true
        for (b in buffered) if (b.seq == creditSeq) b.credited = true
        replaying?.let { list -> for (b in list) if (b.seq == creditSeq) b.credited = true }
    }

    /**
     * Datagram [seq] was counted toward a handshake-time move's accounting of its address (`HandshakeCredit`, `HandshakeFallback`): its
     * held packets are no longer credited it when fed again on a path made later. The accounting goes to the path that takes the
     * address, or nowhere when it is thrown away (then the datagram counts for nothing, below what RFC 9000 section 8.1 allows).
     */
    fun markHeldCounted(seq: Long) {
        for (b in buffered) if (b.seq == seq) b.credited = true
        replaying?.let { list -> for (b in list) if (b.seq == seq) b.credited = true }
    }

    private var datagramEcn: io.kuicksilver.quic.Ecn = io.kuicksilver.quic.Ecn.NotEct

    /** The accounting of a received datagram without looking inside it. */
    fun countOnly(
        length: Int,
        from: InetSocketAddress,
        socket: PathId,
    ): Boolean {
        c.bytesReceived += length
        val p = c.paths.byRemote(socket, from) ?: return false
        p.amplification.onReceived(length) // per-path bytes; RFC 9000 sections 8.1 and 9.3.1: an unvalidated path has a 3x budget
        return true
    }

    fun onDatagram(
        data: PacketBuffer,
        length: Int,
        from: InetSocketAddress,
        socket: PathId,
        ecn: io.kuicksilver.quic.Ecn,
        now: TimeMark,
        local: InetSocketAddress? = null,
        arrivedAt: TimeMark = now,
    ) {
        this.now = now
        this.arrivedAt = arrivedAt
        this.socket = socket
        this.local = local
        this.from = from
        datagramLength = length
        datagramSeq++
        creditSeq = datagramSeq
        datagramCredited = false
        if (c.role == TlsRole.Client && c.paths.byRemote(socket, from) == null) {
            c.datagramsDropped++
            return
        } // RFC 9000 section 9: a client discards packets from an unknown server address
        datagramCredited = countOnly(length, from, socket)
        datagramEcn = ecn // a socket that cannot read marks delivers NotEct itself (ADR-0006)
        var off = 0
        // the first packet of the datagram: FIRST_NONE until one parsed, then whether it was handled (processed, held, or an
        // Initial discarded for the datagram's size) or failed (not associated, not opened)
        var first = FIRST_NONE
        var firstDcidOff = -1
        var firstDcidLen = 0
        while (off < length) {
            // the peer's CONNECTION_CLOSE in an earlier packet of this datagram ended the connection (RFC 9000 section
            // 10.2.2: a draining endpoint only waits out its period): the packets coalesced behind it are not processed
            if (c.state == ConnectionState.Draining || c.state == ConnectionState.Closed) break
            if (!PacketHeaderCodec.parse(data, off, length, c.localCid.length, hv)) break
            if (firstDcidOff < 0) {
                firstDcidOff = hv.dcidOff
                firstDcidLen = hv.dcidLen
            } else if (!sameBytes(data, firstDcidOff, firstDcidLen, hv.dcidOff, hv.dcidLen)) {
                // RFC 9000 section 12.2: "Receivers SHOULD ignore any subsequent packets with a different Destination Connection ID
                // than the first packet in the datagram"
                if (hv.packetEnd <= off) break
                off = hv.packetEnd
                continue
            }
            if (hv.isVersionNegotiation) {
                val offered = VersionNegotiationPacket.versions(data, hv.scidOff + hv.scidLen, length)
                if (offered != null && c.localCid.contentEquals(data, hv.dcidOff, hv.dcidLen) &&
                    c.odcid.contentEquals(data, hv.scidOff, hv.scidLen)
                ) {
                    c.onVersionNegotiation(offered)
                } else {
                    c.datagramsDropped++
                }
                return
            }
            if (hv.unsupportedVersion) break
            // RFC 9000 section 14.1: "A server MUST discard an Initial packet that is carried in a UDP datagram with a payload that is
            // smaller than ... 1200 bytes", wherever the Initial sits in the datagram
            if (hv.type == PacketType.Initial && c.role == TlsRole.Server && length < 1200) {
                if (first == FIRST_NONE) first = FIRST_HANDLED // associated and never tried: no reason to suspect a reset
                if (hv.packetEnd <= off) break
                off = hv.packetEnd
                continue
            }
            lastOutcome = OUTCOME_NONE
            c.packetStartedForTest?.invoke()
            val ok = processPacket(data, from)
            // a path made beside four for this packet gets its slot even when its frames did not all run (an error, a refusal)
            c.settleAdmitted()
            c.settleRetired()
            c.packetDoneForTest?.invoke()
            if (c.state == ConnectionState.Closed) return // ended by this packet (a switched server SCID): nothing more to read
            if (first == FIRST_NONE) {
                // a duplicate (or a packet from the address the connection left) was decrypted: the check may be skipped
                first =
                    if (ok || lastOutcome == OUTCOME_DUPLICATE || lastOutcome == OUTCOME_LEFT_ADDRESS ||
                        lastOutcome == OUTCOME_PATH_REFUSED
                    ) {
                        FIRST_HANDLED
                    } else if (lastOutcome == OUTCOME_DISCARDED_SPACE) {
                        FIRST_STALE
                    } else {
                        FIRST_FAILED
                    }
            }
            if (hv.packetEnd <= off) break
            off = hv.packetEnd
        }
        // RFC 9000 section 10.3.1: "Endpoints MAY skip this check if any packet from a datagram is successfully processed. However,
        // the comparison MUST be performed when the first packet in an incoming datagram either cannot be associated with a
        // connection or cannot be decrypted." A reset looks like an undecryptable packet, and "endpoints MUST treat any packet
        // ending in a valid stateless reset token as a Stateless Reset, as other QUIC versions might allow the use of a long header"
        // So the check follows the first packet: one that was handled leaves the datagram alone, whatever came after it
        // A first packet of a space whose keys are gone is ours, so a mismatch there is no invalid reset of the peer's
        if (first != FIRST_HANDLED && length >= io.kuicksilver.quic.endpoint.StatelessReset.MIN_SIZE) {
            c.checkStatelessReset(data, length, from, now, countInvalid = first != FIRST_STALE)
        }
    }

    private fun sameBytes(
        data: PacketBuffer,
        aOff: Int,
        aLen: Int,
        bOff: Int,
        bLen: Int,
    ): Boolean {
        if (aLen != bLen) return false
        for (i in 0 until aLen) if (data[aOff + i] != data[bOff + i]) return false
        return true
    }

    private fun matchesLocalCid(data: PacketBuffer): Boolean {
        if (c.localCid.contentEquals(data, hv.dcidOff, hv.dcidLen) || c.cids.localMatches(data, hv.dcidOff, hv.dcidLen)) return true
        if ((hv.type != PacketType.Initial && hv.type != PacketType.ZeroRtt) || c.role != TlsRole.Server) return false
        // RFC 9000 section 7.2: a client's Initials (and 0-RTT packets) carry the original DCID or, after a Retry, our Retry SCID
        return c.odcid.contentEquals(data, hv.dcidOff, hv.dcidLen) || c.retryScid?.contentEquals(data, hv.dcidOff, hv.dcidLen) == true
    }

    /** Why the last [processPacket] that returned false did so, where it matters to the Stateless Reset check. */
    private var lastOutcome = OUTCOME_NONE

    /** Returns true when the packet was decrypted and processed, or held until the server's handshake completes. */
    private fun processPacket(
        data: PacketBuffer,
        from: InetSocketAddress,
    ): Boolean {
        val type = hv.type ?: return false
        if (type == PacketType.Retry) {
            onRetry(data)
            return false
        }
        if (!matchesLocalCid(data)) return false
        // RFC 9000 section 7.2: "Once a client has received a valid Initial packet from the server, it MUST discard any subsequent packet it
        // receives on that connection with a different Source Connection ID": a long-header packet with another one is discarded before
        // any key is tried (a stranger's, or the ServerHello of an msquic server that answered first from a provisional SCID)
        if (c.role == TlsRole.Client && type != PacketType.OneRtt && remoteCidSet &&
            peerScid?.contentEquals(data, hv.scidOff, hv.scidLen) == false
        ) {
            c.datagramsDropped++
            // the handshake cannot complete once the server's handshake data comes from another SCID before any came from the fixed
            // one (msquic's provisional SCID, msquic#4905): end it now, not by the handshake timeout. Only an Initial that decrypts and
            // carries CRYPTO counts, and nothing is sent: the packet stays discarded (section 7.2) and a CONNECTION_CLOSE would go to
            // an ID nobody authenticated. A stranger's flight after the real ServerHello (serverCryptoSeen) is only discarded
            if (switchedServerHandshake(data, type)) {
                c.silentClose(
                    io.kuicksilver.quic.QuicException.ConnectionLost
                        .ServerConnectionIdChanged(c.resumptionOffered),
                )
            }
            return false
        }
        // the same section for a server: "A server MUST set the Destination Connection ID it uses for sending packets based on the
        // first received Initial packet. ... if subsequent Initial packets include a different Source Connection ID, they MUST be
        // discarded", before any key is tried. The connection was made from that first Initial, whose SCID is the ID it sends to
        if (c.role == TlsRole.Server && type == PacketType.Initial) {
            val first = clientScid ?: c.remoteCid.also { clientScid = it }
            if (!first.contentEquals(data, hv.scidOff, hv.scidLen)) {
                c.datagramsDropped++
                return false
            }
        }
        space =
            when (type) {
                PacketType.Initial -> SpaceId.Initial
                PacketType.Handshake -> SpaceId.Handshake
                else -> SpaceId.Application
            }
        level =
            when (type) {
                PacketType.Initial -> 0
                PacketType.ZeroRtt -> 1
                PacketType.Handshake -> 2
                else -> 3
            }
        packetType = type
        if (c.spaceDiscarded[space.ordinal]) {
            lastOutcome = OUTCOME_DISCARDED_SPACE
            return false
        }
        // RFC 9000 section 17.2/17.3.1: not a valid packet of this version unless we allowed it (RFC 9287)
        if (!hv.fixedBitSet && !c.config.greaseQuicBit) return false
        // section 17.2.2: a server Initial carries no token
        if (type == PacketType.Initial && c.role == TlsRole.Client && hv.tokenLen != 0) return false
        // the preferred socket carries 1-RTT packets of connections that moved there, nothing else (RFC 9000 section 9.6)
        if (socket == io.kuicksilver.quic.PREFERRED_SOCKET && type != PacketType.OneRtt) return false
        // migration off, or to loopback/link-local (threat-model 3.14)
        // (0-RTT as 1-RTT: either may come from another address, and neither is taken from one the server does not follow)
        if ((type == PacketType.OneRtt || type == PacketType.ZeroRtt) && c.role == TlsRole.Server && !c.path.isRemote(from) &&
            !c.migrationAllowedFrom(from)
        ) {
            return false
        }
        // RFC 9369 section 4.1: a server takes 0-RTT only in the original version, whatever the negotiated one
        if (type == PacketType.ZeroRtt && hv.version != c.originalVersion.version) return false
        // client: the Initial keys of another version are tried for this packet only; they stay once it authenticates
        // (RFC 9000 section 12.2: a packet that fails to decrypt is discarded and changes nothing)
        var switchedFrom: VersionProfile? = null
        if (type != PacketType.OneRtt && hv.version != c.version.version) {
            val profile = VersionProfile.of(hv.version) ?: return false
            if (c.role == TlsRole.Client) {
                // RFC 9369 section 4.1: only an Initial shows the negotiated version (Handshake packets use it from the start). A
                // Handshake packet that comes before the server's first Initial (reordered) switches nothing and waits below for
                // the Handshake keys, as any early packet; replayed then, it is taken in the negotiated version or dropped
                if (type == PacketType.Initial) {
                    val prev = c.version
                    if (!c.switchClientVersion(profile)) return false
                    switchedFrom = prev
                } else if (type != PacketType.Handshake || c.readKeys[2] != null) {
                    return false
                }
            } else if (!((type == PacketType.Initial || type == PacketType.ZeroRtt) && hv.version == c.originalVersion.version)) {
                return false
            }
        }
        val key =
            if (type == PacketType.Initial && c.role == TlsRole.Server && hv.version == c.originalVersion.version &&
                c.initialReadOriginal != null
            ) {
                c.initialReadOriginal
            } else {
                c.readKeys[level]
            }
        // RFC 9001 section 5.7: "a server MUST NOT process incoming 1-RTT protected packets before the TLS handshake is complete";
        // a TLS stack may hand it the 1-RTT read key before the client's Finished is verified (BoringSSL's QUIC API and
        // NullTlsSession do). Such packets "MAY be stored and later decrypted": they wait with those held for keys, until
        // onHandshakeDone replays them. A client in 0-RTT holds them too: the handshake's end settles the 0-RTT first (a
        // rejection resets every stream we opened and the limits, RFC 9001 section 4.6.2), so the server's 0.5-RTT frames
        // (its streams, MAX_DATA, MAX_STREAMS, ACKs of our 0-RTT packets) are read against the settled state, as ngtcp2's
        // client does (it buffers 1-RTT packets until its handshake completed)
        val beforeFinished =
            type == PacketType.OneRtt && c.state == ConnectionState.Handshaking &&
                (c.role == TlsRole.Server || c.remembered != null)
        if (key == null || beforeFinished) {
            // 0-RTT waits for its key only on a server that accepts it, and only until the handshake shows whether it was accepted
            if (type == PacketType.ZeroRtt &&
                (c.role != TlsRole.Server || c.serverEarly == null || c.state != ConnectionState.Handshaking)
            ) {
                return false
            }
            if (buffered.size >= c.config.limits.undecryptablePackets) {
                c.datagramsDropped++
                return false
            }
            val bytes = ByteArray(hv.packetEnd - hv.pnOffset + (hv.pnOffset - headerStart()))
            val start = headerStart()
            data.copyTo(bytes, start, 0, bytes.size)
            val counted = datagramCredited || c.handshakeCounted(from, creditSeq)
            buffered += Buffered(level, bytes, from, socket, local, datagramEcn, datagramLength, arrivedAt, creditSeq, counted)
            // a 1-RTT packet held for the handshake's end counts as handled: its datagram is no Stateless Reset candidate (RFC 9000
            // section 10.3.1; the client's reset tokens come in 1-RTT frames the server has not processed yet)
            return beforeFinished
        }
        val sp = c.loss.space(space)
        val kp = if (type == PacketType.OneRtt) c.keyPhase else null
        val pn: Long
        var phaseBit = false
        if (kp != null) {
            // RFC 9001 section 6: header protection first (its key never changes), then the Key Phase bit picks the AEAD key
            pn =
                PacketProtection.removeHeaderProtection(
                    data,
                    headerStart(),
                    hv.pnOffset,
                    hv.packetEnd,
                    sp.ack.largestReceived,
                    kp.hpRead,
                    mask,
                )
            if (pn < 0) return false
            val bit = data[headerStart()].toInt() and 0x04 != 0
            phaseBit = bit
            val aead = kp.readKey(bit, pn)
            if (!PacketProtection.openPayload(data, headerStart(), hv.pnOffset, hv.packetEnd, pn, aead)) {
                c.onAuthenticationFailure(aead.aead)
                return false
                // discarded silently (RFC 9000 section 12.2): anyone who sees a connection ID can forge these, so they must not spend glitch
                // tokens
            }
        } else {
            pn = PacketProtection.removeHeaderProtection(data, headerStart(), hv.pnOffset, hv.packetEnd, sp.ack.largestReceived, key, mask)
            if (pn < 0) {
                switchedFrom?.let { c.switchClientVersion(it) }
                return false
            }
            if (!PacketProtection.openPayload(data, headerStart(), hv.pnOffset, hv.packetEnd, pn, key)) {
                // RFC 9001 section 6.6: failures count "across all keys", Initial ones included (their limit, 2^52 for AES-128-GCM,
                // is out of reach for a forger as for anyone)
                c.onAuthenticationFailure(key.aead)
                switchedFrom?.let { c.switchClientVersion(it) }
                return false
            }
            // RFC 9369 section 4.1: "The client learns the negotiated version by observing the first long header Version field
            // that differs from the original version"; a later Initial of the original version does not switch back
            if (c.role == TlsRole.Client && hv.version != c.flightVersion.version) c.clientVersionFixed = true
        }
        if (data[headerStart()].toInt() and (if (type == PacketType.OneRtt) 0x18 else 0x0c) !=
            0
        ) {
            c.fail(TransportError.PROTOCOL_VIOLATION, 0, "reserved header bits set", null)
            return true
        } // sections 17.2 and 17.3.1: checked once both protections are off, on every authenticated packet (a duplicate too)
        packetNumber = pn
        // RFC 9001 section 6: what the packet's key phase tells (a peer's key update, a misordered or reused number) is taken once the
        // packet is kept, after the gate: a packet refused there is dropped as the network might have lost it and changes nothing
        // (section 6.2 and RFC 9000 section 9.3, "If the recipient permits the migration")
        if (kp != null && sp.ack.isDuplicate(pn) && !commitKeyPhase(kp, phaseBit, pn)) return true
        if (sp.ack.isDuplicate(pn)) {
            c.duplicatesDropped++
            lastOutcome = OUTCOME_DUPLICATE
            return false
        }
        // RFC 9000 section 9.6.2: a server that moved to its preferred address sends "exclusively from its preferred IP address" and
        // "SHOULD drop newer packets for this connection that are received on the old IP address"; it "MAY continue to process
        // delayed packets" there, and drops those too: a delayed packet from the client's address on the original socket is a path
        // the connection does not have any more, and taking it opened one and challenged it from the original address (the client
        // would see a stranger). Authenticated first, so no Stateless Reset hides behind it; what it carried the client resends
        if (c.role == TlsRole.Server &&
            socket != io.kuicksilver.quic.PREFERRED_SOCKET &&
            c.path.socket == io.kuicksilver.quic.PREFERRED_SOCKET
        ) {
            // dropped unprocessed, as a refused packet: its key phase changes nothing either (RFC 9001 section 6.2)
            c.leftAddressDropped++
            c.qlog?.packetDropped(type, pn, hv.packetEnd - headerStart(), "rejected", "left_address", now)
            lastOutcome = OUTCOME_LEFT_ADDRESS
            return false
        }
        // a packet from a client address the server has no path for: the path is made here, before any frame (RFC 9000 section 8.2.2:
        // a PATH_CHALLENGE that is processed "MUST" be answered, "on the network path where the PATH_CHALLENGE frame was received"),
        // or the whole packet is dropped unprocessed and unacknowledged, as the network might have lost it (section 9.3: "If the
        // recipient permits the migration"; section 9's shape for an address it refuses: dropped, no Stateless Reset, no close).
        // Authenticated first, so no Stateless Reset hides behind it
        if ((type == PacketType.OneRtt || type == PacketType.ZeroRtt) && !c.admitsPacketFrom(socket, from, pn, datagramCredit)) {
            c.qlog?.packetDropped(type, pn, hv.packetEnd - headerStart(), "rejected", c.lastRefusal, now)
            c.pathRefusedForTest?.invoke(space, pn)
            lastOutcome = OUTCOME_PATH_REFUSED
            return false
        }
        if (kp != null && !commitKeyPhase(kp, phaseBit, pn)) return true
        val pnLen = (data[headerStart()].toInt() and 0x03) + 1
        reader.buf = data
        reader.pos = hv.pnOffset + pnLen
        reader.limit = hv.packetEnd - 16
        if (c.role == TlsRole.Client && !serverCryptoSeen && (type == PacketType.Initial || type == PacketType.Handshake) &&
            framesHaveCrypto()
        ) {
            serverCryptoSeen = true
        }
        if (c.role == TlsRole.Client && type == PacketType.Initial && !remoteCidSet) {
            // RFC 9000 section 7.2: "Upon first receiving an Initial or Retry packet from the server, the client uses the Source
            // Connection ID supplied by the server as the Destination Connection ID for subsequent packets" and "MUST change the
            // Destination Connection ID it uses for sending packets in response to only the first received Initial or Retry
            // packet". The first Initial that decrypts fixes the server's SCID, whatever its frames (an ACK-only one included:
            // quic-go answers half a ClientHello that way) and whatever its SCID: one equal to the DCID we send to (msquic's
            // provisional SCID before its listener accepts, msquic#3762, #4905) fixes it like any other, and section 7.3 then
            // holds the server to it in initial_source_connection_id. Until 0.3.0 msquic's shape was let through without fixing
            // the SCID, against both MUSTs; quic-go, ngtcp2, quinn and picoquic never did
            val scid =
                io.kuicksilver.quic.wire
                    .ConnectionId(ByteArray(hv.scidLen).also { data.copyTo(it, hv.scidOff, 0, hv.scidLen) })
            c.onPeerInitialCid(scid)
            peerScid = scid
            remoteCidSet = true
        }
        c.anyPeerPacket = true
        c.timers.lastActivity = now
        c.timers.ackElicitingSentSinceReceive = false
        if (c.path.isRemote(from) && socket == c.path.socket) {
            c.lastReceivedOnActivePath = now
        } else if ((type == PacketType.Initial || type == PacketType.Handshake) && c.role == TlsRole.Server &&
            c.state == ConnectionState.Handshaking
        ) {
            // only the highest-numbered packet of its space moves the path: a delayed older one from the old address does not move it
            // back (RFC 9000 section 9.3); every one counts toward its address's budget until a failed move freezes the path (then no
            // other address matters before the handshake completes). The accounting dedupes the last datagram it counted only, so a
            // held packet fed again here after a newer one would count its datagram twice (section 8.1): none is, as a server holds
            // no Handshake packet that opens (the client's need the handshake secrets of our ServerHello, made with our Handshake read
            // key; RFC 9001 section 4.1.4) and Initial keys are always there. The fuzz invariants check it ([replayedHandshakeCounted])
            if (replaying != null) replayedHandshakeCounted++
            c.onHandshakeAddressChange(
                socket,
                from,
                datagramLength,
                creditSeq,
                initial = type == PacketType.Initial,
                newest = pn > sp.ack.largestReceived,
            ) // a NAT rebinding in the middle of the handshake (interop rebind cases)
        }
        // before the frames: a PATH_CHALLENGE in this packet is answered from the address it reached (RFC 9000 section 8.2.2)
        c.learnLocalAddress(socket, from, local)
        // which of our IDs the peer used: a server answers a new address with its current ID only if that did not change (RFC 9000
        // section 9.5)
        if (type == PacketType.OneRtt && c.role == TlsRole.Server) {
            c.rxDcidSeq = c.cids.localSeqOf(data, hv.dcidOff, hv.dcidLen)
            c.rxDcidNewest = pn > sp.ack.largestReceived
        }
        // a client notes it per path for the diagnostics (ConnectionInfo.paths): one comparison per packet while the ID stays
        if (type == PacketType.OneRtt && c.role == TlsRole.Client) c.noteClientRxCid(socket, from, data, hv.dcidOff, hv.dcidLen)
        // until the first 1-RTT packet on the active path shows it, the client's Handshake packets there tell which of our IDs it uses:
        // a client whose Finished came without a 1-RTT packet and that rebinds before sending one is still followed with that ID
        if (type == PacketType.Handshake && c.role == TlsRole.Server && c.activeDcidSeq < 0 && c.path.isRemote(from) &&
            socket == c.path.socket
        ) {
            val seq = c.cids.localSeqOf(data, hv.dcidOff, hv.dcidLen)
            if (seq >= 0) {
                c.activeDcidSeq = seq
                c.path.lastRxDcidSeq = seq
                c.compareWithActiveDcid()
            }
        }
        // RFC 9000 section 10.2.1: a closing endpoint "retains only enough information to generate a packet containing a
        // CONNECTION_CLOSE frame and to identify packets as belonging to the connection": the packet is authenticated (above) and
        // scanned for the peer's CONNECTION_CLOSE (section 10.2.2: draining); nothing else in it is acted on
        val closing = c.state == ConnectionState.Closing
        newInitialCrypto = false
        frames.startPacket()
        val ackEliciting =
            try {
                val handler = if (closing) closingFrames else frames
                // qlog: each frame recorded as it is handed over; a connection that is not traced decodes as before
                val q = c.qlog
                val recorded = if (q == null || !q.enabled) handler else q.receivedFrames.receiving(handler, c.loss.peerAckDelayExponent)
                FrameDecoder.decode(reader, type, recorded, ackView)
            } catch (_: ReassemblyFull) {
                c.qlog?.receivedFrames?.abandon()
                // not acknowledged, so the peer resends its frames in a new packet (RFC 9000 section 13.1: all frames must be
                // processed before a packet is acknowledged). The frames ahead of the refused one were applied (a DATAGRAM delivered, a
                // PATH_CHALLENGE answered): the packet number counts as seen, so a duplicate or a replay is not processed again (section
                // 12.3). Refusing the packet before any frame runs would need the whole packet decoded twice, and a STREAM frame
                // ahead in the same packet may free or take the room a later one needs.
                sp.ack.onPacketRefused(pn)
                c.datagramsDropped++
                spendGlitches(frames.lastUnproductive, frames.unproductiveBeyondAllowance(now)) // the frames ahead cost what they cost
                return true
            } catch (e: QuicWireException) {
                c.qlog?.receivedFrames?.abandon()
                // RFC 9000 section 19.19: "the type of frame that triggered the error"; the stream and flow-control layers below the
                // dispatcher do not know which frame called them, the decoder does
                val frameType = if (reader.frameType != 0L) reader.frameType else e.frameType
                c.fail(
                    e.code,
                    frameType,
                    e.message ?: "",
                    e,
                )
                return true
            }
        c.packetsReceived++
        c.qlog?.packetReceived(type, pn, hv.packetEnd - headerStart(), now)
        // closing, or draining since a CONNECTION_CLOSE in this very packet: no acknowledgment is owed and nothing is tracked
        if (closing || c.state == ConnectionState.Draining || c.state == ConnectionState.Closed) return true
        sp.ack.onEcn(datagramEcn) // RFC 9000 section 13.4.1 / 21.10: only processed packets move the ECN counts
        // a PING flood is a glitch; probes, keep-alives and the PING a receiver adds to its ACKs are not. Judged once the packet's own
        // ACK frames settled what they cover
        if (type == PacketType.OneRtt && reader.pingOnly &&
            !(pingAllowance ?: PingAllowance().also { pingAllowance = it })
                .covers(now, c.loss.elicitingAcked, hv.packetEnd - headerStart()) &&
            !spendGlitches(0x01, 1)
        ) {
            return true
        }
        // judged once it is known whether the packet moved the connection on: quiche puts a report beside stream data almost always
        if (!spendGlitches(frames.lastUnproductive, frames.unproductiveBeyondAllowance(now))) return true
        // judged once the packet's own ACK frames settled what they cover
        if (c.loss.pathFramePackets > c.config.limits.pathFramePacketsPerConnection) {
            c.fail(TransportError.PROTOCOL_VIOLATION, 0, "${c.loss.pathFramePackets} path validation packets unacknowledged", null)
            return true
        }
        // RFC 9002 section 6.2.3: "When a server receives an Initial packet containing duplicate CRYPTO data, it can assume the
        // client did not receive all of the server's CRYPTO data sent in Initial packets, or the client's estimated RTT is too
        // small", and so with a PING once the client's own data is acknowledged. Judged for the newest packet only (a reordered
        // one was sent before what the client sent since), once its own ACK frames settled what they cover
        if (type == PacketType.Initial && c.role == TlsRole.Server && ackEliciting && !newInitialCrypto &&
            pn > sp.ack.largestReceived
        ) {
            c.retransmitHandshakeEarly()
        }
        // from its arrival, not [now]: "endpoints SHOULD include buffering delays caused by unavailability of decryption keys" (RFC
        // 9000 section 13.2.5) in the ACK Delay, and max_ack_delay counts from then too
        sp.ack.onPacketReceived(pn, ackEliciting, arrivedAt, ce = datagramEcn == io.kuicksilver.quic.Ecn.Ce)
        if (type == PacketType.Handshake &&
            c.role == TlsRole.Server
        ) {
            c.onClientHandshakeKeys()
            c.onInitialPathValidated(from)
            if (!c.spaceDiscarded[0]) c.discardInitialPending = true
        }
        if (type == PacketType.OneRtt) {
            c.finishPathResponses()
            c.onPathPacket(socket, from, pn, !reader.probingOnly)
            c.onFirstOneRttFromClient()
        } else if (type == PacketType.ZeroRtt) {
            c.onEarlyPathPacket(socket, from)
        }
        return true
    }

    /**
     * Client: whether the server's handshake data in an Initial or Handshake packet (a CRYPTO frame) arrived from the fixed SCID
     * (the connection then completes or fails with that server; a stranger's flight after it is only discarded).
     */
    private var serverCryptoSeen = false

    /**
     * Client, for a long-header packet discarded for its SCID (RFC 9000 section 7.2): whether the handshake is still running,
     * nothing with CRYPTO came from the fixed SCID yet, and this packet is an Initial that decrypts with the Initial keys (of
     * the negotiated version under a compatible upgrade) and carries a CRYPTO frame. It is unprotected in place to find out:
     * one AEAD open per such packet, counted toward the RFC 9001 section 6.6 limit when it fails, as any other. It is
     * discarded either way, and decrypting it records nothing (no packet number, no ACK, no version switch).
     *
     * Only Initials: the Handshake keys exist only once a ServerHello from the fixed SCID was processed, and by then
     * [serverCryptoSeen] holds, so a Handshake packet from another SCID could never get here with a key.
     */
    private fun switchedServerHandshake(
        data: PacketBuffer,
        type: PacketType,
    ): Boolean {
        if (c.state != ConnectionState.Handshaking || serverCryptoSeen || type != PacketType.Initial) return false
        if (!hv.fixedBitSet || hv.tokenLen != 0 || c.spaceDiscarded[SpaceId.Initial.ordinal]) return false
        // a compatible upgrade (RFC 9368, RFC 9369 section 4.1): the switched ServerHello may come in the negotiated version, whose
        // Initial keys the client derives for this packet only (the version switch itself waits for a packet from the fixed SCID)
        var owned: io.kuicksilver.tls.PacketProtector? = null
        if (hv.version != c.version.version) {
            val profile = VersionProfile.of(hv.version) ?: return false
            if (c.clientVersionFixed || profile !in c.config.versions) return false
            val (r, w) = c.crypto.initialProtectors(c.initialKeyCid.toByteArray(), profile.version, TlsRole.Client)
            w.close()
            owned = r
        }
        try {
            val key = owned ?: c.readKeys[0] ?: return false
            val largest =
                c.loss
                    .space(SpaceId.Initial)
                    .ack.largestReceived
            val pn = PacketProtection.removeHeaderProtection(data, headerStart(), hv.pnOffset, hv.packetEnd, largest, key, mask)
            if (pn < 0) return false
            if (!PacketProtection.openPayload(data, headerStart(), hv.pnOffset, hv.packetEnd, pn, key)) {
                c.onAuthenticationFailure(key.aead)
                return false
            }
            reader.buf = data
            reader.pos = hv.pnOffset + (data[headerStart()].toInt() and 0x03) + 1
            reader.limit = hv.packetEnd - 16
            return framesHaveCrypto()
        } finally {
            owned?.close()
        }
    }

    /**
     * Whether the decrypted payload at [reader] has a CRYPTO frame before anything but PADDING, PING and ACK frames (the frames
     * a server's Initial or Handshake packet carries before its handshake data); a malformed payload has none. The reader's
     * position is kept.
     */
    private fun framesHaveCrypto(): Boolean {
        val start = reader.pos
        try {
            while (reader.pos < reader.limit) {
                when (val t = reader.varint()) {
                    0L, 1L -> {}

                    2L, 3L -> {
                        reader.varint() // largest acknowledged
                        reader.varint() // ACK delay
                        val ranges = reader.varint()
                        reader.varint() // first range
                        var i = 0L
                        while (i < ranges) {
                            reader.varint()
                            reader.varint()
                            i++
                        }
                        if (t == 3L) repeat(3) { reader.varint() }
                    }

                    6L -> {
                        return true
                    }

                    else -> {
                        return false
                    }
                }
            }
            return false
        } catch (_: QuicWireException) {
            return false
        } finally {
            reader.pos = start
        }
    }

    private var remoteCidSet = c.role == TlsRole.Server

    /** The server's Source Connection ID taken from its first Initial (client only); later long-header packets must carry it. */
    private var peerScid: io.kuicksilver.quic.wire.ConnectionId? = null

    /**
     * Server: the Source Connection ID of the client's first Initial, taken when the first Initial is processed (the ID
     * the connection sends to until then); later Initial packets must carry it (RFC 9000 section 7.2).
     */
    private var clientScid: io.kuicksilver.quic.wire.ConnectionId? = null

    /** Spends [n] glitch tokens for frames of [frameType]; false when the bucket could not cover them and the connection closes. */
    private fun spendGlitches(
        frameType: Long,
        n: Int,
    ): Boolean {
        try {
            repeat(n) { c.glitch(frameType) }
        } catch (e: QuicWireException) {
            c.fail(e.code, e.frameType, e.message ?: "", e)
            return false
        }
        return true
    }

    /** Made by the first PING-only packet: an idle connection does not hold it. */
    private var pingAllowance: PingAllowance? = null

    /** RFC 9000 section 17.2.5.2: a client takes exactly one Retry, before any other server packet, with a non-empty token, a new SCID and a valid tag (RFC 9001 section 5.8). */
    private fun onRetry(data: PacketBuffer) {
        if (c.role != TlsRole.Client || c.anyPeerPacket || c.retryScid != null || c.state != ConnectionState.Handshaking) return
        // RFC 9369 section 4.1: a Retry uses the version of the Initial it answers; "The client ignores Retry packets using other versions."
        if (hv.version != c.version.version) return
        if (!c.localCid.contentEquals(data, hv.dcidOff, hv.dcidLen) || hv.tokenLen == 0) return
        // the token rides in every later Initial: one that cannot fit a 1200-byte Initial with room for CRYPTO is unusable
        if (hv.tokenLen > MAX_RETRY_TOKEN) return
        if (c.odcid.contentEquals(data, hv.scidOff, hv.scidLen)) return
        if (!io.kuicksilver.quic.wire.RetryPacket
                .verify(data, headerStart(), hv.packetEnd, c.odcid, c.crypto)
        ) {
            return
        }
        val scid =
            io.kuicksilver.quic.wire
                .ConnectionId(ByteArray(hv.scidLen).also { data.copyTo(it, hv.scidOff, 0, hv.scidLen) })
        val token = ByteArray(hv.tokenLen).also { data.copyTo(it, hv.tokenOff, 0, hv.tokenLen) }
        c.onRetry(scid, token)
        c.tlsDirty = true
    }

    /** Our sequence number of the Destination Connection ID of the packet being decoded (live or retired and still routing), or -1. */
    internal fun packetDcidSeq(): Long = c.cids.localSeqOf(reader.buf, hv.dcidOff, hv.dcidLen)

    private fun headerStart(): Int = if (hv.type == PacketType.OneRtt) hv.dcidOff - 1 else hv.dcidOff - 6

    /** [KeyPhase.onAuthenticated] for a 1-RTT packet that is kept; false when it closed the connection (a key update error). */
    private fun commitKeyPhase(
        kp: KeyPhase,
        bit: Boolean,
        pn: Long,
    ): Boolean {
        try {
            kp.onAuthenticated(bit, pn, now, c.pto())
        } catch (e: QuicWireException) {
            c.fail(e.code, e.frameType, e.message ?: "", e)
            return false
        }
        return true
    }

    /**
     * Packets kept until their keys arrived are fed again (they already counted toward the amplification budget). Each one is processed
     * under the socket, source, ECN mark and length of its own datagram, not of the datagram that brought the keys (RFC 9000 section
     * 13.4.1: the ECN counts follow the datagram the packet arrived in); the current datagram's context is restored afterwards.
     * A held packet with the peer's CONNECTION_CLOSE ends the replay, as it ends a datagram in [onDatagram] (RFC 9000 section
     * 10.2.2: a draining endpoint only waits out its period): the packets held behind it are dropped unprocessed.
     */
    fun replayBuffered(level: Int) {
        if (buffered.none { it.level == level }) return
        now = c.now // the keys may come with a late verdict or a poll, long after the last datagram ([onDatagram])
        val again = buffered.filter { it.level == level }
        buffered.removeAll { it.level == level }
        val savedSocket = socket
        val savedLocal = local
        val savedFrom = from
        val savedLength = datagramLength
        val savedEcn = datagramEcn
        val savedArrival = arrivedAt
        val savedSeq = creditSeq
        val savedCredited = datagramCredited
        replaying = again
        try {
            for (b in again) {
                if (c.state == ConnectionState.Draining || c.state == ConnectionState.Closed) break
                val buf = PacketBuffer.allocate(b.bytes.size)
                try {
                    buf.copyFrom(b.bytes, 0, 0, b.bytes.size)
                    socket = b.socket
                    local = b.local
                    from = b.from
                    datagramLength = b.datagramLength
                    datagramEcn = b.ecn
                    arrivedAt = b.arrivedAt
                    creditSeq = b.seq
                    datagramCredited = b.credited
                    var off = 0
                    while (off <
                        b.bytes.size
                    ) {
                        if (!PacketHeaderCodec.parse(buf, off, b.bytes.size, c.localCid.length, hv)) break
                        c.packetStartedForTest?.invoke()
                        processPacket(buf, b.from)
                        c.settleAdmitted()
                        c.settleRetired()
                        c.packetDoneForTest?.invoke()
                        if (hv.packetEnd <=
                            off
                        ) {
                            break
                        }
                        off = hv.packetEnd
                    }
                } finally {
                    buf.close()
                }
            }
        } finally {
            socket = savedSocket
            local = savedLocal
            from = savedFrom
            datagramLength = savedLength
            datagramEcn = savedEcn
            arrivedAt = savedArrival
            replaying = null
            creditSeq = savedSeq
            datagramCredited = savedCredited || again.any { it.seq == savedSeq && it.credited }
        }
    }

    /** After a Version Negotiation restart: forget buffered packets and the peer CID learned so far. */
    fun reset() {
        buffered.clear()
        remoteCidSet = c.role == TlsRole.Server
        peerScid = null
        serverCryptoSeen = false
    }

    /** Whether the packet being decoded is a 0-RTT one (its STREAM frames mark their streams as received early). */
    internal val inZeroRtt: Boolean get() = packetType == PacketType.ZeroRtt

    /** The packet being processed is a 1-RTT packet (its key was chosen by the connection's [KeyPhase]). */
    internal val inOneRtt: Boolean get() = packetType == PacketType.OneRtt

    fun dropBufferedLevel(level: Int) {
        buffered.removeAll { it.level == level }
    }

    fun dropBuffered(space: SpaceId) {
        val level =
            if (space ==
                SpaceId.Initial
            ) {
                0
            } else if (space == SpaceId.Handshake) {
                2
            } else {
                3
            }
        ; buffered.removeAll { it.level == level }
    }
}
