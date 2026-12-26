// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class)

package io.kuicksilver.quic.core

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.PathState
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.VersionProfile
import io.kuicksilver.quic.qlog.QlogWriter
import io.kuicksilver.quic.recovery.LossDetection
import io.kuicksilver.quic.recovery.SpaceId
import io.kuicksilver.quic.wire.ConnectionId
import io.kuicksilver.quic.wire.QuicWireException
import io.kuicksilver.quic.wire.TransportParameters
import io.kuicksilver.quic.wire.TransportParametersCodec
import io.kuicksilver.quic.wire.VersionNegotiationValidator
import io.kuicksilver.quic.wire.localTransportParameters
import io.kuicksilver.tls.Aead
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.Direction
import io.kuicksilver.tls.EarlyDataState
import io.kuicksilver.tls.EncryptionLevel
import io.kuicksilver.tls.PacketProtector
import io.kuicksilver.tls.QuicSessionTicket
import io.kuicksilver.tls.TlsException
import io.kuicksilver.tls.TlsRole
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds

// The handshake half of [ConnectionCore]: transport parameters, Initial keys, Retry, TLS driving, key limits, space discard,
// handshake confirmation and version negotiation (RFC 9000 sections 6, 7 and 17.2.5; RFC 9001; RFC 9368).

internal fun ConnectionCore.buildLocalTp(): TransportParameters {
    val tp = config.localTransportParameters(role, localCid, if (role == TlsRole.Server) odcid else null)
    // RFC 9000 section 18.2: the token of the handshake connection ID
    if (role == TlsRole.Server) tp.statelessResetToken = cids.localToken(0)
    if (role == TlsRole.Server && unroutableCid) tp.disableActiveMigration = true
    if (role ==
        TlsRole.Server
    ) {
        retryScid?.let {
            tp.retrySourceConnectionId =
                if (testForgeRetryScid) ConnectionId(ByteArray(8) { 0x66 }) else it
        }
    }
    if (testForgeInitialSourceCid) tp.initialSourceConnectionId = ConnectionId(ByteArray(8) { 0x77 })
    if (testForgeChosenVersion &&
        tp.availableVersions != null
    ) {
        tp.chosenVersion = tp.availableVersions!!.first { it != tp.chosenVersion }
    }
    val preferred = preferredAddress
    if (role == TlsRole.Server && (preferred != null || testAdvertisePreferredAddress)) {
        // RFC 9000 section 18.2: the addresses (zeros for a family not offered: the test hook offers none), the sequence-1 ID and its token
        cids.preferredAddressLocal()?.let { l ->
            tp.preferredAddressPresent = true
            tp.preferredIpv4 = preferred?.ipv4
            tp.preferredIpv6 = preferred?.ipv6
            tp.preferredAddressCid = l.cid
            tp.preferredAddressToken = l.token
        } // none when the endpoint's QUIC-LB nonces are spent: no offer
    }
    // client: Chosen Version is the one in use (after a Version Negotiation restart it differs from the configured head); server: ksl rewrites it to the negotiated one
    if (role == TlsRole.Client && tp.availableVersions != null && !testForgeChosenVersion) tp.chosenVersion = version.version
    return tp
}

/** [buildLocalTp] as handed to TLS; a qlog trace keeps it until it logs it with the peer's ([QlogWriter.pendingLocalTp]). */
internal fun ConnectionCore.localTpForTls(): TransportParameters = buildLocalTp().also { qlog?.pendingLocalTp = it }

/** Re-encodes the local transport parameters (test hooks set after construction, before the first drive). */
internal fun ConnectionCore.refreshLocalTp() {
    handshake.session.setTransportParameters(TransportParametersCodec.encode(localTpForTls(), role, 27))
}

internal fun ConnectionCore.installInitialKeys(profile: VersionProfile) {
    val (r, w) = crypto.initialProtectors(initialKeyCid.toByteArray(), profile.version, role)
    readKeys[0]?.close()
    writeKeys[0]?.close()
    readKeys[0] = r
    writeKeys[0] = w
}

/**
 * The client accepted a Retry (RFC 9000 section 17.2.5.2): new Initial keys from the Retry SCID, the token travels
 * in every following Initial, the first flight leaves the loss and congestion state without counting as loss
 * (RFC 9002 section 6.3) and its CRYPTO data is queued again; packet numbers continue.
 */
internal fun ConnectionCore.onRetry(
    scid: ConnectionId,
    token: ByteArray,
) {
    retryScid = scid
    retryToken = token
    remoteCid = scid
    // the Retry SCID is only the DCID of our next Initials, never a peer connection ID of its own: the server's Initial SCID becomes
    // sequence 0 (RFC 9000 sections 7.2, 5.1.1)
    initialKeyCid = scid
    val sp = loss.space(SpaceId.Initial)
    for (p in sp.sent) {
        val f = p.frames
        for (i in 0 until f.cryptoCount) cryptoStreams.send[f.cryptoLevel[i]].onLost(f.cryptoOffset[i], f.cryptoLength[i])
    }
    loss.discard(SpaceId.Initial, now)
    // the Retry restarts the handshake (RFC 9002 section 6.3): no probe of the first flight is owed any more
    probePending[SpaceId.Initial.ordinal] = 0
    // 0-RTT sent before the Retry reached a server that kept no state: send it again (RFC 9001 section 4.6.2 allows 0-RTT after a Retry)
    discardZeroRttPackets { p -> streams.onFramesLost(p.frames) }
    installInitialKeys(version)
    receiver.reset()
}

internal fun ConnectionCore.driveTls(now: TimeMark) {
    if (state == ConnectionState.Closing || state == ConnectionState.Draining || state == ConnectionState.Closed) return
    try {
        handshake.drive()
        checkTlsInput()
    } catch (e: QuicWireException) {
        fail(e.code, e.frameType, e.message ?: "", null)
    }
}

/**
 * After TLS ran: CRYPTO bytes it holds unread count toward the handshake's memory (admission), and any left at a level TLS has
 * moved past will never be read, a PROTOCOL_VIOLATION (RFC 9001 section 4.1.3). Only levels whose space is still live are asked.
 */
internal fun ConnectionCore.checkTlsInput() {
    if (handshake.failed || spaceDiscarded[1]) {
        tlsPendingBytes = 0
        return
    }
    var pending = 0L
    for (level in CRYPTO_LEVELS) {
        if (level != 3 && spaceDiscarded[if (level == 0) 0 else 1]) continue
        val n = handshake.session.pendingCryptoBytes(EncryptionLevel.entries[level])
        if (n > 0 && cryptoStreams.isSealed(level)) {
            throw QuicWireException(TransportError.PROTOCOL_VIOLATION, 0x06, "CRYPTO data left unconsumed at a previous encryption level")
        }
        pending += n
    }
    tlsPendingBytes = pending
}

private val CRYPTO_LEVELS = intArrayOf(0, 2, 3)

/** Counts one AEAD failure of [aead]; closes with AEAD_LIMIT_REACHED at the integrity limit. */
internal fun ConnectionCore.onAuthenticationFailure(aead: Aead) {
    authenticationFailures++
    val limit = if (aead == Aead.CHACHA20_POLY1305) config.limits.integrityLimitChaCha else config.limits.integrityLimitAesGcm
    if (authenticationFailures >= limit) fail(TransportError.AEAD_LIMIT_REACHED, 0, "AEAD integrity limit reached", null)
}

/**
 * After sealing a 1-RTT packet: updates keys at 7/8 of the confidentiality limit; with no update possible, closes with
 * AEAD_LIMIT_REACHED while [CLOSE_RESERVE] packets are still left under the key (RFC 9001 section 6.6: "If the total number of
 * encrypted packets with the same key exceeds the confidentiality limit for the selected AEAD, the endpoint MUST stop using those
 * keys"; the CONNECTION_CLOSE and its repetitions are packets under that key too, and [oneRttWriteKeyExhausted] stops them at
 * the limit).
 */
internal fun ConnectionCore.onOneRttPacketSealed(pn: Long) {
    if (oneRttFirstPn < 0) oneRttFirstPn = pn
    if (++oneRttSinceRotation >= config.limits.cidRotationPackets &&
        state == ConnectionState.Confirmed
    ) {
        oneRttSinceRotation = 0
        if (cids.rotatePeerCid()) remoteCid = cids.activePeerCid()
    } // rotate the peer's connection ID every 10 000 packets (RFC 9000 section 9.5: unlinkability)
    val kp = keyPhase ?: return
    kp.onPacketSent(pn)
    if (kp.write.aead == Aead.CHACHA20_POLY1305) return // 2^62 packets: unreachable in practice (RFC 9001 section 6.6)
    val limit = config.limits.confidentialityLimitAesGcm
    if (kp.packetsProtected >= limit - limit / 8 && kp.canInitiate(state == ConnectionState.Confirmed, now, pto())) {
        kp.initiate(now, pto())
        return
    } // a fresh key: its own count starts at 0
    if (kp.packetsProtected >= limit - minOf(CLOSE_RESERVE, limit / 8)) {
        fail(TransportError.AEAD_LIMIT_REACHED, 0, "AEAD confidentiality limit reached without a possible key update", null)
    }
}

/**
 * RFC 9001 section 6.6: the current 1-RTT write key sealed as many packets as its confidentiality limit allows, so nothing more
 * may be sealed with it (the builder sends nothing in the 1-RTT space then, not even a CONNECTION_CLOSE).
 */
internal val ConnectionCore.oneRttWriteKeyExhausted: Boolean
    get() {
        val kp = keyPhase ?: return false
        return kp.write.aead != Aead.CHACHA20_POLY1305 && kp.packetsProtected >= config.limits.confidentialityLimitAesGcm
    }

/** 1-RTT packets left under a key that can no longer be updated when the connection closes: the CONNECTION_CLOSE and its repetitions. */
private const val CLOSE_RESERVE = 16L

internal fun ConnectionCore.discardSpace(space: SpaceId) {
    val i = space.ordinal
    if (spaceDiscarded[i]) return
    spaceDiscarded[i] = true
    val level = if (space == SpaceId.Initial) 0 else 2
    readKeys[level]?.close()
    writeKeys[level]?.close()
    readKeys[level] = null
    writeKeys[level] = null
    if (space == SpaceId.Initial) {
        initialReadOriginal?.close()
        initialReadOriginal = null
    }
    loss.discard(space, now)
    // a probe still owed in the space can never be built now; left pending it would exempt every datagram from the congestion
    // window (RFC 9002 section 7: only packets sent on a PTO expiration are)
    probePending[i] = 0
    cryptoStreams.discard(level)
    receiver.dropBuffered(space)
}

internal fun ConnectionCore.onPeerInitialCid(cid: ConnectionId) {
    remoteCid = cid
    cids.adoptInitialPeerCid(cid)
}

/**
 * Server, the client's newest Initial packet asked for an answer and brought nothing new: CRYPTO data repeated, or a PING alone
 * once all its own was acknowledged. A client with Handshake keys sends Handshake packets instead (RFC 9002 section 6.2.2.1),
 * so it lacks part of our Initial CRYPTO data, or its RTT estimate is too small. RFC 9002 section 6.2.3: "an endpoint MAY,
 * for a limited number of times per connection, send a packet containing unacknowledged CRYPTO data earlier than the PTO
 * expiry, subject to the address validation limits in Section 8.1 of [QUIC-TRANSPORT]."
 *
 * What goes is the ServerHello whole, however many packets it takes ([EARLY_INITIAL_PACKETS] at most: with a hybrid key share it
 * takes two, and a client with half of it cannot answer in the Handshake space), and the oldest unacknowledged Handshake
 * packet, at most [MAX_EARLY_FLIGHTS] times per connection. No probe is owed: this is no PTO expiration, so the congestion
 * window and the pacer hold it as any data (section 7), the anti-amplification limit too, and the PTO's count and backoff are
 * not touched. The PTO runs again from these packets (section 6.2.1), at most once per early flight.
 *
 * A probe that comes less than [earlyFlightInterval] after our Initial CRYPTO data last left was sent before the answer could
 * arrive (or is the second of two sent together): it changes nothing and does not use the count up, nor does one that the
 * window or the anti-amplification limit leaves no room to answer.
 */
internal fun ConnectionCore.retransmitHandshakeEarly() {
    if (earlyFlights >= MAX_EARLY_FLIGHTS || role != TlsRole.Server || state != ConnectionState.Handshaking) return
    val initial = loss.space(SpaceId.Initial)
    val crypto = cryptoStreams.send[0]
    // nothing unacknowledged there (no ServerHello yet, or no keys any more), or it is on its way out already
    if (spaceDiscarded[SpaceId.Initial.ordinal] || initial.ackElicitingInFlight <= 0 || crypto.hasPending) return
    if (now - initial.lastAckElicitingTime < earlyFlightInterval()) return
    if (cc.cwnd - cc.bytesInFlight < MIN_WINDOW_DATAGRAM || amplification.budget() < MIN_WINDOW_DATAGRAM) return
    requeueForProbe(SpaceId.Initial, EARLY_INITIAL_PACKETS)
    if (!crypto.hasPending) return // all of it was acknowledged in another copy
    earlyFlightCount++
    requeueForProbe(SpaceId.Handshake, 1)
}

/**
 * How long after our Initial CRYPTO data left a client's probe can be a reaction to its loss. With an RTT sample, the time after
 * which an unacknowledged packet counts as late (RFC 9002 section 6.1.2: 9/8 of the RTT). Without one, [EARLY_FLIGHT_INTERVAL].
 */
private fun ConnectionCore.earlyFlightInterval(): Duration = if (rtt.hasSample) loss.lossDelay() else EARLY_FLIGHT_INTERVAL

/**
 * Early flights per connection. RFC 9002 section 6.2.3: "Doing so at most once for each connection is adequate to quickly recover
 * from a single packet loss". Losses come in runs, and a client that assumes a shorter RTT than the path has spends one or two on
 * probes sent before the answer could arrive (200, then 400 ms apart with quic-go): three leave one for a loss. A fourth gains
 * nothing in simulated handshakes at 30 % loss (`HandshakeLossSeededTest`). ngtcp2 allows one, picoquic answers every such
 * Initial until the client's address is validated, quic-go's server none.
 */
internal const val MAX_EARLY_FLIGHTS = 3

/** The packets of Initial CRYPTO data an early flight repeats: a ServerHello takes one or two, a HelloRetryRequest before it one. */
private const val EARLY_INITIAL_PACKETS = 3

/**
 * [earlyFlightInterval] before the first RTT sample, which a server has only once the client acknowledged something. Not the
 * initial RTT (333 ms): a client that did take a sample probes after about 3 RTT, 100 ms on a path of 34 ms, and would be put off
 * until its third probe. 50 ms is longer than two probes sent together (section 6.2.4) lie apart on arrival and shorter than the
 * first probe of such a client on a path of 17 ms or more; on a shorter path its next one, twice as far, comes in time.
 */
internal val EARLY_FLIGHT_INTERVAL = 50.milliseconds

internal fun ConnectionCore.confirmHandshake() {
    if (handshakeConfirmedAt != null || state == ConnectionState.Closing || state == ConnectionState.Draining ||
        state == ConnectionState.Closed
    ) {
        return
    }
    handshakeConfirmedAt = now
    state = ConnectionState.Confirmed
    loss.handshakeConfirmed = true
    loss.peerAddressValidated = true
    resumeBlockedRepeat() // a sender blocked since before goes on with its reports
    // a candidate nothing is validating decides nothing: the handshake settles the active address as without one
    handshakeCandidate?.let { if (it.state != PathState.Validating) dropHandshakeCandidate() }
    paths.all[0].let {
        // an address a handshake-time move took the path to is not validated by the handshake completing: a raced copy of the
        // client's Handshake packet carries its Finished too (RFC 9000 section 9.3.3); its HandshakeFallback decides, and while a
        // handshake-time candidate is open the two addresses' own validations do (dropHandshakeCandidate settles what is left)
        if (handshakeCandidate != null) {
            // an address a move took the path to and nothing validated yet is the fallback's to decide (revert), not settled
            if (it.state == PathState.Validating && (it.amplification.validated || handshakeFallback?.path !== it)) {
                it.handshakeValidated = true
            }
        } else if (handshakeFallback?.path !== it &&
            it.state != PathState.Validated &&
            !(it.state == PathState.Validating && it.handshakeValidated)
        ) {
            it.state = PathState.Validated
            it.validatedAt = now
            paths.lastValidated =
                it
        }
        // the handshake validated the first path (RFC 9000 section 8.1); a challenge sent after a handshake-time rebind stays outstanding
        // until answered or settled
    }
    discardHandshakeKeysAfterPacket = true
    if (role == TlsRole.Server) issueNewToken(paths.active.remote) else startPreferredProbe()
}

/**
 * Server: queues a NEW_TOKEN token for [client]'s IP (RFC 9000 sections 8.1.3 and 19.7) once the handshake is confirmed, unless one
 * went to that IP already on this connection or [ConnectionCore.MAX_NEW_TOKENS] did; a newer token replaces an unacknowledged older one.
 */
internal fun ConnectionCore.issueNewToken(client: io.ktor.network.sockets.InetSocketAddress) {
    val mint = newTokenMinter ?: return
    if (handshakeConfirmedAt == null || newTokenIps.size >= ConnectionCore.MAX_NEW_TOKENS) return
    val ip = AddressClass.ipBytes(client)
    if (newTokenIps.any { it.contentEquals(ip) }) return
    newTokenIps += ip
    newToken = mint(client) ?: return // the key's nonces are spent: no token this time
    newTokenSeq++
    sendNewToken = true
}

/**
 * Client: a NEW_TOKEN frame (RFC 9000 section 19.7). The first [ConnectionCore.NEW_TOKENS_KEPT] of a connection are kept for the
 * endpoint's token store when they are at most [ConnectionCore.MAX_KEPT_TOKEN] bytes; every further one changes nothing a
 * server needs and spends a glitch token (section 21.9), so a flood ends the connection instead of growing the store.
 */
internal fun ConnectionCore.onNewToken(
    token: io.kuicksilver.native.PacketBuffer,
    off: Int,
    len: Int,
) {
    if (++newTokensReceived > ConnectionCore.NEW_TOKENS_KEPT) {
        glitch(0x07)
        return
    }
    if (len > ConnectionCore.MAX_KEPT_TOKEN) return
    val kept = receivedTokens ?: ArrayList<ByteArray>(1).also { receivedTokens = it }
    kept += ByteArray(len).also { token.copyTo(it, off, 0, len) }
}

/** Client: the NEW_TOKEN tokens received since the last call, for the endpoint's token store. */
internal fun ConnectionCore.takeReceivedTokens(): List<ByteArray> {
    val kept = receivedTokens ?: return emptyList()
    receivedTokens = null
    return kept
}

/**
 * Server side of a compatible upgrade (RFC 9368 section 2.3): send everything in [chosen] while still reading the client's Original
 * Version Initials. Runs once per connection ([ConnectionHandshakeSink.onPeerTransportParameters]); were it to run again, the read
 * key of the original version would stay and the one it replaces would be closed.
 */
internal fun ConnectionCore.switchServerVersion(chosen: VersionProfile) {
    val (r, w) = crypto.initialProtectors(initialKeyCid.toByteArray(), chosen.version, role)
    version = chosen
    if (initialReadOriginal == null) initialReadOriginal = readKeys[0] else readKeys[0]?.close()
    writeKeys[0]?.close()
    readKeys[0] = r
    writeKeys[0] = w
}

/**
 * A Version Negotiation packet (RFC 9000 section 6.2): ignored after any server packet (a Retry included), after one we already acted
 * on, or when it lists our version; otherwise restart or give up.
 */
internal fun ConnectionCore.onVersionNegotiation(offered: IntArray) {
    // section 6.2: at most one Version Negotiation is acted on, and none after "any other packet"
    if (role != TlsRole.Client || anyPeerPacket || retryScid != null) return
    if (state != ConnectionState.Handshaking || receivedVnVersions != null) return
    if (offered.contains(version.version)) return
    val next = config.versions.firstOrNull { offered.contains(it.version) }
    // quic-events-04 section 5.1: the packet's versions and the one the next Initial uses, none without an overlap
    qlog?.versionInformation(server = offered, client = configuredVersions(), chosen = next?.version, now = now)
    if (next ==
        null
    ) {
        silentClose(QuicException.ConnectionLost.VersionNegotiation(offered.toList(), config.versions.map { it.version }))
        return
    }
    receivedVnVersions = offered
    // RFC 9369 section 5: "Clients MUST NOT use a session ticket or token from a QUIC version 1 connection to initiate a QUIC
    // version 2 connection, and vice versa": the token was kept for the version this attempt started in
    initialToken = null
    // the restarted handshake has no ticket left (RFC 9369 section 5), so its completion settles our 0-RTT as rejected
    discardZeroRttPackets { p -> streams.onFramesLost(p.frames) }
    // the new attempt numbers its packets from 0 again (a new LossDetection below): the abandoned 0-RTT packets are no packets of
    // it, and an acknowledgment of its 1-RTT packets covering their numbers is no "acknowledgment for a 0-RTT packet" (RFC 9001
    // section 4.6.2)
    zeroRttFirstPn = -1
    zeroRttLastPn = -1
    for (i in 0 until 4) {
        readKeys[i]?.close()
        writeKeys[i]?.close()
        readKeys[i] = null
        writeKeys[i] = null
    }
    handshake.session.close()
    version = next
    flightVersion = next
    clientVersionFixed = false
    handshake = HandshakeDriver(crypto.newSession(tlsConfig, earlyMode != EarlyDataState.Disabled), ConnectionHandshakeSink(this))
    handshake.session.setTransportParameters(TransportParametersCodec.encode(localTpForTls(), role, 27))
    handshake.session.setQuicVersion(next.version)
    loss = LossDetection(rtt, config, role, ConnectionLossListener(this))
    loss.rttEpochFrom = path.rttEpoch
    paths.retired = null // no packet of the new history was counted by a retired controller
    path.startController(config.congestionController())
    cryptoStreams =
        // the abandoned version's flight leaves the congestion state too
        CryptoStreams(config.limits)
    for (i in 0 until 3) spaceDiscarded[i] = false
    receiver.reset()
    installInitialKeys(next)
    tlsDirty = true
}

private fun ConnectionCore.configuredVersions() = IntArray(config.versions.size) { config.versions[it].version }

/** Client side: the server's Initial arrived in another configured version (RFC 9368 section 2.2). */
internal fun ConnectionCore.switchClientVersion(profile: VersionProfile): Boolean {
    if (readKeys[2] != null || clientVersionFixed || profile !in config.versions) return false
    handshake.session.setQuicVersion(profile.version)
    version = profile
    installInitialKeys(profile)
    return true
}

/** The peer's stream and connection flow-control limits from its transport parameters (RFC 9000 section 18.2). */
internal fun ConnectionCore.applyPeerLimits(tp: TransportParameters) {
    streams.applyPeerParameters(
        tp.initialMaxStreamDataBidiLocal,
        tp.initialMaxStreamDataBidiRemote,
        tp.initialMaxStreamDataUni,
        tp.initialMaxStreamsBidi,
        tp.initialMaxStreamsUni,
    )
    // through the stream manager: a raise after an accepted 0-RTT wakes the writers refused for the remembered limit
    streams.onMaxData(tp.initialMaxData)
    // RESET_STREAM_AT is a frame the peer must have offered (draft-ietf-quic-reliable-stream-reset section 3): in 0-RTT only the
    // remembered offer counts (RFC 9000 section 7.4.1), so it follows the limits
    streams.peerResetStreamAt = tp.resetStreamAt && config.resetStreamAt
}

internal class ConnectionHandshakeSink(
    private val core: ConnectionCore,
) : HandshakeSink {
    override fun onCryptoData(
        level: Int,
        data: ByteArray,
    ) {
        core.cryptoStreams.send[level].enqueue(data, 0, data.size, false)
    }

    override fun onKeys(
        level: Int,
        direction: Direction,
        protector: PacketProtector,
    ) {
        val space =
            if (level == 0) {
                0
            } else if (level == 2) {
                1
            } else {
                2
            }
        if (core.spaceDiscarded[space]) {
            protector.close()
            return
        }
        if (level == 3) {
            try {
                requirePeerTransportParameters()
            } catch (t: Throwable) {
                protector.close() // not stored: nobody else would close it (RFC 9001 section 8.2 closes the connection)
                throw t
            }
        }
        if (level == 1 && (core.state != ConnectionState.Handshaking || (direction == Direction.Write) != (core.role == TlsRole.Client))) {
            protector.close()
            return
        } // 0-RTT keys: written by a client, read by a server, only during the handshake
        if (direction ==
            Direction.Read
        ) {
            core.readKeys[level]?.close()
            core.readKeys[level] = protector
            // the last moment the client runs on the remembered parameters alone: the server's transport parameters (in its
            // EncryptedExtensions) are in, and no frame of a 1-RTT packet was read yet
            if (level == 3 && core.role == TlsRole.Client) core.recordLimitsAtOneRtt()
            // RFC 9001 section 4.1.3: TLS reads Handshake after Initial and never Initial again
            if (level == 2) core.cryptoStreams.seal(0)
        } else {
            core.writeKeys[level]?.close()
            core.writeKeys[level] =
                protector
        }
        if (level == 3 && core.keyPhase == null && core.readKeys[3] != null &&
            core.writeKeys[3] != null
        ) {
            core.keyPhase =
                KeyPhase(core.readKeys[3]!!, core.writeKeys[3]!!) { r, w ->
                    core.readKeys[3] = r
                    core.writeKeys[3] = w
                }
        }
        if (level == 3 && direction == Direction.Write && core.zeroRttSealedAtOneRttKey < 0) {
            core.zeroRttSealedAtOneRttKey = core.zeroRttPacketsSealed
        }
        if (level == 3 && direction == Direction.Write && core.writeKeys[1] != null) {
            core.writeKeys[1]?.close()
            core.writeKeys[1] = null
        } // RFC 9001 section 4.9.3: a client drops its 0-RTT key as soon as it has the 1-RTT one
        if (level == 1 && core.role == TlsRole.Server) core.events += ConnectionEvent.EarlyDataAccepted
        // 1-RTT packets that arrived before the keys (the server's 0.5-RTT flight with its NEW_CONNECTION_ID frames) are opened through
        // the key phase, which exists once both directions are installed: replay them then, whichever direction came last, or they sit
        // in the buffer until the peer's loss recovery resends their frames
        if (direction == Direction.Read && level != 3) core.receiver.replayBuffered(level)
        // a server still Handshaking would only hold its 1-RTT packets again (RFC 9001 section 5.7), a client in 0-RTT as well
        // (PacketReceiver: the 0-RTT is settled first): onHandshakeDone replays them
        val holdsOneRtt =
            core.state == ConnectionState.Handshaking && (core.role == TlsRole.Server || core.remembered != null)
        if (level == 3 && core.keyPhase != null && !holdsOneRtt) {
            core.receiver.replayBuffered(3)
        }
        if (level == 2) core.loss.handshakeKeysAvailable = true
    }

    override fun onSessionTicket(ticket: QuicSessionTicket) {
        val tp = core.peerTpEncoded
        if (tp == null || core.role != TlsRole.Client) {
            ticket.close()
            return
        }
        ticket.remembered = rememberedBlob(core.version.version, core.negotiatedAlpn, tp) // the negotiated version (RFC 9369 section 5)
        core.ticketReceived(ticket)
        core.events += ConnectionEvent.SessionTicket(ticket)
    }

    override fun onPeerTransportParameters(
        encoded: ByteArray,
        negotiatedVersion: Int,
    ) {
        // a server's TLS stack reads the extension of both ClientHellos when it sends a HelloRetryRequest. RFC 8446 section 4.1.2
        // (RFC 9846 section 4.2.2): the client "MUST send the same ClientHello without modification", but for a few extensions that
        // this one is not among. So the first parameters are the peer's, on either side: everything below runs once, the choice of
        // the version included
        core.peerTpEncoded?.let { first ->
            if (first.contentEquals(encoded)) return
            throw QuicWireException(TransportError.crypto(TLS_ILLEGAL_PARAMETER), 0, "the peer sent other transport parameters than before")
        }
        val tp =
            try {
                TransportParametersCodec.decode(
                    encoded,
                    if (core.role ==
                        TlsRole.Client
                    ) {
                        TlsRole.Server
                    } else {
                        TlsRole.Client
                    },
                )
            } catch (e: QuicWireException) {
                throw e
            }
        // authentication of connection IDs (RFC 9000 section 7.3): "Each endpoint includes the value of the Source Connection ID field
        // from the first Initial packet it sent in the initial_source_connection_id transport parameter", and "a mismatch between
        // values received from a peer in these transport parameters and the value sent in the corresponding Destination or Source
        // Connection ID fields of Initial packets" is "a connection error of type TRANSPORT_PARAMETER_ERROR or PROTOCOL_VIOLATION".
        // remoteCid is still that value here: the peer's first Initial fixed it (section 7.2) and nothing replaces it before the
        // handshake keys (an msquic server that names its later SCID fails here, msquic#4905)
        if (tp.initialSourceConnectionId !=
            core.remoteCid
        ) {
            throw QuicWireException(
                TransportError.TRANSPORT_PARAMETER_ERROR,
                0,
                "initial_source_connection_id does not match the Source Connection ID of the peer's first Initial",
            )
        }
        if (core.role == TlsRole.Client) {
            if (tp.originalDestinationConnectionId !=
                core.odcid
            ) {
                throw QuicWireException(TransportError.TRANSPORT_PARAMETER_ERROR, 0, "original_destination_connection_id mismatch")
            }
            if (tp.retrySourceConnectionId !=
                core.retryScid
            ) {
                throw QuicWireException(
                    TransportError.TRANSPORT_PARAMETER_ERROR,
                    0,
                    if (core.retryScid ==
                        null
                    ) {
                        "retry_source_connection_id without a Retry"
                    } else {
                        "retry_source_connection_id does not match the Retry"
                    },
                )
            }
            VersionNegotiationValidator.clientCheck(
                core.originalVersion.version,
                core.flightVersion.version,
                core.version.version,
                tp,
                core.receivedVnVersions,
                core.config.versions,
            )
        } else {
            VersionNegotiationValidator.serverCheck(core.originalVersion.version, negotiatedVersion, tp)
            val chosen =
                VersionProfile.of(negotiatedVersion)
                    ?: throw QuicWireException(TransportError.VERSION_NEGOTIATION_ERROR, 0, "negotiated version unknown")
            if (chosen != core.version) core.switchServerVersion(chosen)
        }
        core.peerTp = tp
        core.peerTpEncoded = encoded
        // qlog transport:version_information (quic-events-04 section 5.1): the version is settled with the peer's parameters
        core.qlog?.let { q ->
            val ours = core.configuredVersions()
            val client = core.role == TlsRole.Client
            q.versionInformation(
                server = if (client) tp.availableVersions else ours,
                client = if (client) ours else tp.availableVersions,
                chosen = core.version.version,
                now = core.now,
            )
        }
        // qlog transport:parameters_set (quic-events-04 section 5.3): ours and the peer's, once the peer's are accepted (a
        // forged Initial never gets here, so it opens no trace)
        core.qlog?.let { q ->
            q.pendingLocalTp?.let { q.parametersSet(local = true, tp = it, now = core.now) }
            q.pendingLocalTp = null
            q.parametersSet(local = false, tp = tp, now = core.now)
        }
        tp.statelessResetToken?.let { core.cids.setPeerResetToken(0, it) }
        tp.preferredAddressCid?.let { core.cids.adoptPreferredAddressCid(it, tp.preferredAddressToken!!) }
        // RFC 9000 section 7.4.1: while 0-RTT is in use only the remembered limits (and reset_stream_at) apply; settleZeroRtt
        // applies these with 1-RTT
        if (core.remembered == null || core.testApplyPeerLimitsOnReceipt) core.applyPeerLimits(tp)
        core.loss.peerAckDelayExponent = tp.ackDelayExponent
        core.loss.peerMaxAckDelay = tp.maxAckDelayMs.milliseconds
        core.peerGreaseQuicBit = tp.greaseQuicBit
        core.peerIdleMs = tp.maxIdleTimeoutMs
        core.cids.setPeerLimit(tp.activeConnectionIdLimit)
        // RFC 9000 section 14.3: never probe above the peer's max_udp_payload_size, nor send above it from a configured start
        core.applyPeerMaxUdpPayloadSize()
    }

    /**
     * RFC 9001 section 8.2: by the time TLS has 1-RTT keys the peer's quic_transport_parameters extension (ClientHello or
     * EncryptedExtensions) has been processed; without it the connection closes with missing_extension (0x016d), before the
     * transport parameter checks of RFC 9000 section 7.3 could be skipped.
     */
    private fun requirePeerTransportParameters() {
        if (core.peerTp == null) {
            throw QuicWireException(TransportError.crypto(109), 0, "no quic_transport_parameters extension from the peer")
        }
    }

    override fun onHandshakeDone() {
        if (core.state != ConnectionState.Handshaking) return
        requirePeerTransportParameters()
        // the Handshake level ends with the peer's Finished; sealed only now, since a TLS stack may hand a server its 1-RTT
        // read key before that Finished arrives (BoringSSL's QUIC API and NullTlsSession do)
        core.cryptoStreams.seal(2)
        if (core.role == TlsRole.Client) {
            core.settleZeroRtt()
            if (core.state != ConnectionState.Handshaking) return
            if (core.earlyAccepted == true) core.events += ConnectionEvent.EarlyDataAccepted
        } else {
            core.earlyAccepted = core.handshake.session.earlyDataAccepted
            if (core.readKeys[1] == null) core.receiver.dropBufferedLevel(1) // refused 0-RTT is never processed (RFC 9001 section 4.6.2)
        }
        core.state = ConnectionState.Established
        val session = core.handshake.session
        if (core.role == TlsRole.Client && session.trustCommitPending) {
            core.trustCommitAwaited = true
            core.events += ConnectionEvent.TrustCommitRequested(session)
        } else {
            core.events += ConnectionEvent.HandshakeCompleted
        }
        if (core.role == TlsRole.Server) {
            core.sendHandshakeDone = true
            core.confirmHandshake()
        }
        // the 1-RTT packets held for the handshake's end: a server's until the client's Finished was verified (RFC 9001 section
        // 5.7), a 0-RTT client's until its 0-RTT was settled above (section 4.6.2: the server's frames meet the reset streams
        // and limits of a rejection, never the early ones; its EarlyDataRejected comes before any of their events)
        core.receiver.replayBuffered(3)
    }

    override fun onVerifyRequested(chain: List<Certificate>) {
        core.events += ConnectionEvent.VerifyRequested(chain, core.handshake.session)
    }

    override fun onSniRequested(clientHello: io.kuicksilver.tls.ClientHelloInfo) {
        core.events += ConnectionEvent.SniRequested(clientHello, core.handshake.session)
    }

    override fun onTlsFailure(
        exception: TlsException,
        alert: Int?,
    ) {
        // RFC 9001 section 4.6.1: a max_early_data_size other than 0xffffffff "MUST be treated as a connection error of type
        // PROTOCOL_VIOLATION"; OpenSSL fails it with illegal_parameter (SSL_R_INVALID_MAX_EARLY_DATA)
        val code = (exception as? TlsException.Protocol)?.openSslCode
        val invalidMaxEarlyData = code == (OPENSSL_LIB_SSL shl 16 or SSL_R_INVALID_MAX_EARLY_DATA)
        // RFC 9849 sections 6.1.6 and 6.1.7: the flight before an ech_required is sent with the close
        core.closeAfterFlight = alert == ECH_REQUIRED_ALERT && exception is TlsException.EchRejected
        core.fail(
            if (invalidMaxEarlyData) TransportError.PROTOCOL_VIOLATION else TransportError.crypto(alert ?: 80),
            0,
            exception.message ?: "TLS failure",
            exception,
        )
    }
}

private const val OPENSSL_LIB_SSL = 20
private const val ECH_REQUIRED_ALERT = 121
private const val TLS_ILLEGAL_PARAMETER = 47
private const val SSL_R_INVALID_MAX_EARLY_DATA = 174
