// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class)

package io.kuicksilver.quic.core

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.EcnState
import io.kuicksilver.quic.PREFERRED_SOCKET
import io.kuicksilver.quic.PathChangeReason
import io.kuicksilver.quic.PathFailureReason
import io.kuicksilver.quic.PathId
import io.kuicksilver.quic.PathState
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.recordForTest
import io.kuicksilver.quic.recovery.SentFrames
import io.kuicksilver.quic.recovery.SpaceId
import io.kuicksilver.quic.wire.ConnectionId
import io.kuicksilver.quic.wire.QuicWireException
import io.kuicksilver.tls.TlsRole
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

// Paths of a [ConnectionCore]: PMTUD and ECN per path, peer connection IDs, path validation, migration and NAT rebinding (RFC 9000
// sections 5.1, 8.2, 9 and 13.4; RFC 8899).

/**
 * The largest datagram a path may send (RFC 8899 MAX_PLPMTU, section 4.4: "the minimum of the local MTU and EMTU_R", which "MAY be
 * reduced by an application"): our `max_udp_payload_size`, `maxSendUdpPayloadSize`, the peer's `max_udp_payload_size` once known,
 * or the one a 0-RTT ticket remembers until then (RFC 9000 sections 7.4.1, 18.2: "an additional constraint on datagram size in the same way as the path MTU"), and with `pmtud` off the
 * configured start, which the path then never exceeds.
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal fun ConnectionCore.pmtudUpperBound(): Int {
    var b = minOf(config.maxUdpPayloadSize, config.maxSendUdpPayloadSize).toLong()
    // RFC 9000 section 7.4.1: before the server's parameters arrive, 0-RTT uses the remembered max_udp_payload_size
    (peerTp ?: remembered)?.let { b = minOf(b, it.maxUdpPayloadSize) }
    if (!config.pmtud) b = minOf(b, config.initialUdpPayloadSize.toLong())
    return b.toInt()
}

/**
 * Whether a path on a socket that sets DF runs [Pmtud]: with `pmtud` on, and with it off when the configured start is above 1200,
 * so black-hole detection watches that size (RFC 9000 section 14.2: without DPLPMTUD or PMTUD "QUIC endpoints SHOULD NOT send
 * datagrams larger than the smallest allowed maximum datagram size").
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal val ConnectionCore.runsPmtud: Boolean get() = config.pmtud || config.initialUdpPayloadSize > 1200

/** The size the connection's first path starts with on a DF socket: `initialUdpPayloadSize` within [pmtudUpperBound]. */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal fun ConnectionCore.configuredStartSize(): Int = maxOf(1200, minOf(config.initialUdpPayloadSize, pmtudUpperBound()))

/**
 * The peer's transport parameters arrived, or a 0-RTT ticket's remembered ones were taken (RFC 9000 sections 7.4.1, 14.3): every path's search stays at or below its `max_udp_payload_size`,
 * and a path already sending more (a configured start above it) drops to it.
 */
internal fun ConnectionCore.applyPeerMaxUdpPayloadSize() {
    for (i in 0 until paths.all.size) {
        val p = paths.all[i]
        val m = p.pmtud ?: continue
        m.limitUpperBound(pmtudUpperBound())
        if (m.current != p.mtu) setMtu(p, m.current)
    }
}

internal fun ConnectionCore.setMtu(
    p: Path,
    mtu: Int,
) {
    if (p.mtu ==
        mtu
    ) {
        return
    }
    p.mtu = mtu
    p.cc.onMtuUpdate(mtu)
    ccMtuUpdatesForTest.recordForTest(mtu)
    events += ConnectionEvent.MtuUpdated(p.id, mtu)
    qlog?.metricsUpdated(stats, now)
}

/**
 * A Packet Too Big about a datagram of this connection (RFC 8899 section 4.6, RFC 9000 section 14.2.1), [payload] bytes of UDP payload
 * already at least 1200: true when it passes as a hint for the active path's DPLPMTUD. It must be about the active path (the socket
 * it came on and the destination it quotes), quote the start of one of our packets there (a short header with the peer ID that path
 * uses, or a long header with our ID as source), and claim a size this path did send something larger than. ICMP is spoofable:
 * even then it only settles probes or drops the size to 1200 provisionally, until a probe of the old size settles it ([Pmtud.onPtb]).
 * A quote that matched no connection ID bytes (zero-length IDs) rests on the address and port alone, which RFC 9000 section 14.2.1
 * does not count as validation ("when possible, connection IDs"): such a message is ignored, neither lowering the size in use nor
 * capping the search.
 */
internal fun ConnectionCore.acceptPacketTooBig(
    quote: ByteArray,
    len: Int,
    to: InetSocketAddress,
    payload: Int,
    socket: PathId,
): Boolean {
    if (!config.pmtudIcmpHints || len < 1) return false
    val p = paths.active
    val m = p.pmtud ?: return false
    if (p.socket != socket || !p.isRemote(to) || p.largestSent <= payload) return false
    val first = quote[0].toInt() and 0xff
    var idBytes = 0
    val ours =
        if (first and 0x80 == 0) {
            val d = dcidFor(p) ?: return false
            idBytes = d.length
            // at least one byte past the ID: with a zero-length peer ID the first byte alone would do, which any datagram matches
            len >= 1 + d.length + 1 && d.contentEquals(quote, 1, d.length)
        } else {
            // version(4) | dcid len | dcid | scid len | scid: the source is our ID, the destination the peer's
            if (len < 6) return false
            val dl = quote[5].toInt() and 0xff
            if (len < 7 + dl) return false
            val sl = quote[6 + dl].toInt() and 0xff
            idBytes = dl + sl
            len >= 7 + dl + sl && remoteCid.length == dl && remoteCid.contentEquals(quote, 6, dl) && localCid.length == sl &&
                localCid.contentEquals(quote, 7 + dl, sl)
        }
    if (!ours || idBytes == 0) return false
    if (m.onPtb(payload, now)) setMtu(p, m.current)
    return true
}

/**
 * A new DPLPMTUD search for a path now at [start] bytes. Probes already sent, by a search it replaces, are not its own: their late
 * acknowledgments concern the old address or the old capabilities and must not raise the new search's size.
 */
internal fun ConnectionCore.newPmtud(
    start: Int,
    waitForData: Boolean = !applicationDataSinceConfirmed,
): Pmtud {
    val upper = pmtudUpperBound()
    return Pmtud(
        upperBound = upper,
        start = minOf(start, upper),
        sentAfterPn = loss.space(SpaceId.Application).nextPn - 1,
        // every search waits for the connection's first application data after confirmation (RFC 8899 section 4.3,
        // Pmtud.waitsForData): the first one, made during the handshake, and one made later for new capabilities, a new socket or a
        // new address while the connection has sent none (a download-only client that migrates does not start probing)
        waitForData = waitForData,
    )
}

/** The socket refused a datagram of [size] bytes as larger than the MTU the kernel knows (EMSGSIZE): settles a probe of that size. */
internal fun ConnectionCore.onEmsgsize(size: Int) {
    if (!config.pmtudIcmpHints) return
    paths.active.pmtud?.onEmsgsize(size, now)
}

internal fun ConnectionCore.ecnCeReceived(): Long {
    var n = 0L
    for (i in 0 until 3) {
        if (spaceDiscarded[i]) continue
        loss.space(SpaceId.entries[i]).ack.ecnCounts?.let {
            n +=
                it[2]
        }
    }
    return n
}

internal fun ConnectionCore.ecnPathFailed(p: Path) {
    if (p.ecn.state == EcnState.Failed &&
        !p.ecnFailureReported
    ) {
        p.ecnFailureReported = true
        onEcnFailed?.invoke(p.id)
    }
}

/**
 * Whether an ack-eliciting packet above the 1200-byte base (not a PMTU probe) sent on [p] awaits acknowledgement: only such
 * packets can vanish in an MTU black hole, so repeated PTOs over small packets alone (the receiving side of a transfer whose
 * peer stalls) say nothing about the MTU.
 */
internal fun ConnectionCore.largePacketUnanswered(p: Path): Boolean {
    // the Initial and Handshake spaces too: a configured start above 1200 sends the handshake at that size, and a path that cannot
    // carry it gets no ACK at all, so only repeated PTOs show it (RFC 8899 section 4.3)
    for (space in SpaceId.entries) {
        if (spaceDiscarded[space.ordinal]) continue
        for (s in loss.space(space).sent) {
            if (s.ackEliciting && s.pathId == p.id.value && s.datagramSize > 1200 &&
                s.frames.flags and SentFrames.PMTU_PROBE == 0
            ) {
                return true
            }
        }
    }
    return false
}

/** After an ACK frame or a loss timer: a path whose large packets vanished while nothing full-size got through falls back to 1200 (decided once all of the ACK's losses and acknowledgements are in). */
internal fun ConnectionCore.checkPmtuBlackHoles() {
    for (i in 0 until paths.all.size) {
        val p = paths.all[i]
        val m =
            p.pmtud ?: continue
        if (m.takeBlackHole(now)) setMtu(p, m.current) // 1200
    }
}

// connection IDs from the peer ([ConnectionIdManager] manages them)
internal fun ConnectionCore.onNewConnectionId(
    seq: Long,
    retirePriorTo: Long,
    cid: PacketBuffer,
    off: Int,
    len: Int,
    tokenOff: Int,
) {
    val dup = cids.onNewConnectionId(seq, retirePriorTo, cid, off, len, tokenOff)
    remoteCid =
        cids.activePeerCid()
    if (dup) glitch(0x18)
    resumeCidWaiters()
}

/**
 * Client, RFC 9000 section 9.6.2: the move to the validated preferred-address path [p] — a switch to it, or, for a probe carried by
 * the application's path ([Path.carrier], section 9.6.3), that path taking the preferred address ([adoptPreferred]) — with the ID it
 * probed with ("A client constructs packets using any previously unused active connection ID", section 9.6.1) or, when the server
 * retired that one meanwhile (a Retire Prior To), a spare one. Never the ID in use toward the original address (section 9.5: "MUST NOT
 * reuse a connection ID when sending to more than one destination address"): with none, the move waits for the server's next
 * NEW_CONNECTION_ID (`preferredMoveWaiting`, [resumeCidWaiters]). A carried probe whose application path is not the active one moves
 * nothing: that path takes the address and reports the validation, and the application's switch to it is the move.
 */
private fun ConnectionCore.moveToPreferredAddress(p: Path) {
    preferredMoveWaiting = null
    if (movedToPreferred || p === paths.active || !paths.all.contains(p)) return
    val carrier = usableCarrier(p)
    if (carrier != null) {
        if (carrier === paths.active && p.peerCid?.let { cids.isActive(it) } != true && !cids.hasSparePeer()) {
            preferredMoveWaiting = p
            return
        }
        adoptPreferred(carrier, p) // the application's path reports the validation; this one it never knew of
        return
    }
    if (dcidFor(p) == null) {
        preferredMoveWaiting = p
        return
    }
    val old = paths.active
    switchPath(p, PathChangeReason.PreferredAddress, challengeOld = false)
    movedToPreferred = true
    if (old !== paths.active) {
        paths.remove(old)
        releasePathCid(old)
    }
}

/** The application's path that carries the preferred-address probe [p] (RFC 9000 section 9.6.3), while it is still there. */
private fun ConnectionCore.usableCarrier(p: Path): Path? = p.carrier?.takeIf { it.state != PathState.Closed && paths.all.contains(it) }

/**
 * Paths that waited for a peer connection ID start their validation now that one may be spare (RFC 9000 section 9.5), and a client's
 * move to the validated preferred address that waited for one is made.
 */
private fun ConnectionCore.resumeCidWaiters() {
    if (role == TlsRole.Client) preferredMoveWaiting?.takeIf { it.state == PathState.Validated }?.let { moveToPreferredAddress(it) }
    val a = paths.active
    if (a.waitsForPeerCid) {
        val cur = cids.currentPeer
        if (cur != null && cur !== a.keptPeer && cids.isActive(cur) && !cur.heldByPath && cur.sentOnlyTowards(a.remoteKey, a.remote.port)) {
            // the kept ID went (a Retire Prior To) and the current one never went elsewhere
            remoteCid = cur.cid
            releasePeerCidWait(a, WaitRelease.RetirePriorTo)
        } else {
            // the reverted active path takes the first ID the client gives; the one it kept from elsewhere is retired
            val fresh = cids.takePathPeer()
            if (fresh != null) {
                cids.makeCurrent(fresh)
                remoteCid = fresh.cid
                if (cur != null && cur !== fresh) cids.releasePathPeer(cur)
                releasePeerCidWait(a, WaitRelease.NewId)
            }
        }
    }
    for (i in 0 until paths.all.size) {
        val p = paths.all[i]
        if (p.awaitingCid && p.state == PathState.Validating && p !== paths.active && dcidFor(p) != null) startValidation(p)
    }
}

/**
 * [p], not the active path, has no peer connection ID of its own and the peer gave us none spare (on a client typically right
 * after the handshake, before its NEW_CONNECTION_ID frames arrived; on a server a path the client left while the server waited
 * for an ID, [Path.waitsForPeerCid]). Reusing the active path's ID would let an observer link the paths (RFC 9000 section 9.5), so
 * no PATH_CHALLENGE goes out: the path waits up to the validation timeout for a NEW_CONNECTION_ID ([resumeCidWaiters]) and then
 * fails with [PathFailureReason.NoSpareConnectionId]. quic-go keeps such a path queued for probing until an ID arrives
 * (path_manager_outgoing.go NextPathToProbe); ngtcp2 and quiche refuse at once (NGTCP2_ERR_CONN_ID_BLOCKED, OutOfIdentifiers).
 */
internal fun ConnectionCore.awaitPeerCid(p: Path) {
    if (!p.awaitingCid) {
        p.awaitingCid = true
        // a validation under way that lost its ID keeps its period: section 8.2.4's timeout is not started over by the wait
        p.challengeDeadline = minOf(p.challengeDeadline, now + validationTimeout())
    }
    p.challengePending = false
    p.nextChallengeAt = TimeMark.NEVER
}

/**
 * A validation of [p], not the active path, that waits for a peer ID of its own ([awaitPeerCid]) starts afresh once [p] can send
 * without a NEW_CONNECTION_ID: the client's packets there carried the active path's ID of ours, so the current one may be kept
 * (section 9.5's MAY, [DcidChoice.Kept]), or a spare reserved elsewhere was given back unused. [dcidChoiceFor] decides without
 * reserving anything. Without it, the validation would send nothing for its whole period and fail with an ID at hand, against
 * section 9.3.3's "MUST validate the previously active path".
 */
internal fun ConnectionCore.resumeOnceSendable(p: Path) {
    if (p.awaitingCid && p.state == PathState.Validating && p !== paths.active && dcidChoiceFor(p) != DcidChoice.None) startValidation(p)
}

/** [resumeOnceSendable] for every path: at each poll, so an ID that became usable by any means is used. */
internal fun ConnectionCore.resumeSendableWaiters() {
    for (i in 0 until paths.all.size) resumeOnceSendable(paths.all[i])
}

/**
 * RETIRE_CONNECTION_ID: the ID keeps routing for 3 x PTO (RFC 9000 section 5.1.2); one for an ID already gone, or one whose
 * replacement waits because the peer retires faster than we replace (ConnectionIdManager.fill), costs a glitch token.
 */
internal fun ConnectionCore.onRetireConnectionId(seq: Long) {
    if (!cids.onPeerRetired(seq, now + pto() * 3)) glitch(0x19)
}

/**
 * The validation timeout RFC 9000 section 8.2.4 recommends: "three times the larger of the current PTO or the PTO for the new path
 * (using kInitialRtt, as defined in [QUIC-RECOVERY])". The new path's PTO is RFC 9002's before any sample (section 6.2.2: smoothed_rtt
 * = kInitialRtt, rttvar = kInitialRtt / 2), so 3 x kInitialRtt plus the peer's max_ack_delay once the handshake is confirmed: 3.07 s
 * with the default 333 ms. The configured initial RTT, never an RTT remembered for the first path: "the new path could have a longer
 * round-trip time".
 */
internal fun ConnectionCore.validationTimeout(): Duration {
    val current = pto()
    val k = config.newPathInitialRtt
    val v4 = k * 2
    val fresh =
        k + (if (v4 > 1.milliseconds) v4 else 1.milliseconds) + (if (loss.handshakeConfirmed) loss.peerMaxAckDelay else Duration.ZERO)
    return (if (current > fresh) current else fresh) * 3
}

/** False for a 1-RTT datagram from a new address the server must not follow: migration disabled, or a loopback/link-local address when the connection is not on one. */
internal fun ConnectionCore.migrationAllowedFrom(from: InetSocketAddress): Boolean {
    if (!config.allowMigration) return false
    if (config.allowMigrationToLoopback) return true
    val special = AddressClass.isLoopback(from) || AddressClass.isLinkLocal(from)
    return !special || AddressClass.isLoopback(path.remote) || AddressClass.isLinkLocal(path.remote)
}

/** Both local ends are the same IP, or both unknown (the socket does not report destinations). */
private fun sameLocal(
    a: InetSocketAddress?,
    b: InetSocketAddress?,
): Boolean = a === b || (a != null && b != null && AddressClass.ipBytes(a).contentEquals(AddressClass.ipBytes(b)))

private fun ConnectionCore.sameIp(
    a: InetSocketAddress,
    b: InetSocketAddress,
): Boolean = AddressClass.ipBytes(a).contentEquals(AddressClass.ipBytes(b))

/**
 * RFC 9000 section 9.4: "On confirming a peer's ownership of its new address, an endpoint MUST immediately reset the congestion
 * controller and round-trip time estimator for the new path to initial values ... unless the only change in the peer's address is
 * its port number". A handshake-time change of the active path's address from [old] to another IP (a move, a return, the
 * candidate's adoption) starts [p] over: a fresh congestion controller and pacer, the initial RTT of a new path, ECN validated afresh,
 * and 1200 bytes with DPLPMTUD started again ([initServerPath] does the same for a path the client opens; a port-only change keeps everything, as
 * [Path.inheritFrom]). What is in flight stays with the controller that counted it.
 */
private fun ConnectionCore.resetForNewIp(
    p: Path,
    old: InetSocketAddress,
) {
    if (sameIp(old, p.remote)) return
    paths.retire(p.cc) // what it counted stays with it until acknowledged, lost or abandoned ([settleRetired])
    p.cc = config.congestionController()
    p.pacer =
        io.kuicksilver.quic.recovery
            .Pacer()
    p.rtt =
        io.kuicksilver.quic.recovery
            .RttEstimator(config.newPathInitialRtt)
    // what went to the old IP samples nothing here any more (section 9.4: "MUST NOT contribute to ... RTT estimation for the new path")
    p.rttEpoch = p.addressEpoch
    if (p === paths.active) {
        loss.rtt = p.rtt
        loss.rttEpochFrom = p.rttEpoch
        loss.resetPtoBackoff() // it measured the old address ([switchPath])
    }
    setMtu(p, 1200)
    p.pmtud?.let { p.pmtud = newPmtud(1200) }
    // RFC 9000 section 13.4.2: "an endpoint validates the ECN counts for each network path"; what the old address showed says nothing
    // about the new one (a bleaching middlebox there, or none)
    p.ecn = EcnValidator().also { if (p.caps.ecnSend) it.enable() }
    p.ecnSince = now
}

/** The qlog `packet_dropped` reason of a packet from a new client address refused because no path slot may be freed. */
internal const val REFUSED_PATH_LIMIT = "path_limit"

/** qlog's reason for a packet refused because the budget of new paths is spent ([PathBudget]). */
internal const val REFUSED_MIGRATION_RATE = "migration_rate"

/**
 * Whether an authenticated 0-RTT or 1-RTT packet [pn] from [from] on [socket] is processed, decided before any of its frames
 * (`PacketReceiver`). Always on a client (it takes datagrams only from its paths' addresses) and from an address a path has. A server
 * makes the path of a new address now, or refuses the packet (false), which is then dropped unprocessed and unacknowledged. Made
 * here, so a PATH_CHALLENGE in it is always answered on its own path (RFC 9000 section 8.2.2: "MUST respond", "on the network path
 * where the PATH_CHALLENGE frame was received"): before, the challenge found no slot after the packet was already being processed and
 * was left unanswered. Four paths already: the packet is refused when no slot may be freed for it, by the rule its frames will have
 * (a packet numbered above the largest non-probing one could migrate and may abandon any validation, section 8.2.4; a probe only one
 * silent for max(3 x PTO, 5 s), quic-go's pathTimeout); otherwise the path is made beside the four and which one gives way is decided
 * once its frames were read, as before 0.3.0 ([settlePathOverflow]: one validated by a PATH_RESPONSE in the same packet stays, and
 * a probe takes no slot from a validation heard from recently unless none other can go). What depends on the frames (inheriting the congestion state on a NAT rebinding,
 * the socket's ECN and DPLPMTUD, the validation) waits for the path's first sight ([Path.opened]: [onPathChallenge], [onPathPacket]).
 * A refused address gets nothing (no path, no PATH_RESPONSE, no glitch token, no close): an observer can replay genuine packets from
 * any source (section 21.1.3.2: it "cannot cause a connection to close"). A closing connection makes no path (it reads only
 * CONNECTION_CLOSE, section 10.2.1).
 */
internal fun ConnectionCore.admitsPacketFrom(
    socket: PathId,
    from: InetSocketAddress,
    pn: Long,
    datagramBytes: Int,
): Boolean {
    if (role != TlsRole.Server || state == io.kuicksilver.quic.ConnectionState.Closing) return true
    val admitted =
        (socket == paths.active.socket && paths.active.isRemote(from)) || paths.byRemote(socket, from) != null ||
            admitNewPath(socket, from, pn, datagramBytes)
    if (!admitted) {
        pathGate!!.refused++ // admitNewPath made it
        return false
    }
    admittedPn = pn
    admittedPath = paths.byRemote(socket, from) // the active path too: one path per socket and address
    return true
}

/**
 * The path of the packet being processed, from [from] on [socket]: the one [admitsPacketFrom] found or made before its frames. A frame
 * of the same packet may have removed it since (an acknowledgement that settles a handshake-time candidate drops the candidate's path,
 * `dropHandshakeCandidate`, which held that address): it is made again as before the frames (a client, which has no gate, takes it as
 * it did before 0.3.0), which the removal left a slot for. Null only when no slot may be freed.
 */
private fun ConnectionCore.pathOfPacket(
    socket: PathId,
    from: InetSocketAddress,
): Path? {
    paths.byRemote(socket, from)?.let { return it }
    if (role == TlsRole.Client) {
        val p = paths.add(socket, from, config.congestionController(), config.newPathInitialRtt, now = now) ?: return null
        p.local = paths.active.local
        p.amplification.onReceived(receiver.datagramCredit)
        receiver.markDatagramCredited()
        return p
    }
    val pn = receiver.packetNumber
    val gone = admittedPath
    if (pn >= 0 && pn == admittedPn && gone != null && gone.socket == socket && gone.isRemote(from)) {
        // the gate admitted this packet already: its path is made again without the budget or the slot rule refusing it, so the
        // PATH_CHALLENGE it carries is answered (RFC 9000 section 8.2.2) and the packet is not counted as refused. The datagram was
        // credited to the removed path: the new one takes that path's accounting of the address, what was received there and what
        // was sent (section 8.1 is per address; crediting the datagram alone would forget the bytes sent), so the answer can leave
        admitNewPath(socket, from, pn, 0, readmitted = true)
        paths.byRemote(socket, from)?.amplification?.let { gone.amplification.run { it.restore(received, sent, validated) } }
    } else if (!admitsPacketFrom(socket, from, pn, receiver.datagramCredit)) {
        return null
    }
    return paths.byRemote(socket, from)
}

/** Paths of [Paths.all] older than `now` by this much and still validating may give way to a probe ([Paths.victim]). */
private fun ConnectionCore.probeCutoff(): TimeMark = now - maxOf(pto() * 3, PATH_IDLE_TIMEOUT)

/**
 * [admitsPacketFrom] for an address no path has: makes its path, or false when no slot may be freed ("path_limit") or the budget of new
 * paths is spent ("migration_rate", [PathBudget]: `QuicLimits.newPathBurst` at once, `newPathsPerSecond` after, the last token only
 * once the active path was quiet for a PTO; the first path on the preferred socket has its own). [readmitted]: the gate admitted the
 * packet being processed already and a frame of it removed its path since ([pathOfPacket]): made again without either rule.
 */
private fun ConnectionCore.admitNewPath(
    socket: PathId,
    from: InetSocketAddress,
    pn: Long,
    datagramBytes: Int,
    readmitted: Boolean = false,
): Boolean {
    val gate = pathGate ?: PathGate().also { pathGate = it }
    val full = paths.isFull
    val cutoff = if (pn > largestNonProbingPn) TimeMark.NEVER else probeCutoff()
    if (!readmitted) {
        if (full && paths.victim(cutoff) == null) {
            gate.lastRefusal = REFUSED_PATH_LIMIT
            return false
        }
        val budget = gate.budget ?: PathBudget(config.limits.newPathBurst, config.limits.newPathsPerSecond, now).also { gate.budget = it }
        if (socket == io.kuicksilver.quic.PREFERRED_SOCKET && !budget.preferredSpent) {
            budget.preferredSpent = true
        } else if (!budget.take(now, activeQuiet = now - lastReceivedOnActivePath >= pto())) {
            gate.lastRefusal = REFUSED_MIGRATION_RATE
            return false
        }
    }
    val p: Path
    if (!full) {
        p = paths.add(socket, from, config.congestionController(), config.newPathInitialRtt, now = now)!!
    } else {
        // the slot is freed once the frames are read ([settlePathOverflow])
        p = paths.addBeyondLimit(socket, from, config.congestionController(), config.newPathInitialRtt, now)
        gate.overflow = p
        gate.overflowCutoff = cutoff
    }
    gate.path = p
    gate.active = paths.active
    if (!readmitted) pathAdmittedForTest?.invoke(p) // a path made again for the same packet is no new path of the budget
    // a new client address: our end is the address its datagram reached; one the socket could not tell keeps the current source, but
    // never on another socket: the preferred address's (section 9.6) is not the address the connection was opened on
    p.local = serverLocal(receiver.local) ?: if (socket == paths.active.socket) paths.active.local else null
    p.amplification.onReceived(datagramBytes)
    if (datagramBytes > 0) receiver.markDatagramCredited()
    p.opened = false
    return true
}

/**
 * Server: the path of an authenticated packet that came from [from] on [socket] and reached our address [local] (null: the socket
 * did not say) takes that address when it has none yet: its first datagram's was unknown, and the route's choice of source, all it had
 * so far, need not be the address the client sends to. A known one never changes here ([Path.local]).
 * "Authenticated" says little of an Initial, whose keys are public (RFC 9001 section 5.2): who saw the client's first one can forge one
 * that teaches another address of this host, as they can end that handshake in other ways.
 * No new connection ID (section 9.5): a client takes packets from the address it sends to alone (section 9), so on a connection that got
 * this far the route's choice was that address, and what an earlier choice sent the client dropped.
 */
internal fun ConnectionCore.learnLocalAddress(
    socket: PathId,
    from: InetSocketAddress,
    local: InetSocketAddress?,
) {
    val at = serverLocal(local) ?: return
    val all = paths.all
    for (i in 0 until all.size) { // by index: per packet, an iterator would be its only allocation
        val p = all[i]
        if (p.local == null && p.socket == socket && p.isRemote(from)) p.local = at
    }
}

/**
 * The path [admitsPacketFrom] made beside four others for the packet just processed gets its slot: the path that gives way is chosen
 * now that the packet's frames were read, by the rule of before 0.3.0, when the path was made after them. [migrating]: the packet was
 * non-probing and the newest such one (null: unknown, its frames did not all run), so it may abandon any validation (RFC 9000 section
 * 8.2.4), a probe only one silent for long. When that rule frees none, the new path goes itself unless a PATH_CHALLENGE of the packet
 * is owed a response on it: the address is ignored, as before 0.3.0 (a probe from a fifth address leaves validations heard from
 * recently alone). Otherwise the gate's own rule decides, then any path neither active, nor last validated, nor this one gives way
 * (a PATH_RESPONSE in the packet may have made the validation the gate counted on the last validated path): the challenge "MUST" be
 * answered there (section 8.2.2).
 */
internal fun ConnectionCore.settlePathOverflow(migrating: Boolean?) {
    val gate = pathGate ?: return
    val p = gate.overflow ?: return
    gate.overflow = null
    if (!paths.isOverFull || p !in paths.all) return // a frame of the packet removed a path meanwhile
    val cutoff =
        when (migrating) {
            null -> gate.overflowCutoff
            true -> TimeMark.NEVER
            false -> probeCutoff()
        }
    val victim =
        paths.victim(cutoff, except = p)
            ?: (if (!paths.hasResponseFor(p) && paths.nextStrayResponseFor(p) < 0 && p !== paths.active) p else null)
            ?: paths.victim(gate.overflowCutoff, except = p)
            ?: paths.all.first { it !== p && it !== paths.active && it !== paths.lastValidated }
    paths.evict(victim)
}

/**
 * The end of every packet. The gate's record of it ([ConnectionCore.admittedPath]) goes, so a path removed meanwhile is not kept. When
 * [admitsPacketFrom] made a path for its source, one made beside four gets its slot ([settlePathOverflow]), and one whose first sight
 * never came (the packet's frames ended it early: an error, a close, a handshake-time rule that returns first) goes again, as it was
 * never made before 0.3.0, unless the connection moved there meanwhile, which then opens it.
 */
internal fun ConnectionCore.settleAdmitted() {
    admittedPath = null
    val gate = pathGate ?: return
    if (gate.overflow != null) settlePathOverflow(null)
    val p = gate.path ?: return
    val was = gate.active
    gate.path = null
    gate.active = null
    if (p.opened || p !in paths.all) return
    p.opened = true
    if (p === paths.active) {
        initServerPath(p, was ?: p)
        return
    }
    paths.remove(p)
    releasePathCid(p)
}

/** A 1-RTT packet authenticated from [from] on [socket]: a new address becomes a path under validation; its highest-numbered non-probing packet moves the connection there (RFC 9000 section 9.3). */
internal fun ConnectionCore.onPathPacket(
    socket: PathId,
    from: InetSocketAddress,
    pn: Long,
    nonProbing: Boolean,
) {
    val active = paths.active
    if (active.isRemote(from) &&
        socket == active.socket
    ) {
        if (nonProbing && pn > largestNonProbingPn) largestNonProbingPn = pn
        // a reverted path waiting for an ID: the client's packets from its address carry the ID of ours it used on the path the
        // connection left, so the current ID may follow it there (RFC 9000 section 9.5: "it MAY continue to use the current
        // connection ID with the new remote address while still sending from the same local address")
        if (active.waitsForPeerCid && rxDcidSeq >= 0 && rxDcidSeq == active.waitDcidSeq) releasePeerCidWait(active, WaitRelease.SameId)
        // only the highest-numbered packet so far tells which ID the client uses here now ([ConnectionCore.rxDcidNewest])
        if (rxDcidSeq >= 0 && rxDcidNewest) {
            val changed = rxDcidSeq != activeDcidSeq
            activeDcidSeq = rxDcidSeq
            active.lastRxDcidSeq = rxDcidSeq
            // the client changed to another ID of ours here: whether it showed the same one on another path is now relative to this one
            if (changed) compareWithActiveDcid()
        }
        active.lastReceivedAt = now
        return
    }
    if (role == TlsRole.Client) return // servers do not migrate (preferred_address is not supported)
    val p = pathOfPacket(socket, from) ?: return
    if (p.handshakeCandidate) {
        // the handshake-time candidate's address: the server does not move there on a packet's source (an off-path copy carries the
        // same packets, RFC 9000 section 9.3.3), only once the address answers its own PATH_CHALLENGE (adoptHandshakeCandidate)
        p.lastReceivedAt = now
        if (nonProbing && pn > largestNonProbingPn) largestNonProbingPn = pn
        return
    }
    if (!p.opened) {
        // the path's first sight, made for this packet ([admitsPacketFrom]); made beside four, one of them gives way now
        if (p === pathOverflow) {
            settlePathOverflow(nonProbing && pn > largestNonProbingPn)
            if (p.state == PathState.Closed) return // the address is ignored: no slot for a probe
        }
        p.opened = true
        // NAT rebinding keeps the congestion state (same network); the old address probes on a controller of its own. A move to our
        // preferred address changes the server's end of the path: fresh congestion state and RTT (RFC 9000 section 9.4); so does a
        // rebinding that reached another of our addresses (conservative: the path's other end may be another network path too)
        if (socket == active.socket && sameIp(from, active.remote) && sameLocal(p.local, active.local)) {
            p.inheritFrom(active, config.congestionController())
        }
        initServerPath(p, active)
        startValidation(p)
    } else if (p.state == PathState.Unknown || (p.state == PathState.Failed && p.standbyUntil <= now)) {
        startValidation(p) // a path first seen through the peer's probe is validated once it carries anything else
    }
    notePeerDcid(p)
    resumeOnceSendable(p) // the client's packet may have made an ID usable there (Kept, section 9.5)
    p.lastReceivedAt = now
    if (nonProbing &&
        pn > largestNonProbingPn
    ) {
        largestNonProbingPn = pn
        // no ID to send there without linking the paths (RFC 9000 section 9.5): stay until the client gives us one
        if (p.socket == PREFERRED_SOCKET && active.socket != PREFERRED_SOCKET) {
            // RFC 9000 section 9.6.2: non-probing packets go out from the preferred address only once the client's address is validated
            // there; until then they keep leaving the original socket
            p.preferredMovePn = pn
            if (p.state == PathState.Validated) moveToPreferredSocket(p) else p.preferredMovePending = true
        } else if (p.state != PathState.Failed &&
            dcidFor(p) != null
        ) {
            switchPath(
                p,
                if (sameIp(from, active.remote)) PathChangeReason.NatRebinding else PathChangeReason.PeerMigration,
                challengeOld = true,
            )
            // the ID of ours the client uses there is what [p]'s highest-numbered packet carried (notePeerDcid), which switchPath made
            // the active path's: this packet's own ID only if it was that one (a probing packet with a higher number may have come first)
        }
    }
}

/**
 * Server: a 0-RTT packet from [from] on [socket] was processed. A path made for it ([admitsPacketFrom]) that its frames did not set up
 * (a PATH_CHALLENGE among them, [onPathChallenge]) gets its socket's ECN and DPLPMTUD now, as one first seen through a challenge;
 * nothing moves before the handshake (RFC 9000 section 9), so it is validated only once a 1-RTT packet comes from there.
 */
internal fun ConnectionCore.onEarlyPathPacket(
    socket: PathId,
    from: InetSocketAddress,
) {
    if (role != TlsRole.Server) return
    val p = paths.byRemote(socket, from) ?: return
    if (p === pathOverflow) settlePathOverflow(false) // nothing migrates before the handshake is confirmed (section 9)
    if (p.opened || p.state == PathState.Closed) return
    p.opened = true
    initServerPath(p, paths.active)
}

/**
 * Server: the client moved to our preferred address and [p], on the preferred socket, is validated (RFC 9000 section 9.6): the
 * connection moves there and the original path closes, so nothing leaves the old socket any more.
 */
private fun ConnectionCore.moveToPreferredSocket(p: Path) {
    // only while the packet that asked for the move is still the newest non-probing one: a newer one on the original address since
    // (a client back there after its own validation of the preferred address failed, section 9.6.1) keeps the connection there, as
    // only the highest-numbered non-probing packet moves it (section 9.3)
    if (p.preferredMovePn != largestNonProbingPn) {
        p.preferredMovePending = false
        // the client's ID it reserved goes back as for any validated path the client did not probe (onPathResponse): it was sent on
        // that path, so it is retired, never used on another one (sections 5.1.2 and 9.5); a later move there reserves a fresh one
        if (!p.peerProbed) releasePathCid(p)
        return
    }
    if (dcidFor(p) == null) {
        p.preferredMovePending = true // no spare ID of the client's yet: on the next non-probing packet
        return
    }
    p.preferredMovePending = false
    val old = paths.active
    // the client's DCID on the original path, before the switch makes the preferred path's the active one's
    val originalDcidSeq = activeDcidSeq
    switchPath(p, PathChangeReason.PreferredAddress, challengeOld = false)
    if (old !== paths.active && old.socket != PREFERRED_SOCKET) {
        paths.remove(old)
        releasePathCid(old)
    }
    if (paths.active.socket == PREFERRED_SOCKET && !leftOriginalAddress) {
        leftOriginalAddress = true
        val ids = HashSet<io.kuicksilver.quic.wire.ConnectionId>()
        // the IDs we issued (live, or retired and still routing), the Retry SCID among them when it became our sequence-0 ID: the
        // original DCID and a Retry SCID kept only as an alias route Initials in the registry and are not in this list
        cids.forEachLocal { ids += it }
        leftAddressCids = ids
        // the client's DCID on the original path
        leftAddressPrimary = if (originalDcidSeq >= 0) cids.localCidOf(originalDcidSeq) else null
    }
}

/**
 * Server: the preferred-address sockets went down (the endpoint degrades, docs/guide/quic.md). A connection whose active path is there
 * is closed with INTERNAL_ERROR (the close may not reach the client: no socket is left on that address); a path there still under
 * validation or waiting for the move is given up and the connection stays on its original path (RFC 9000 section 9.6.1). True when
 * something changed. [now]: the time of the call, from which the closing period runs (section 10.2).
 */
internal fun ConnectionCore.preferredSocketDown(now: TimeMark): Boolean {
    this.now = now
    if (paths.active.socket == PREFERRED_SOCKET) {
        fail(TransportError.INTERNAL_ERROR, 0, "the server's preferred-address socket failed", null)
        return true
    }
    val gone = paths.all.filter { it.socket == PREFERRED_SOCKET }
    for (p in gone) {
        if (p.state != PathState.Failed) onPathFailed(p)
        paths.remove(p)
        releasePathCid(p)
    }
    return gone.isNotEmpty()
}

/**
 * Client, once the handshake is confirmed (RFC 9000 section 9.6): a path to the server's preferred address of the family in use,
 * under validation with the server's sequence-1 ID. Once only; nothing when `QuicConfig.followPreferredAddress` is off, the server
 * offers no address of this family, uses zero-length IDs, or points a client that reached it on a public address at a local one
 * (or any connection at an unspecified, multicast or broadcast address: threat-model 3.14).
 */
internal fun ConnectionCore.startPreferredProbe() {
    if (preferredProbeStarted) return
    preferredProbeStarted = true
    if (!config.followPreferredAddress) return
    val tp = peerTp ?: return
    if (!tp.preferredAddressPresent || remoteCid.length == 0) return
    val active = paths.active
    val v4 = AddressClass.ipBytes(active.remote).size == 4
    val target = (if (v4) tp.preferredIpv4 else tp.preferredIpv6) ?: return
    if (active.isRemote(target)) return
    if (AddressClass.isUnsafeDestination(target, originLocal = AddressClass.isLocalNetwork(active.remote))) return
    if (AddressClass.isReflectivePort(target.port)) return // a server must not aim our probes at a DNS, NTP or other reflector
    val p = paths.add(active.socket, target, config.congestionController(), config.newPathInitialRtt, evict = false) ?: return
    p.amplification.validated = true // our own probe toward the server: nothing to amplify against
    p.preferred = true
    initPathOnSocket(p, active) // the client's socket: its DPLPMTUD and ECN carry over (RFC 9000 sections 13.4.2, 14.2)
    startValidation(p)
}

/**
 * Client: a preferred-address path still under validation is closed and its address returned; null when there is none. An
 * application's migration from another socket probes the preferred address again from there ([probePreferredFrom]).
 */
internal fun ConnectionCore.abandonPreferredProbe(): InetSocketAddress? {
    val p = paths.all.firstOrNull { it.preferred && it !== paths.active && it.state != PathState.Validated } ?: return null
    paths.remove(p)
    releasePathCid(p)
    return p.remote
}

/**
 * Client, RFC 9000 section 9.6.3: "A client might need to perform a connection migration before it has migrated to the server's
 * preferred address. In this case, the client SHOULD perform path validation to both the original and preferred server address from
 * the client's new address concurrently." The application's path [app] (on its new socket) validates the original address; a second
 * path from the same socket validates the preferred address [target] with its own unused connection ID (section 9.5). Not when the
 * four paths are taken.
 */
internal fun ConnectionCore.probePreferredFrom(
    app: Path,
    target: InetSocketAddress,
) {
    val p = paths.add(app.socket, target, config.congestionController(), config.newPathInitialRtt, evict = false) ?: return
    p.amplification.validated = true // our own probe toward the server
    p.preferred = true
    p.carrier = app
    initPathOnSocket(p, app) // the application's socket and what it does
    startValidation(p)
}

/**
 * Client, RFC 9000 section 9.6.3: the preferred address validated from the socket of the application's path [app] ([probePreferredFrom]).
 * "If path validation of the server's preferred address succeeds, the client MUST abandon validation of the original address and
 * migrate to using the server's preferred address": [app], which owns the socket, takes the preferred address with its validation and
 * the connection ID it was probed with ([Path.swapAddressWith]); its validation of the original address ends, and [p] goes with the
 * original address and the ID used toward it. The active [app] moves at once (a change of the active path's address,
 * [PathChangeReason.PreferredAddress]); one under validation reports [ConnectionEvent.PathValidated], and the application's switch to it
 * is the move to the preferred address.
 */
private fun ConnectionCore.adoptPreferred(
    app: Path,
    p: Path,
) {
    val old = app.remote
    app.swapAddressWith(p)
    app.preferred = true
    p.carrier = null
    val probedWith = p.peerCid?.takeIf { cids.isActive(it) }
    p.peerCid = null
    if (app === paths.active) {
        val previous = cids.currentPeer
        if (probedWith != null) cids.makeCurrent(probedWith) else cids.rotatePeerCid(retireOld = false)
        if (previous != null && previous !== cids.currentPeer) cids.releasePathPeer(previous)
        remoteCid = cids.activePeerCid()
    } else {
        p.peerCid = app.peerCid
        app.peerCid = probedWith
    }
    paths.remove(p)
    releasePathCid(p)
    resetForNewIp(app, old)
    if (app === paths.active) {
        movedToPreferred = true
        events += ConnectionEvent.PathChanged(app.id, app.id, PathChangeReason.PreferredAddress)
    } else {
        events += ConnectionEvent.PathValidated(app.id)
    }
}

/**
 * Server, RFC 9000 section 9.5: every path but the active one compares the ID of ours its client last used there with the one the client
 * uses on the active path ([ConnectionCore.activeDcidSeq]), known only when both showed one. Called whenever that one changes (a switch
 * of the active path, the client changing its ID there, the first one seen there), so the comparison is never with a path or an ID
 * the connection left: the current ID follows the client to another address only when its packets there carried the ID the client
 * uses where the current ID goes ("the same Destination Connection ID field value").
 */
internal fun ConnectionCore.compareWithActiveDcid() {
    val active = paths.active
    for (i in 0 until paths.all.size) {
        val q = paths.all[i]
        if (q === active) continue
        q.peerDcidKnown = q.lastRxDcidSeq >= 0 && activeDcidSeq >= 0
        q.peerChangedDcid = q.peerDcidKnown && q.lastRxDcidSeq != activeDcidSeq
    }
}

/** Server: records whether the 1-RTT packet just received on [p] carries another of our IDs than the active path's packets. */
private fun ConnectionCore.notePeerDcid(p: Path) {
    if (p !== paths.active && rxDcidSeq >= 0 && rxDcidNewest) {
        p.lastRxDcidSeq = rxDcidSeq
        // unknown on the active path (a fallback to a path whose packets showed none): not "the same"
        p.peerDcidKnown = activeDcidSeq >= 0
        p.peerChangedDcid = p.peerDcidKnown && rxDcidSeq != activeDcidSeq
    }
}

/**
 * Server: a path the client opened toward our socket gets what that socket does for the active path: ECN validated afresh (RFC 9000
 * section 13.4.2) and DPLPMTUD with black-hole detection (RFC 8899 section 4.3; RFC 9000 section 14), starting from the MTU a NAT
 * rebinding inherited ([Path.inheritFrom]) or from 1200 on a new address.
 */
private fun ConnectionCore.initServerPath(
    p: Path,
    active: Path,
) = initPathOnSocket(p, active)

/**
 * A new path [p] gets what its socket does (`socketCaps`; [onSocket]'s capabilities when the socket was never described, which
 * shares it): its capabilities, ECN validated afresh (RFC 9000 section 13.4.2) and DPLPMTUD (RFC 9000 section 14), from [Path.mtu]
 * (1200 on a new address, or what a NAT rebinding inherited). A server's path on its preferred-address socket so gets that socket's,
 * not those of the main socket the connection came from.
 */
private fun ConnectionCore.initPathOnSocket(
    p: Path,
    onSocket: Path,
) {
    p.caps = socketCaps[socketKey(p.socket, p.remote)] ?: onSocket.caps
    if (p.caps.ecnSend) p.ecn.enable()
    // the search for a new address waits for application data unless the connection already sent some after confirmation
    // (Pmtud.waitsForData: a download-only client that moves sends no probes from there either)
    if (p.caps.df && runsPmtud && p.pmtud == null) {
        p.pmtud = newPmtud(p.mtu)
    }
}

/** A validating path silent this long may give its slot to a probe from a new address (quic-go's pathTimeout). */
private val PATH_IDLE_TIMEOUT: Duration = 5.seconds

/**
 * Starts a validation of [p]. Its first PATH_CHALLENGE is [spaced] a PTO after the latest one there (RFC 9000 section 8.2.1),
 * except for the full-size validation an undersized challenge's answer calls for: that challenge was answered, so the next one
 * is no repeat of an unanswered probe.
 */
internal fun ConnectionCore.startValidation(
    p: Path,
    spaced: Boolean = true,
) {
    p.revalidateAt = TimeMark.NEVER
    p.probeWaitsUntil = TimeMark.NEVER // a probe that waited for an ID follows this validation
    p.forgetChallenges()
    p.challengePending = true
    p.state = PathState.Validating
    p.handshakeValidated = false
    p.awaitingCid = false
    p.challengeRetries = 0
    p.challengeDeadline = now + validationTimeout()
    p.nextChallengeAt = now + nextChallengeDelay(p)
    if (spaced) spaceFirstChallenge(p)
    // a client probe reserves its peer ID now; without a spare one it waits for a NEW_CONNECTION_ID instead of spending its
    // validation period on challenges that cannot be sent (a server's path waits so at its first poll, [PacketBuilder])
    if (role == TlsRole.Client && p !== paths.active && dcidFor(p) == null) awaitPeerCid(p)
}

/**
 * RFC 9000 section 8.2.1: "An endpoint SHOULD NOT probe a new path with packets containing a PATH_CHALLENGE frame more frequently
 * than it would send an Initial packet." The first PATH_CHALLENGE of the validation [startValidation] just began on [p] leaves no
 * sooner than a PTO after the latest one there, whatever began it (a switch, a probe, a resumed wait for an ID, a validation
 * once more after one that timed out): until then it is not pending, and the repeat timer sends it at that time.
 */
private fun ConnectionCore.spaceFirstChallenge(p: Path) {
    val last = p.lastChallengeAt
    if (last == TimeMark.NEVER || now - last >= pto()) return
    p.challengePending = false
    p.nextChallengeAt = last + pto()
    p.challengeRetries = 0 // the timer's firing then sends the first challenge, no repeat: the schedule starts from it
}

/**
 * Section 9.3.3: "In response to an apparent migration, endpoints MUST validate the previously active path using a PATH_CHALLENGE
 * frame." The validation starts at once, but its first PATH_CHALLENGE leaves no sooner than one PTO after the latest one sent on
 * that path (section 8.2.1: "An endpoint SHOULD NOT probe a new path with packets containing a PATH_CHALLENGE frame more frequently
 * than it would send an Initial packet"). Without that gap, an observer racing copies of the client's datagrams from a second
 * address, with both alive, made every answer to a challenge the next apparent migration and the next challenge: an endless
 * exchange, one round per round trip, that only the AEAD confidentiality limit ended. quic-go keeps its probes of a path behind a
 * backoff (path_manager.go:93, :114-116) and switches only to validated paths; ngtcp2 does not validate a path again within ten
 * minutes of validating it (lib/ngtcp2_conn.c:9128, :14653), which skips the section 9.3.3 challenge altogether.
 */
private fun ConnectionCore.revalidatePreviousPath(p: Path) {
    val last = p.lastChallengeAt
    if (last != TimeMark.NEVER && now - last < pto()) {
        // the path keeps its state (it stays a fallback and may give its slot up as before); the validation starts at that time
        p.revalidateAt = last + pto()
    } else {
        startValidation(p)
    }
}

/** [revalidatePreviousPath]'s deferred validation of [p] is due: it starts unless the path is active again or already validating. */
internal fun ConnectionCore.onRevalidateDue(p: Path) {
    p.revalidateAt = TimeMark.NEVER
    if (p === paths.active) return
    if (p.state == PathState.Validated) {
        startValidation(p)
    } else if (p.state != PathState.Validating) {
        releasePathCid(p)
    }
}

/**
 * The gap before the next PATH_CHALLENGE repeat on [p]: one PTO for the first two repeats, so three challenges (at 0, 1 and 2 PTO from
 * the first one, which also starts the validation timeout: [newChallengeData]) go out inside the 3 x PTO timeout, then doubled on every further unanswered repeat (capped at 64 x PTO), so a dead path is not probed
 * once per PTO for as long as it is remembered (RFC 9000 sections 8.2.1 and 8.2.4; the backoff of RFC 9002 section 6.2.1, as quic-go's
 * path_manager_outgoing.go doubles its probe interval).
 */
internal fun ConnectionCore.nextChallengeDelay(p: Path): Duration {
    val r = p.challengeRetries
    val shift =
        if (r < 1) {
            0
        } else if (r < 7) {
            r - 1
        } else {
            6
        }
    p.challengeRetries++
    return pto() * (1 shl shift)
}

internal fun ConnectionCore.switchPath(
    p: Path,
    reason: PathChangeReason,
    challengeOld: Boolean,
) {
    val old = paths.active
    if (old === p) return
    dropHandshakeCandidate() // a migration after the handshake supersedes a handshake-time rebind still being decided
    val oldPeer = cids.currentPeer
    paths.active = p
    old.pacer.holdsData = false // what it held goes on the new path
    p.peerChangedDcid = false // relative to the active path, which this one is now
    // the ID of ours the client uses on the active path is this path's from now on, whatever moved the connection (a migration, a
    // fallback or revert of section 9.3.2), and every other path, the one left among them, compares with it: whether the client's
    // packets there carried another ID of ours than on this one (section 9.5), known only when both showed one. A comparison with the
    // path left would let a fallback path's ID follow the client to an address where it used the left path's ID, linking the two
    activeDcidSeq = p.lastRxDcidSeq
    compareWithActiveDcid()
    // a revert waiting for an ID sent nothing with the current one (section 9.3: "it will not be able to send anything on the new
    // path until the peer provides one"): that ID went only toward the address the connection left before, never toward [old]'s
    val oldWaited = old.waitsForPeerCid
    old.waitsForPeerCid = false // a path that is not the active one sends with an ID of its own (dcidFor), or not at all
    old.keptPeer = null
    old.waitDcidSeq = -1L
    // old.revalidateOnceSending stays: the address was not heard from recently, and is validated when the path is active again
    p.peerProbed = false
    // the PTO backoff measured the path the connection leaves: on a path with an RTT estimator of its own it starts over (as
    // ngtcp2's; a NAT rebinding, [Path.inheritFrom], keeps both)
    if (loss.rtt !== p.rtt) loss.resetPtoBackoff()
    loss.rtt = p.rtt
    loss.activePath = p.id.value
    loss.rttEpochFrom = p.rttEpoch
    // RFC 9000 section 9.3.3: probe the previous path too, against off-path forwarding
    if (challengeOld && old.state == PathState.Validated) revalidatePreviousPath(old)
    // a probe [old] waited with can go out now that [old] sends with an ID of its own: at once, unless the section 9.3.3 validation
    // is deferred (revalidatePreviousPath), which carries the probe (onRevalidateDue, or onProbeWaitOver if that comes first)
    if (oldWaited && old.probeWaitsUntil != TimeMark.NEVER && old.revalidateAt == TimeMark.NEVER && old.state != PathState.Validating) {
        startValidation(old)
    }
    // RFC 9000 section 9.5: the new path keeps the unused ID it probed with (or takes one); the old path keeps its own while it is still probed, otherwise it is retired
    val held = p.peerCid?.takeIf { cids.isActive(it) }
    p.peerCid = null
    val moved =
        if (held != null) {
            cids.makeCurrent(held)
            true
        } else {
            cids.rotatePeerCid(retireOld = false)
        }
    if (moved && oldPeer != null &&
        oldPeer !== cids.currentPeer
    ) {
        // a deferred revalidation (revalidatePreviousPath) counts as a validation under way: retiring the ID now would have the client
        // issue a new one at once, and under a copy race every switch would cost a NEW_CONNECTION_ID that the race turns into the
        // next switch. An ID [old] never sent with stays off it: probing [old]'s address with it would send it to a second
        // destination (section 9.5: "MUST NOT reuse a connection ID when sending to more than one destination address")
        if (!oldWaited && (old.state == PathState.Validating || old.revalidateAt != TimeMark.NEVER)) {
            oldPeer.heldByPath = true
            old.peerCid = oldPeer
        } else {
            cids.releasePathPeer(oldPeer)
        }
    }
    remoteCid = cids.activePeerCid()
    // RFC 9000 section 9.3: "After verifying a new client address, the server SHOULD send new address validation tokens": the client that
    // probes its new path first and moves there once it is validated (section 9.2) gets its token with the move; one that moves
    // first gets it with the validation ([onPathResponse]). One per IP ([issueNewToken])
    if (role == TlsRole.Server && p.state == PathState.Validated) issueNewToken(p.remote)
    events += ConnectionEvent.PathChanged(old.id, p.id, reason)
    pathChangedForTest?.invoke(p, reason)
    // a path whose stale address a revert could not validate (it could not send then) is validated now that it is active and can
    if (p.revalidateOnceSending && !p.waitsForPeerCid) {
        p.revalidateOnceSending = false
        startValidation(p)
    }
    // a validation of [p] that waited for an ID of its own (awaitPeerCid) starts afresh: as the active path it sends with the
    // current one, and its challenge never left
    if (p.awaitingCid && p.state == PathState.Validating && !p.waitsForPeerCid) startValidation(p)
    // a probe [p] waits with (left while it waited, back before its deferred validation was due) goes out now that it can send
    if (p.probeWaitsUntil != TimeMark.NEVER && !p.waitsForPeerCid && p.state != PathState.Validating) startValidation(p)
    qlog?.metricsUpdated(stats, now)
}

/**
 * The DCID of a packet to [p] (RFC 9000 section 9.5): the active path carries the current peer ID; any other path an unused one of its own,
 * reserved on its first packet. Null when the peer gave us no spare and reuse would link the paths; a server answering a new address from
 * the same socket may keep the current ID only while the client's packets there carry the same DCID as on the active path (section 9.5:
 * "Due to network changes outside the control of its peer ... it MAY continue to use the current connection ID"), and a zero-length ID
 * is never a link.
 */
internal fun ConnectionCore.dcidFor(p: Path): ConnectionId? =
    when (dcidChoiceFor(p)) {
        DcidChoice.Current -> {
            remoteCid
        }

        DcidChoice.Held -> {
            p.peerCid!!.cid
        }

        DcidChoice.Spare -> {
            val peer = cids.takePathPeer()!!
            p.peerCid = peer
            peer.cid
        }

        DcidChoice.Kept -> {
            p.peerCid = null
            linkCurrentId(p.lastRxDcidSeq)
            remoteCid
        }

        DcidChoice.None -> {
            p.peerCid = null
            null
        }
    }

/** Which peer ID a packet to a path carries ([dcidChoiceFor]). */
internal enum class DcidChoice {
    /** The current one: the active path's, or a path that may share it. */
    Current,

    /** The unused one the path reserved on its first packet. */
    Held,

    /** An unused one, reserved now. */
    Spare,

    /** The current one toward a new client address from the same local address (section 9.5's MAY). */
    Kept,

    /** None: sending would link the path to another. */
    None,
}

/**
 * The decision of [dcidFor] with none of its effects (no ID taken, no link fixed, a stale reservation left as it is), so that what
 * the tests and the fuzzer judge is the rule itself.
 */
internal fun ConnectionCore.dcidChoiceFor(p: Path): DcidChoice =
    when {
        p === paths.active || remoteCid.length == 0 -> {
            DcidChoice.Current
        }

        // the handshake-time candidate: the client did not choose this address change (a NAT rebinding), so the current ID may go
        // there too (section 9.5: "it MAY continue to use the current connection ID"); the client has no spare IDs to give before the
        // handshake
        p.handshakeCandidate -> {
            DcidChoice.Current
        }

        p.peerCid?.let { cids.isActive(it) } == true -> {
            DcidChoice.Held
        }

        cids.hasSparePeer() -> {
            DcidChoice.Spare
        }

        // the current ID only toward a new client address from the same local address (a NAT rebinding the client did not choose,
        // section 9.5 MAY); "MUST NOT reuse a connection ID when sending from more than one local address": a path that took another
        // address of ours (its first datagram reached it) waits for a spare one
        mayKeepCurrentId(p, paths.active) -> {
            DcidChoice.Kept
        }

        else -> {
            DcidChoice.None
        }
    }

/** Whether [dcidFor] would find a peer ID for [p], taking none (the connection fuzzer's check that owed responses leave, F10). */
internal fun ConnectionCore.hasDcidForTest(p: Path): Boolean = dcidChoiceFor(p) != DcidChoice.None

/** Fresh unpredictable data for the PATH_CHALLENGE about to go out on [p] (RFC 9000 sections 8.2.1 and 13.3). */
internal fun ConnectionCore.newChallengeData(p: Path): Long {
    var d = random.nextLong()
    while (d == 0L || p.answers(d)) d = random.nextLong()
    if (p.sentChallengeCount == 0 && p.state == PathState.Validating) {
        // RFC 9000 section 8.2.1: "To initiate path validation, an endpoint sends a PATH_CHALLENGE frame". The validation's period
        // and its repeats run from this first challenge, however late it leaves (spaced a PTO after the path's last one, held by
        // the anti-amplification limit, or no poll sooner): section 8.2.4's timeout "allows for multiple PTOs to expire prior to
        // failing path validation", so three challenges, at 0, 1 and 2 PTO from this one, go out before it fails
        // a first challenge a late poll sends after the deadline (pending since before, the timer not run yet) gives no new period
        if (p.challengeDeadline > now) p.challengeDeadline = maxOf(p.challengeDeadline, now + validationTimeout())
        p.challengeRetries = 0
        p.firstChallengeAt = now
        p.firstValidationTimeout = validationTimeout()
        p.onChallengeSent(d)
        p.lastChallengeAt = now
        p.nextChallengeAt = now + nextChallengeDelay(p)
        return d
    }
    // a repeat a late poll sends after the deadline (pending since before, the timer not run yet) leaves that deadline past
    if (p.state == PathState.Validating && p.challengeDeadline > now) extendForCurrentPto(p)
    p.onChallengeSent(d)
    p.lastChallengeAt = now
    // a repeat sent later than its timer (no poll sooner) must not bring the next one within a PTO of it (section 8.2.1: no more
    // often than an Initial)
    val earliest = now + pto()
    if (p.nextChallengeAt < earliest) p.nextChallengeAt = earliest
    return d
}

/**
 * RFC 9000 section 8.2.4: "three times the larger of the current PTO or the PTO for the new path", from the validation's first
 * PATH_CHALLENGE. When the PTO grew since that challenge (the active path changed, or its RTT did), the deadline moves to the
 * first challenge plus the timeout of now, so the repeats spaced by the larger PTO (section 8.2.1) still fit: "This timeout allows
 * for multiple PTOs to expire prior to failing path validation". Called at every repeat sent and whenever the gap defers one; it
 * never brings the deadline closer. The PTO is the peer's to raise (its RTT samples and max_ack_delay), so the deadline is capped:
 * never past the first challenge plus 3 x the validation timeout at that challenge ([Path.firstValidationTimeout], 9 x the larger
 * of that PTO and a new path's: at least 9.2 s, 156 s with the largest max_ack_delay), or a peer that raised the PTO before
 * every repeat could hold the validation without end with one challenge sent ("SHOULD abandon path validation based on a timer").
 */
internal fun ConnectionCore.extendForCurrentPto(p: Path) {
    val first = p.firstChallengeAt
    if (first == TimeMark.NEVER) return
    val vt = minOf(validationTimeout(), p.firstValidationTimeout * 3)
    p.challengeDeadline = maxOf(p.challengeDeadline, first + vt)
}

/**
 * A datagram from [p]'s address raised its anti-amplification budget (RFC 9000 section 8.1). A validation whose first PATH_CHALLENGE
 * the limit held sends it with the next poll, or when its section 8.2.1 gap ends, instead of at its next repeat timer: the timer
 * keeps its backoff (no wakeup every PTO while the budget stays short), and a budget that comes late in the validation timeout
 * still gets the challenge out, which then starts the validation's period and its repeats ([newChallengeData]).
 */
internal fun ConnectionCore.onPathCredited(p: Path) {
    if (p.state != PathState.Validating || p.sentChallengeCount != 0 || p.challengePending || p.awaitingCid) return
    if (p.amplification.validated || p.amplification.budget() < MIN_PROBE_BUDGET || p.challengeDeadline <= now) return
    val last = p.lastChallengeAt
    if (last != TimeMark.NEVER && now - last < pto()) {
        // the repeat timer sends it once the gap is met, and no later: its backoff may have put the next firing past the gap's end
        if (p.nextChallengeAt > last + pto()) p.nextChallengeAt = last + pto()
        return
    }
    p.challengePending = true
}

/** The smallest anti-amplification budget a probe datagram is built in ([PacketBuilder]); below it the probe waits. */
internal const val MIN_PROBE_BUDGET = 64

/** A path that stopped probing gives its peer ID back (retired: it was used, RFC 9000 section 9.5). */
internal fun ConnectionCore.releasePathCid(p: Path) {
    val peer =
        p.peerCid ?: return
    p.peerCid = null
    if (p !== paths.active) cids.releasePathPeer(peer)
}

internal fun ConnectionCore.onPathFailed(
    p: Path,
    reason: PathFailureReason = PathFailureReason.ValidationTimeout,
) {
    if (keepActiveOnValidatedAddress(p)) return
    p.state = PathState.Failed
    p.awaitingCid = false
    p.challengePending = false
    p.challengeDeadline = TimeMark.NEVER
    p.nextChallengeAt = TimeMark.NEVER
    p.standbyUntil =
        now + validationTimeout()
    releasePathCid(p)
    events += ConnectionEvent.PathFailed(p.id, reason)
    if (p !== paths.active) {
        // RFC 9000 section 9.6.1: a preferred address that does not validate is given up; the connection stays where it was
        if (p.preferred) paths.remove(p)
        return
    }
    // RFC 9000 section 9.3.2: "an endpoint MUST revert to using the last validated peer address when validation of a new peer
    // address fails": the most recently validated path we can send on with an ID never used from another local address (section
    // 9.5: "An endpoint MUST NOT reuse a connection ID when sending from more than one local address"). The choice reserves nothing;
    // only the chosen path takes the spare ID it may need
    val back = paths.fallback(p) { mayBeActive(it) && canSendOnAfter(it, p) }
    if (back != null) {
        dcidFor(back)
        switchPath(back, PathChangeReason.ValidationFailed, challengeOld = false)
        pathFallbacksForTest++
        return
    }
    // no such path (the validated ones are on another local address, or the client changed its ID there, with no spare ID): a server
    // goes back to the last validated peer address from the failed path's own local address; only without any validated peer address
    // does the connection close, silently (section 9.3.2: "If an endpoint has no state about the last validated peer address, it MUST
    // close the connection silently")
    // a path validated before and being validated again (section 9.3.3: the previous path after a migration) is still a validated
    // peer address: its re-validation goes on there
    val last =
        paths.fallback(p) ?: paths.lastValidated.takeIf { it !== p && it.state == PathState.Validated }
            ?: paths.all
                .filter { it !== p && it.state == PathState.Validating && it.validatedAt != TimeMark.NEVER && !it.handshakeCandidate }
                .maxByOrNull { it.validatedAt.nanos }
    if (role == TlsRole.Server && last != null && !p.isRemote(last.remote)) {
        revertTo(p, last)
        return
    }
    silentClose(QuicException.ConnectionLost.NoViablePath())
}

/**
 * Server, RFC 9000 section 9.3.2: the active path [p] failed its validation and no validated path can take over as it is; the
 * connection goes back to [last]'s peer address from [p]'s local address. The path for that pair is [last] itself when it is on [p]'s
 * local address, or one already there (one path per local and peer address), or a new one, for which a path that is neither [p] nor
 * [last] gives way when all are taken (section 9.3: "After changing the address to which it sends non-probing packets, an endpoint can
 * abandon any path validation for other addresses"). An address not heard from within a validation period is validated again (section
 * 9.3: "An endpoint MAY skip validation of a peer address if that address has been seen recently").
 */
private fun ConnectionCore.revertTo(
    p: Path,
    last: Path,
) {
    // one path per socket and peer address, as packets find their path (Paths.byRemote: a path keeps the local address it was made
    // with, and a client's datagram to another address of ours is processed on it, as quinn-proto's and quic-go's paths do)
    var k =
        paths.all.firstOrNull {
            it !== p && it.socket == p.socket && it.isRemote(last.remote) && !it.handshakeCandidate
        }
    if (k == null) {
        if (paths.isFull) {
            val victim =
                paths.all.firstOrNull { it !== p && it !== last && it.state != PathState.Validated }
                    ?: paths.all.first { it !== p && it !== last }
            paths.remove(victim)
            releasePathCid(victim)
        }
        k = paths.add(p.socket, last.remote, config.congestionController(), config.newPathInitialRtt, evict = false, now = now)!!
        k.local = p.local
        initPathOnSocket(k, p)
        k.validatedAt = last.validatedAt
        k.lastReceivedAt = last.lastReceivedAt
    }
    // section 9.5: the ID it may send with from [p]'s local address to that peer address. One it holds; the current one when the
    // client's packets from there reached this local address with the ID of ours it uses on the active path (a NAT rebinding, "it MAY
    // continue to use the current connection ID"); otherwise a spare one; with none, nothing goes out until the client gives one
    val held = k.peerCid?.takeIf { cids.isActive(it) }
    val sameLocal = sameLocal(k.local, p.local)
    val keepCurrent = held == null && mayKeepCurrentId(k, p)
    // the ID of ours the client used where the current ID went (on the path the connection leaves, or the one a link fixed): its
    // packets from [k]'s address with that one (to the same local address) are section 9.5's case, and end a wait
    val leftDcidSeq = if (sameLocal) currentIdClientSeq() else -1L
    if (held == null && !keepCurrent) {
        val spare = cids.takePathPeer()
        if (spare != null) {
            k.peerCid = spare
        } else {
            k.waitsForPeerCid = true
            linkCurrentId(leftDcidSeq) // the active path's ID changes with the switch below; the kept one went where the client used this
        }
    } else if (keepCurrent) {
        linkCurrentId(k.lastRxDcidSeq)
    }
    if (k.state == PathState.Validating && k.validatedAt != TimeMark.NEVER) {
        // a re-validation under way: it goes on where it can send; on a path that waits for an ID it starts again once it can
        if (k.waitsForPeerCid) {
            k.state = PathState.Validated
            k.challengePending = false
            k.awaitingCid = false // the wait for an ID belongs to a validation; this path's is waitsForPeerCid now
            k.challengeDeadline = TimeMark.NEVER
            k.nextChallengeAt = TimeMark.NEVER
            k.revalidateOnceSending = true
        }
    } else {
        // a first validation of this pair under way ends: the peer address is validated (on [last]), and one seen recently is not
        // validated again below; a PATH_CHALLENGE of it must not stay pending on a validated path
        if (k.state == PathState.Validating) clearValidation(k)
        k.state = PathState.Validated
    }
    k.amplification.validated = true
    paths.lastValidated = k
    switchPath(k, PathChangeReason.ValidationFailed, challengeOld = false)
    pathRevertsForTest++
    if (k.waitsForPeerCid) {
        k.keptPeer = cids.currentPeer
        k.waitDcidSeq = leftDcidSeq
    }
    val heard = lastHeard(k)
    if (heard == TimeMark.NEVER || now - heard > validationTimeout()) {
        // a PATH_CHALLENGE needs an ID too: its validation period starts once the path can send, never while nothing can leave
        if (k.waitsForPeerCid) k.revalidateOnceSending = true else startValidation(k)
    }
}

/**
 * When [p]'s peer address was last seen: the later of its validation and its latest packet, either of which may be unknown
 * ([TimeMark.NEVER], which is not "later"); NEVER only when both are.
 */
private fun lastHeard(p: Path): TimeMark {
    val v = p.validatedAt
    val r = p.lastReceivedAt
    return when {
        v == TimeMark.NEVER -> r
        r == TimeMark.NEVER || v > r -> v
        else -> r
    }
}

/** What ended a reverted path's wait for a peer connection ID. */
internal enum class WaitRelease { NewId, RetirePriorTo, SameId }

/** The reverted active path [a] may send again (an ID it may use is current): a validation it postponed starts now. */
private fun ConnectionCore.releasePeerCidWait(
    a: Path,
    cause: WaitRelease,
) {
    a.waitsForPeerCid = false
    a.keptPeer = null
    a.waitDcidSeq = -1L
    pathWaitReleasesForTest[cause.ordinal]++
    if (a.revalidateOnceSending || a.probeWaitsUntil != TimeMark.NEVER) {
        a.revalidateOnceSending = false
        startValidation(a)
    }
}

/**
 * An application probe of [p] that waited for a peer connection ID ([Path.probeWaitsUntil]) got none within the validation
 * timeout: only the probe gives up (`QuicPath.probe` returns false), with [PathFailureReason.NoSpareConnectionId] as a client's
 * does. The path is not failed: a server's active path that fails reverts or closes the connection, for an address nobody
 * found unreachable. A re-validation the revert postponed there ([Path.revalidateOnceSending]) still starts with the ID. A path
 * that stopped waiting (the connection left it, [switchPath]) is validated now instead, as it can send, unless its deferred
 * section 9.3.3 validation is still pending: the probe then waits for that one.
 */
internal fun ConnectionCore.onProbeWaitOver(p: Path) {
    p.probeWaitsUntil = TimeMark.NEVER
    if (!p.waitsForPeerCid) {
        // the path stopped waiting (switchPath). Its deferred section 9.3.3 validation carries the probe while it is pending: its
        // challenge leaves no sooner than a PTO after the last one (section 8.2.1). The timers run revalidateAt before this, so
        // it is later than now; at that time onRevalidateDue starts the validation, or, the path being active again, this does
        if (p.revalidateAt != TimeMark.NEVER && p !== paths.active) {
            p.probeWaitsUntil = p.revalidateAt
            return
        }
        if (p.state != PathState.Validating) startValidation(p)
        return
    }
    events += ConnectionEvent.PathFailed(p.id, PathFailureReason.NoSpareConnectionId)
}

/**
 * Server: the active path [p] failed its validation, but its peer address is validated on another path (the client answered a
 * challenge there; on the preferred-address socket before the move, the only one a fallback may not take, [mayBeActive]). Address
 * validation proves the peer address, whatever local address the challenge left from, so the connection stays on [p] with that
 * address taken as validated when it was seen within a validation period (otherwise [p] validates it again, once): RFC 9000 section 9.3, "An endpoint MAY skip validation of a peer address if that address has been seen
 * recently"; section 9.3.2 allows the silent close only to an endpoint that "has no state about the last validated peer address";
 * and non-probing packets keep leaving the original address (section 9.6.2). True when it did so.
 */
private fun ConnectionCore.keepActiveOnValidatedAddress(p: Path): Boolean {
    if (role != TlsRole.Server || p !== paths.active) return false
    val other = paths.all.firstOrNull { it !== p && it.state == PathState.Validated && it.isRemote(p.remote) } ?: return false
    val heard = lastHeard(other)
    if (heard == TimeMark.NEVER || now - heard > validationTimeout()) {
        // not seen recently: no validation to skip. The original path validates the address again, once; a second failure is a
        // failure (the client stopped answering there)
        if (p.revalidatedForStaleAddress) return false
        p.revalidatedForStaleAddress = true
        startValidation(p)
        return true
    }
    p.revalidatedForStaleAddress = false
    p.state = PathState.Validated
    p.validatedAt = other.validatedAt
    p.amplification.validated = true
    p.challengePending = false
    p.challengeDeadline = TimeMark.NEVER
    p.nextChallengeAt = TimeMark.NEVER
    p.awaitingCid = false
    paths.lastValidated = p
    events += ConnectionEvent.PathValidated(p.id)
    return true
}

/**
 * Server, RFC 9000 section 9.6.2: "The server MUST send non-probing packets from its original address until it receives a non-probing
 * packet from the client at its preferred address and until the server has validated the new path." A path on the preferred-address
 * socket becomes the active one only through that move ([moveToPreferredSocket]); before it (`leftOriginalAddress` false) a fallback
 * may not take it, however validated (a client's probe validates it without moving the connection).
 */
private fun ConnectionCore.mayBeActive(q: Path): Boolean = q.socket != PREFERRED_SOCKET || leftOriginalAddress

/**
 * Whether [q] can become the active path in place of [failed] without an ID used from another local address, and without reserving
 * one (RFC 9000 section 9.5; [dcidFor] takes it once [q] is chosen): it holds an ID of its own, a spare one is left, or, on a server,
 * it shares [failed]'s local address and the client did not change its ID there (a NAT rebinding: the current one may go there).
 */
private fun ConnectionCore.canSendOnAfter(
    q: Path,
    failed: Path,
): Boolean {
    if (remoteCid.length == 0) return true
    q.peerCid?.let { if (cids.isActive(it)) return true }
    if (cids.hasSparePeer()) return true
    return mayKeepCurrentId(q, failed)
}

/**
 * Server, RFC 9000 section 9.5: "Due to network changes outside the control of its peer, an endpoint might receive packets from a new
 * source address with the same Destination Connection ID field value, in which case it MAY continue to use the current connection ID
 * with the new remote address while still sending from the same local address." True only when the client's packets on [q] showed
 * the ID of ours it uses on [ref]'s path ([Path.peerDcidKnown] and not [Path.peerChangedDcid]: unknown is not "the same") and [q]
 * sends from [ref]'s socket and local address ("MUST NOT reuse a connection ID when sending from more than one local address"); once
 * the current ID was linked to an ID of the client's ([linkCurrentId]), [q]'s packets must carry that one.
 */
private fun ConnectionCore.mayKeepCurrentId(
    q: Path,
    ref: Path,
): Boolean =
    role == TlsRole.Server && q.socket == ref.socket && sameLocal(q.local, ref.local) && q.peerDcidKnown && !q.peerChangedDcid &&
        (cids.currentPeer?.linkedDcidSeq ?: -1).let { it == -1 || q.lastRxDcidSeq == it.toLong() }

/**
 * Server: the current ID goes to a client address other than the one it was used toward, on the strength of the client's packets
 * there carrying our ID [seq] (section 9.5's MAY, [mayKeepCurrentId]), or a revert keeps it while it waits for another one, with
 * [seq] the ID the client used where the current one went. From then on, while it stays current, it follows the client only to
 * addresses whose packets carry [seq]: the active path's ID may change afterwards (the client changes to another ID of ours there, or
 * an older packet from another of its addresses arrives late), and an address with that other ID is no rebinding of every address
 * the current ID went to, so it would link them. The first link of an ID fixes it.
 */
private fun ConnectionCore.linkCurrentId(seq: Long) {
    val cur = cids.currentPeer ?: return
    if (cur.linkedDcidSeq != -1) return
    cur.linkedDcidSeq = if (seq in 0..Int.MAX_VALUE) seq.toInt() else -2
}

/** The ID of ours the client used where the current ID went: the one a link fixed ([linkCurrentId]), else the active path's. */
private fun ConnectionCore.currentIdClientSeq(): Long {
    val linked = cids.currentPeer?.linkedDcidSeq ?: -1
    return if (linked == -1) activeDcidSeq else linked.toLong().coerceAtLeast(-1L)
}

/**
 * PATH_CHALLENGE from [from]: answered once, back on the network path it came by (RFC 9000 section 8.2.2), from the local address it
 * reached. Every one is answered; past three waiting each costs a glitch token, and past [Paths.MAX_RESPONSES] the connection closes
 * (threat-model 3.2): a flood ends the connection, never a challenge left unanswered on an open one.
 */
internal fun ConnectionCore.onPathChallenge(
    data: Long,
    socket: PathId,
    from: InetSocketAddress,
) {
    // a client takes datagrams only from its paths' addresses (PacketReceiver.onDatagram); a server made the path before the frames
    // ([admitsPacketFrom]), so the challenge is answered on it
    val p = pathOfPacket(socket, from) ?: return
    if (!p.opened) {
        p.opened = true
        initServerPath(p, paths.active)
    }
    if (role == TlsRole.Server && p !== paths.active) {
        notePeerDcid(p)
        p.peerProbed = true
    }
    // RFC 9000 section 9.3.3: "An endpoint that receives a PATH_CHALLENGE on an active path SHOULD send a non-probing packet in
    // response": the ACK of this packet leaves at once, beside the PATH_RESPONSE or right behind it when that goes in a probe of its own
    if (p === paths.active) loss.space(SpaceId.Application).ack.acknowledgeAtOnce()
    if (paths.responses >= Paths.FREE_RESPONSES) glitch(0x1a)
    val at = serverLocal(receiver.local)
    val own = p.local
    if (!paths.queueResponse(data, p, if (at != null && own != null && at != own) at else null)) {
        throw QuicWireException(TransportError.PROTOCOL_VIOLATION, 0x1a, "more than ${Paths.MAX_RESPONSES} PATH_RESPONSEs owed")
    }
}

/**
 * The PATH_CHALLENGE and PATH_RESPONSEs of [p] wait: its window has no room for a datagram ([MIN_WINDOW_DATAGRAM], or what the
 * anti-amplification budget of an address not validated yet leaves of it: that one is the datagram that would leave) and
 * `QuicLimits.pathFramePackets` packets with such frames that its controller counted are unacknowledged. Below that bound they leave
 * beside the window (RFC 9000 section 9.1); past it section 8.2.2 applies ("MUST NOT delay transmission of a packet containing a
 * PATH_RESPONSE frame unless constrained by congestion control"). They leave as soon as the window or the count has room, or in the
 * active path's next PTO probe, whose acknowledgement settles the older packets too. A window that acknowledgements open does not hold
 * them: `QuicLimits.pathFramePacketsPerConnection` then ends the connection.
 */
internal fun ConnectionCore.holdsPathFrames(p: Path): Boolean {
    if (loss.pathFramePackets(p.cc) < config.limits.pathFramePackets) return false
    val datagram =
        if (p.amplification.validated) {
            MIN_WINDOW_DATAGRAM.toLong()
        } else {
            minOf(
                MIN_WINDOW_DATAGRAM.toLong(),
                p.amplification.budget(),
            )
        }
    return p.cc.cwnd - p.cc.bytesInFlight < datagram
}

/** PATH_RESPONSE: validates the path whose challenge it answers, wherever it arrived (RFC 9000 section 8.2.3); unknown data is ignored. */
internal fun ConnectionCore.onPathResponse(data: Long) {
    for (i in 0 until paths.all.size) {
        val p = paths.all[i]
        if (p.state == PathState.Validating && p.answers(data)) {
            p.amplification.validated = true
            if (p.answeredUndersized(data)) {
                // RFC 9000 section 8.2.1: the address is validated, the path MTU is not: "the endpoint MUST perform a second path
                // validation by sending a PATH_CHALLENGE frame in a datagram of at least 1200 bytes" (as ngtcp2's UNDERSIZED entries)
                startValidation(p, spaced = false)
                return
            }
            if (p.handshakeCandidate) {
                // decided once the packet's frames are all in (finishPathResponses): when it also answers the active address's
                // challenge, the active address keeps the path
                p.state = PathState.Validated
                p.challengePending = false
                p.challengeDeadline = TimeMark.NEVER
                p.nextChallengeAt = TimeMark.NEVER
                candidateAnswered = true
                return
            }
            p.state = PathState.Validated
            p.challengePending = false
            p.challengeRetries = 0
            p.challengeDeadline =
                TimeMark.NEVER
            p.nextChallengeAt = TimeMark.NEVER
            p.validatedAt = now
            // the address is seen again: a later staleness earns its own re-validation (keepActiveOnValidatedAddress)
            p.revalidatedForStaleAddress = false
            paths.lastValidated = p
            if (p === paths.active) {
                handshakeFallback = null
                // the client answered on the active address: a handshake-time rebind is decided, the other address is dropped and the
                // path stays here for the rest of the handshake
                if (handshakeCandidate != null) {
                    dropHandshakeCandidate()
                    handshakeMovesFrozen = true
                }
            }
            // a validated path keeps the ID it probed with while it may become the active one: a client's own path (its application
            // probes to switch there, and closing or losing the path gives the ID back), a server's path the client probed (the client
            // probes to migrate there next). A switch to a path whose ID went back would need a spare one, and with none left it must
            // not take the ID used from another local address (RFC 9000 section 9.5). A server returns the ID of a path it only probed
            val preferredMove = role == TlsRole.Server && p.preferredMovePending && p !== paths.active
            val toPreferred = role == TlsRole.Client && p.preferred && p !== paths.active
            if (p !== paths.active && !preferredMove && !toPreferred && role == TlsRole.Server && !p.peerProbed) releasePathCid(p)
            if (toPreferred) {
                // a carried probe's validation is reported by the application's path ([adoptPreferred]); this one it never knew of
                if (usableCarrier(p) == null) events += ConnectionEvent.PathValidated(p.id)
                moveToPreferredAddress(p)
                return
            }
            events += ConnectionEvent.PathValidated(p.id)
            if (preferredMove) {
                moveToPreferredSocket(p)
                return
            }
            // a client validated on a new IP gets a token for it (ngtcp2's NGTCP2_PATH_VALIDATION_FLAG_NEW_TOKEN)
            if (role == TlsRole.Server && p === paths.active) issueNewToken(p.remote)
            return
        }
    }
}

/**
 * A client Initial or Handshake packet decrypted from a new address while the handshake is still open: the client's NAT mapping
 * changed between its first flight and ours (the interop runner's rebind cases do this one second in). RFC 9000 section 9 lets a
 * server "proceed with path validation and allow the peer to migrate": the active path follows the latest decrypted source, and its
 * amplification budget starts over for the new address.
 *
 * No packet proves the address it came from: an off-path attacker that sees the client's datagrams can race a copy of any of them
 * from a spoofed source (sections 9.3.3 and 21.1.3.2), and the genuine one is then dropped as a duplicate. A Handshake packet proves
 * that the client got our flight where we sent it, so it validates the active address only when that is where the whole flight
 * went ([onInitialPathValidated]); an acknowledgement of a Handshake or 1-RTT packet sent to the current address proves it too
 * ([onHandshakePathAcked]), and so does a PATH_RESPONSE. Every move is therefore provisional: the address it left is kept in a
 * [HandshakeFallback], and [revertHandshakeMove] returns there when nothing validated the new one within a validation period.
 *
 * Two candidates (0.3.0): the first move also keeps the address it left as a path of its own, the candidate
 * ([ConnectionCore.handshakeCandidate], [openHandshakeCandidate]), with that address's budget and a validation of its own (section
 * 9.3.3: the previously active path is validated). From then on the two addresses of that rebind each keep their validation,
 * whichever of them the active path has: a newer packet from the candidate's address swaps them ([swapWithHandshakeCandidate]), so a
 * challenge sent to one address stays answerable however often copies move the path. The first address to answer its own
 * challenge data decides, wherever the answer came from: the active one keeps the path ([onPathResponse]), the candidate's takes it
 * ([adoptHandshakeCandidate]). A server reads no 1-RTT packet before its handshake completes (RFC 9001 section 5.7), so the
 * candidate outlives the completion until it is decided, fails its validation, or a 1-RTT migration supersedes it ([switchPath]). A
 * third address moves the active path by the rules above but never becomes the candidate. Before, an off-path observer that raced
 * copies of a really rebound client's datagrams from its old address kept taking the path back there, the challenge sent to the
 * new address was forgotten each time, and the handshake failed at its timeout.
 *
 * When the move happens:
 *  * a Handshake packet: at once, led by a PATH_CHALLENGE (the client that sends it can soon answer one: it reads our Finished);
 *  * the datagram that completes the ClientHello (the server gets its keys from it): at once, after TLS ran on it
 *    ([ConnectionCore.afterInput]). Its CRYPTO bytes are what the whole handshake answers, so the flight must go where they came
 *    from (the 0.2.0 gate's kuicksilver->quiche:rebind-addr otherwise sent its whole ServerHello flight to the dead old mapping for
 *    2 s). No PATH_CHALLENGE leads: no ServerHello has left yet, so the client cannot read 1-RTT packets and would drop the probe
 *    (quiche does, "dropped invalid packet"); since the whole flight then goes to the new address, the client's Handshake packet
 *    validates it;
 *  * any other Initial (Initial keys are public, anyone can forge one): only once the current address went quiet for a PTO, and
 *    only when the server can lead the new address with a PATH_CHALLENGE (it holds 1-RTT keys): a repeat of the first half of a
 *    two-datagram ClientHello would otherwise send its Initial ACK there first.
 *
 * A newer packet from the address the move left takes the path back before the deadline (section 9.3.2). The new address's budget
 * counts every datagram the server decrypted from it since it first appeared (a ClientHello repeated in two datagrams credits both,
 * not only the second; section 8.1 counts all bytes received from the address), and the old one's what came from it meanwhile.
 * Packets in flight to the old address are resent by the usual PTO.
 */
internal fun ConnectionCore.onHandshakeAddressChange(
    socket: PathId,
    from: InetSocketAddress,
    datagramBytes: Int,
    datagram: Long,
    initial: Boolean,
    newest: Boolean,
) {
    val p = paths.active
    if (socket != p.socket) return
    if (handshakeMovesFrozen) return // a move already failed its validation: the address stays until the handshake completes
    if (!migrationAllowedFrom(from)) return // allowMigration = false (and the loopback/link-local rule) holds during the handshake too
    val fallback = handshakeFallback
    if (fallback != null && fallback.isAddress(from)) {
        fallback.credit(datagram, datagramBytes)
    } else {
        val credit = handshakeCredit?.takeIf { it.from == from } ?: HandshakeCredit(from).also { handshakeCredit = it }
        credit.credit(datagram, datagramBytes)
    }
    // the accounting may sum several datagrams while the path that takes it knows only the last: a packet of this one already held
    // (or held after) must not be credited it again (section 8.1)
    receiver.markHeldCounted(datagram)
    if (!newest) return
    val haveKeys = writeKeys[3] != null
    // with the keys already there, an Initial completes nothing: it moves the path only once the current address went quiet for a PTO;
    // until then a client that never got our ServerHello may be there: it gets the flight's retransmissions too (openHandshakeMirror)
    if (initial && haveKeys && now - lastReceivedOnActivePath < pto()) {
        openHandshakeMirror(from)
        return
    }
    if (!initial || haveKeys) {
        pendingHandshakeMove = null
        applyHandshakeMove(from, completesClientHello = false)
    } else {
        pendingHandshakeMove = from // decided once TLS ran on this datagram: only a ClientHello it completed moves the path
    }
}

/** Bytes of the datagrams the server decrypted from [from], a client address the active path does not have yet (see [onHandshakeAddressChange]). */
internal class HandshakeCredit(
    val from: InetSocketAddress,
) {
    var bytes: Long = 0
    var lastDatagram: Long = -1

    /** Counts datagram number [datagram] once, however many of its packets decrypt. */
    fun credit(
        datagram: Long,
        size: Int,
    ) {
        if (lastDatagram == datagram) return
        lastDatagram = datagram
        bytes += size
    }
}

/**
 * Server, during the handshake: [p] just took its address with a handshake-time move or restore, while a path the gate made for a
 * 0-RTT packet from there ([admitsPacketFrom]) still holds it. Packets find their path by socket and address (RFC 9000 section 9: "The
 * design of QUIC relies on endpoints retaining a stable address for the duration of the handshake"; one network path is one path), so
 * that path goes into [p]: the PATH_RESPONSEs owed there are owed on [p] (the same network path, section 8.2.2), the address's
 * anti-amplification accounting keeps the larger count received (each counts datagrams of that address only) and everything sent
 * to it by either (section 8.1), and the path is removed with the client ID it took. A server reads no 1-RTT packet before the
 * handshake completes (RFC 9001 section 5.7), so before then no other path holds an address but the gate's for 0-RTT.
 */
private fun ConnectionCore.mergePathsAt(p: Path) {
    if (state != io.kuicksilver.quic.ConnectionState.Handshaking) return
    var i = paths.all.size - 1
    while (i >= 0) {
        val q = paths.all[i--]
        if (q === p || q.handshakeCandidate || q.socket != p.socket || !q.isRemote(p.remote)) continue
        pathGate?.let { g ->
            if (q === g.path) g.path = null
            if (q === g.overflow) g.overflow = null
        }
        paths.moveResponses(q, p)
        val a = p.amplification
        val b = q.amplification
        a.restore(maxOf(a.received, b.received), a.sent + b.sent, a.validated || b.validated)
        paths.remove(q)
        releasePathCid(q)
    }
}

/**
 * [p] took [from], an address no path had: it is credited what `handshakeCredit` counted from there (RFC 9000 section 8.1). The datagram
 * being processed, when among them, now counts toward a path at its source ([PacketReceiver.markDatagramCredited]): a held packet of
 * it fed again on a path made later is not credited it again.
 */
private fun ConnectionCore.creditHandshakeBytes(
    p: Path,
    from: InetSocketAddress,
) {
    val credit = handshakeCredit?.takeIf { it.from == from }
    handshakeCredit = null
    p.amplification.onReceived((credit?.bytes ?: 0L).toInt())
    if (credit != null && credit.lastDatagram == receiver.creditSeq) receiver.markDatagramCredited()
}

/**
 * Datagram [datagram] from [from] counts toward a handshake-time move's accounting of that address ([HandshakeCredit] or
 * [HandshakeFallback]): a packet of it held now is not credited it again when fed again (RFC 9000 section 8.1).
 */
internal fun ConnectionCore.handshakeCounted(
    from: InetSocketAddress,
    datagram: Long,
): Boolean =
    handshakeFallback?.let { it.isAddress(from) && it.holds(datagram) } == true ||
        handshakeCredit?.let { it.from == from && it.lastDatagram == datagram } == true

/** [afterInput]: the datagram from [from] that recorded a pending move went through TLS; it moves the path if it completed the ClientHello. */
internal fun ConnectionCore.onHandshakeDatagramDone(from: InetSocketAddress) {
    if (writeKeys[3] != null) applyHandshakeMove(from, completesClientHello = true)
}

/**
 * Moves the active path to [from] (see [onHandshakeAddressChange]), keeping the address it leaves in [ConnectionCore.handshakeFallback]
 * until the new one is validated; back to that address, it restores it instead. [completesClientHello]: the server only now got its
 * keys, so no ServerHello has left yet and no PATH_CHALLENGE leads; otherwise one does.
 */
private fun ConnectionCore.applyHandshakeMove(
    from: InetSocketAddress,
    completesClientHello: Boolean,
) {
    if (writeKeys[3] == null || state != io.kuicksilver.quic.ConnectionState.Handshaking) return
    val p = paths.active
    if (p.isRemote(from)) return
    val fallback = handshakeFallback
    if (fallback != null && fallback.isAddress(from)) {
        // a newer packet from the address the unvalidated move left (section 9.3.2): back there as at the deadline, without the freeze
        restoreHandshakeAddress(fallback, resendAtOnce = handshakeRestores == 0)
        return
    }
    val old = p.remote
    // the current ID now goes to the new address as well as (the candidate) the one left: linked to the ID of ours the client used
    // at both, the first one (sequence 0, which its long headers carry, or the original Destination Connection ID it chose, which
    // stands for it: RFC 9000 section 5.1.1; its 1-RTT packets, the only ones that can show a later ID, wait for the handshake to
    // complete, RFC 9001 section 5.7), so after the handshake it follows the client further only where its packets still carry that
    // one (section 9.5). Always 0, not the sequence of the packet's DCID: the original DCID has none of its own
    linkCurrentId(0L)
    val k = handshakeCandidate?.takeIf { it.isRemote(from) }
    if (fallback == null) {
        // a further move before the first is validated keeps the first one's address and deadline
        handshakeFallback =
            HandshakeFallback(
                p,
                old,
                epoch = p.addressEpoch,
                validated = p.state == PathState.Validated,
                validatedAt = p.validatedAt,
                received = p.amplification.received,
                sent = p.amplification.sent,
                addressValidated = p.amplification.validated,
                flightOnlyThere = handshakeFlightTo?.let { p.isRemote(it) } == true && !handshakeFlightElsewhere,
                deadline = now + validationTimeout(),
            )
    }
    if (k != null) {
        // back to the candidate's address: it brings its own budget and validation, and the address left becomes the candidate
        handshakeCredit = null
        swapWithHandshakeCandidate(p, k)
        mergePathsAt(p)
        // one that was never challenged is now, as a new address would be (or, with the ClientHello's completion, left to the
        // client's Handshake packet)
        if (p.state != PathState.Validating && p.state != PathState.Validated && !completesClientHello) startValidation(p)
        resetForNewIp(p, old)
        lastReceivedOnActivePath = now
        qlog?.metricsUpdated(stats, now)
        return
    }
    openHandshakeCandidate(p, from)
    p.remote = from
    resetForNewIp(p, old)
    p.validatedAt = TimeMark.NEVER
    p.amplification.reset()
    creditHandshakeBytes(p, from)
    mergePathsAt(p)
    lastReceivedOnActivePath = now
    if (completesClientHello) {
        // validated by the client's first Handshake packet (onInitialPathValidated), its acknowledgements or a PATH_RESPONSE
        p.forgetChallenges()
        p.challengePending = false
        p.state = PathState.Unknown
        p.handshakeValidated = false
        p.challengeDeadline = TimeMark.NEVER
        p.nextChallengeAt = TimeMark.NEVER
    } else {
        // a PATH_CHALLENGE leads the first datagram to the new address and is repeated until answered (a client that has no 1-RTT keys
        // yet drops the first one)
        startValidation(p)
    }
    qlog?.metricsUpdated(stats, now)
}

/**
 * The server sent CRYPTO data of its handshake flight (an Initial or Handshake packet) on [target]: a client Handshake packet validates
 * an address only if the whole flight went there ([onInitialPathValidated]).
 */
internal fun ConnectionCore.onHandshakeFlightSent(target: Path) {
    val to = handshakeFlightTo
    if (to == null) {
        handshakeFlightTo = target.remote
    } else if (!target.isRemote(to)) {
        handshakeFlightElsewhere = true
    }
}

/**
 * The server decrypted a Handshake packet from [from]. It shows that the client processed our flight (RFC 9000 section 8.1), not that
 * [from] is the client: a copy raced from a spoofed address carries it as well. The active address is validated only when the packet
 * came from it and the whole flight went there and nowhere else, so the client can only have read it there.
 */
internal fun ConnectionCore.onInitialPathValidated(from: InetSocketAddress) {
    val p = paths.active
    val to = handshakeFlightTo ?: return
    if (handshakeFlightElsewhere || !p.isRemote(from) || !p.isRemote(to)) return
    validateHandshakeAddress(p)
}

/**
 * A Handshake or 1-RTT packet that went out on path [pathId] in its address epoch [epoch] was acknowledged (Handshake and 1-RTT keys
 * are not public, so no one but the client can acknowledge it): the address it went to reached the client. That validates the
 * handshake path's current address (RFC 9000 section 8.1's argument, without trusting the source of the acknowledging packet), and
 * marks the address a pending [HandshakeFallback] keeps as reached.
 */
internal fun ConnectionCore.onHandshakePathAcked(
    pathId: Int,
    epoch: Int,
) {
    if (pathId != PathId.Initial.value) return
    val fallback = handshakeFallback
    if (fallback != null && epoch == fallback.epoch) fallback.reached = true
    val p = paths.active
    if (p.id != PathId.Initial || epoch != p.addressEpoch || (fallback == null && p.amplification.validated)) return
    validateHandshakeAddress(p)
}

/** The handshake path's current address is validated (see [onInitialPathValidated], [onHandshakePathAcked]). */
private fun ConnectionCore.validateHandshakeAddress(p: Path) {
    if (handshakeFallback?.path === p) handshakeFallback = null
    p.amplification.validated = true
    if (p.state == PathState.Validating) {
        // a PATH_CHALLENGE sent to the address stays outstanding (a client that had no 1-RTT keys yet dropped it; it answers a repeat),
        // so the path keeps validating with a fresh deadline that settles it instead of failing it
        p.handshakeValidated = true
        p.challengeDeadline = now + validationTimeout()
    } else if (p.state != PathState.Validated) {
        if (handshakeCandidate != null) {
            confirmStillThere(p)
        } else {
            p.state = PathState.Validated
            p.validatedAt = now
            paths.lastValidated = p
        }
    }
}

/**
 * [p], the active path, has an address the client was reached at, while the other address of a handshake-time rebind is still under
 * validation: having been reached proves the address, not that the client is still there (an off-path copy of a later datagram
 * carries the same proof, RFC 9000 section 9.3.3). It answers a PATH_CHALLENGE of its own too, and is settled as validated if no
 * answer comes within the period ([settleHandshakeValidated]); the first address to answer its own challenge decides.
 */
private fun ConnectionCore.confirmStillThere(p: Path) {
    startValidation(p)
    p.handshakeValidated = true
}

/** The handshake validated the address but no PATH_RESPONSE ever came: the path counts as validated at its deadline. */
internal fun ConnectionCore.settleHandshakeValidated(p: Path) {
    p.state = PathState.Validated
    p.handshakeValidated = false
    p.challengePending = false
    p.challengeDeadline = TimeMark.NEVER
    p.nextChallengeAt =
        TimeMark.NEVER
    p.validatedAt = now
    paths.lastValidated = p
    events += ConnectionEvent.PathValidated(p.id)
    if (p === paths.active) dropHandshakeCandidate()
}

/**
 * The address a handshake-time move took [path] away from (see [ConnectionCore.applyHandshakeMove]), with what the server knew about
 * it, kept until the new address is validated or [deadline] passes.
 */
internal class HandshakeFallback(
    val path: Path,
    val remote: InetSocketAddress,
    val epoch: Int,
    val validated: Boolean,
    val validatedAt: TimeMark,
    val received: Long,
    val sent: Long,
    val addressValidated: Boolean,
    val flightOnlyThere: Boolean,
    val deadline: TimeMark,
) {
    private val remoteKey = AddressClass.ipKey(remote)

    /** A packet sent to this address before the move was acknowledged: the client is there. */
    var reached: Boolean = false

    /** Bytes received from this address since the move, each datagram once. */
    var receivedSince: Long = 0
    private var lastDatagram: Long = -1

    fun isAddress(a: InetSocketAddress): Boolean = remote == a || (remote.port == a.port && remoteKey == AddressClass.ipKey(a))

    /** Datagram number [datagram] was counted in [receivedSince]. */
    fun holds(datagram: Long): Boolean = lastDatagram == datagram

    fun credit(
        datagram: Long,
        size: Int,
    ) {
        if (lastDatagram == datagram) return
        lastDatagram = datagram
        receivedSince += size
    }
}

/**
 * [fallback]'s deadline passed and nothing validated the address a handshake-time move took the path to: the move is undone (RFC 9000
 * section 9.3.2: "revert to using the last validated peer address when validation of a new peer address fails", with the section
 * 8.2.4 period, 3 x the larger of both PTOs, as for any path validation). This can happen after the handshake completed too: a
 * raced copy of the client's Handshake packet may carry its Finished.
 *
 * The new address may keep sending: an off-path attacker that sees the client's datagrams races a copy of each from a spoofed source
 * (sections 9.3.3 and 21.1.3.2), so every genuine datagram after the copy is dropped as a duplicate, the spoofed address stays fresh
 * and the client's own looks quiet; the address that keeps sending proves nothing, the client's ability to answer our flight does.
 * The server returns to the address it had before the move ([restoreHandshakeAddress]) and follows no other address until the
 * handshake completes, as quic-go, quiche, msquic and ngtcp2 never do during a handshake (section 9: "The design of QUIC relies on
 * endpoints retaining a stable address for the duration of the handshake"). A client that really rebound is not hurt: it answers the
 * flight or the PATH_CHALLENGE from its new address well inside the period. One that gets nothing through for a whole period ends
 * on its old address, as with those implementations.
 */
internal fun ConnectionCore.revertHandshakeMove(fallback: HandshakeFallback) {
    handshakeFallback = null
    if (state == io.kuicksilver.quic.ConnectionState.Closing || state == io.kuicksilver.quic.ConnectionState.Draining ||
        state == io.kuicksilver.quic.ConnectionState.Closed
    ) {
        return
    }
    val p = fallback.path
    // a 1-RTT migration already took the connection to another path, or the address was validated meanwhile: nothing to undo
    if (p !== paths.active || p.amplification.validated || fallback.isAddress(p.remote)) return
    handshakeMovesFrozen = true
    // the handshake completed and, when the path moved, the whole flight had gone to the old address only: the client read it there
    if (state != io.kuicksilver.quic.ConnectionState.Handshaking && fallback.flightOnlyThere) fallback.reached = true
    // the client's 1-RTT packets took the connection to a path of its own at the address the move left and back (a copy race after
    // the handshake): that path holds the address, and packets find their path by socket and address (Paths.byRemote), so [p] does
    // not take it too. The revert goes to that path as to the last validated peer address when the client was reached there (section
    // 9.3.2); otherwise no address is validated to go back to, and the validations of both paths under way decide
    val holder = paths.all.firstOrNull { it !== p && !it.handshakeCandidate && it.socket == p.socket && fallback.isAddress(it.remote) }
    if (holder != null) {
        if (fallback.validated || fallback.reached || fallback.addressValidated) {
            revertTo(p, holder)
            if (holder.validatedAt == TimeMark.NEVER) holder.validatedAt = if (fallback.validated) fallback.validatedAt else now
        }
        dropHandshakeCandidate()
        return
    }
    restoreHandshakeAddress(fallback, resendAtOnce = true, reverting = true)
    dropHandshakeCandidate()
}

/**
 * Puts [fallback]'s address back on its path with that address's state and budget. [resendAtOnce]: what went to the other address is
 * resent here at once (the deadline's revert, and the first restore of a connection); a later restore by a newer packet leaves it to
 * the PTO, or an attacker alternating raced copies with the client's own packets would have every pair answered with all that is
 * outstanding.
 */
internal fun ConnectionCore.restoreHandshakeAddress(
    fallback: HandshakeFallback,
    resendAtOnce: Boolean,
    reverting: Boolean = false,
) {
    handshakeFallback = null
    pendingHandshakeMove = null
    handshakeCredit = null
    val p = fallback.path
    val old = p.remote
    val k = handshakeCandidate?.takeIf { fallback.isAddress(it.remote) }
    val reached: Boolean
    if (k != null) {
        // the candidate holds this address with what came from it and was sent to it since the move, its PATH_CHALLENGEs included
        swapWithHandshakeCandidate(p, k)
        resetForNewIp(p, old)
        if (reverting) dropHandshakeCandidate() // its validation started with the move: it had the same period
        reached = fallback.addressValidated || fallback.reached || p.amplification.validated
        if (reached) p.amplification.validated = true
    } else {
        p.remote = fallback.remote
        resetForNewIp(p, old)
        reached = fallback.addressValidated || fallback.reached
        p.amplification.restore(fallback.received + fallback.receivedSince, fallback.sent, reached)
        if (fallback.holds(receiver.creditSeq)) receiver.markDatagramCredited()
    }
    mergePathsAt(p)
    if (p.state == PathState.Validating && p.challengeDeadline > now) {
        // the candidate's challenge to this address is still outstanding: its answer validates the address; one reached before
        // settles at the deadline rather than failing (as validateHandshakeAddress)
        if (fallback.validated || reached) p.handshakeValidated = true
    } else if ((fallback.validated || reached) && handshakeCandidate != null && !reverting) {
        confirmStillThere(p)
    } else if (fallback.validated || reached) {
        clearValidation(p)
        p.state = PathState.Validated
        p.validatedAt = if (fallback.validated) fallback.validatedAt else now
        paths.lastValidated = p
    } else {
        clearValidation(p)
        p.state = PathState.Unknown // validated by the client's Handshake packet or acknowledgements from here on
        p.validatedAt = TimeMark.NEVER
    }
    // the flight went to the other address too: from here on only this one has it
    handshakeFlightTo = fallback.remote
    handshakeFlightElsewhere = false
    lastReceivedOnActivePath = now
    handshakeRestores++
    if (!resendAtOnce) return onRestored()
    resendInFlightAtOnce()
    onRestored()
}

/** No PATH_CHALLENGE of [p]'s current validation is pending, repeated or awaited (nor an ID for one) any more. */
private fun clearValidation(p: Path) {
    p.forgetChallenges()
    p.challengePending = false
    p.awaitingCid = false
    p.handshakeValidated = false
    p.challengeDeadline = TimeMark.NEVER
    p.nextChallengeAt = TimeMark.NEVER
    p.challengeRetries = 0
}

/**
 * The active address changed back to where the client is: what went to the other address is queued again here now, not
 * after the PTO backoff. It goes within the congestion window like any other data: RFC 9002 section 7 lets a packet
 * exceed the window only "on a PTO timer expiration (see Section 6.2) or when entering recovery", and this is neither, so
 * no probe is owed here (a probe owed exempts its datagram from the window, section 7.5). With the window full, the
 * regular PTO probe is the fallback. Until 0.3.0 it owed one probe per space, whose datagram went outside the window.
 */
internal fun ConnectionCore.resendInFlightAtOnce() {
    handshakeResendsAtOnceForTest++
    for (space in SpaceId.entries) {
        if (spaceDiscarded[space.ordinal] || loss.space(space).ackElicitingInFlight <= 0) continue
        requeueForProbe(space, Int.MAX_VALUE)
    }
}

/** True for one of the two client addresses of the first handshake-time rebind: no other address becomes the candidate. */
private fun ConnectionCore.isRebindAddress(a: InetSocketAddress): Boolean {
    val from = handshakeRebindFrom ?: return false
    val to = handshakeRebindTo ?: return false
    return sameAddress(a, from) || sameAddress(a, to)
}

private fun sameAddress(
    a: InetSocketAddress,
    b: InetSocketAddress,
): Boolean = a == b || (a.port == b.port && AddressClass.ipKey(a) == AddressClass.ipKey(b))

/**
 * Server, the first handshake-time move of the connection, before the active path [p] leaves its address for [to]: the address left
 * becomes the candidate, a path of its own under validation (RFC 9000 section 9.3.3: "In response to an apparent migration, endpoints
 * MUST validate the previously active path using a PATH_CHALLENGE frame"). It takes that address's anti-amplification accounting
 * with it (section 8.1 counts per address; what arrives from the address later is credited to it) and sends nothing but 1-RTT
 * PATH_CHALLENGEs of 1200 bytes there. From then on the two addresses keep a validation each, whichever the active path has
 * ([swapWithHandshakeCandidate]); the first to answer its own challenge data decides ([adoptHandshakeCandidate], [onPathResponse]).
 * Once per connection: a later rebind follows the rules of 0.2.1 alone.
 *
 * None of quic-go, quiche, msquic and ngtcp2 has a counterpart: msquic drops packets from another address until the handshake is
 * confirmed (src/core/path.c:420-427); ngtcp2 and quic-go consider a new client address only for 1-RTT packets, so they keep
 * sending the handshake to the first one (ngtcp2 lib/ngtcp2_conn.c:9969-9985, quic-go connection.go:1249), and ngtcp2 then keeps a
 * single validation with one fallback path (lib/ngtcp2_conn.c:9037-9052).
 */
private fun ConnectionCore.openHandshakeCandidate(
    p: Path,
    to: InetSocketAddress,
) {
    if (handshakeRebindFrom != null) return
    handshakeRebindFrom = p.remote
    handshakeRebindTo = to
    val k = paths.add(p.socket, p.remote, config.congestionController(), config.newPathInitialRtt, evict = false, now = now) ?: return
    k.local = p.local
    k.handshakeCandidate = true
    initPathOnSocket(k, p) // it may become the active path: what the socket does goes with it
    k.amplification.restore(p.amplification.received, p.amplification.sent, p.amplification.validated)
    k.state = p.state
    k.validatedAt = p.validatedAt
    // the validation in flight goes with its address, as in [swapWithHandshakeCandidate]: a PATH_RESPONSE to a challenge sent there
    // validates it (section 8.2.3), and section 8.2.1 spaces challenges per address, so the new address gets its first challenge at
    // once and the one left keeps its gap; the active path is left with the fresh path's nothing
    k.swapChallengesWith(p)
    handshakeCandidate = k
    challengeLeftAddress(k)
}

/**
 * The candidate [k] holds the address the active path just left: a validated one is validated again (section 9.3.3, as [switchPath]
 * does for a validated previous path), a validation under way goes on, with its challenges, deadline and timers
 * ([Path.swapChallengesWith]). A Validating candidate with no deadline would be one no timer ends (section 8.2.4): its
 * validation starts over. An address nothing was validated on stays as it is until the active path returns there:
 * the client could not read a 1-RTT PATH_CHALLENGE there anyway (no ServerHello reached it), and challenging every address a copied
 * datagram came from would only spend budget.
 */
private fun ConnectionCore.challengeLeftAddress(k: Path) {
    k.handshakeValidated = false
    val copied = k.state == PathState.Validating && k.challengeDeadline == TimeMark.NEVER
    if (k.state == PathState.Validated || copied || (k.state != PathState.Validating && k.amplification.validated)) startValidation(k)
}

/**
 * Server, an Initial from [from] that the path does not follow (the current address sent something within a PTO), before the client
 * showed any handshake keys (no Handshake packet came from it yet): the client may have rebound before our ServerHello reached it,
 * while an off-path observer keeps the old address fresh with copies of its datagrams (RFC 9000 section 9.3.3). It cannot answer a
 * PATH_CHALLENGE there (no 1-RTT keys); only the flight itself gets it going. [from] becomes the candidate without moving the path,
 * and at every PTO of the Initial or Handshake space the flight is retransmitted there as well as to the active address, within
 * [from]'s own 3x budget (section 8.1: "MUST NOT send more than three times as many bytes as the number of bytes it has received"
 * counts per address; section 9: the client sent a non-probing packet from it). The active path does not move, so an Initial forged
 * from any address, which anyone who saw the client's first one can make (Initial keys are public), costs no more than a fresh
 * Initial would (3x what it carried) and takes nothing away from the client's own address. Once a Handshake packet shows the client
 * has its keys ([onClientHandshakeKeys]) the retransmissions stop: a candidate that got some is validated like any other (its
 * PATH_CHALLENGE answered by its own data decides after the handshake), one that got none is dropped.
 *
 * None of the references follows a client address during the handshake at all (see [openHandshakeCandidate]); they lose this
 * handshake even without an observer.
 */
private fun ConnectionCore.openHandshakeMirror(from: InetSocketAddress) {
    if (handshakeRebindFrom != null || clientHandshakeKeysSeen || state != io.kuicksilver.quic.ConnectionState.Handshaking) return
    // never a flight toward a DNS, NTP or other reflector port (RFC 9000 section 21.5.6), however its Initial claims to come from there
    if (AddressClass.isReflectivePort(from.port)) return
    val p = paths.active
    val k = paths.add(p.socket, from, config.congestionController(), config.newPathInitialRtt, evict = false, now = now) ?: return
    k.local = p.local // handshake-time moves follow the client's address only; our end stays the one its first Initial reached
    initPathOnSocket(k, p)
    handshakeRebindFrom = p.remote
    handshakeRebindTo = from
    k.handshakeCandidate = true
    linkCurrentId(0L) // the flight goes to [from] with the current ID too, as on a handshake-time move (applyHandshakeMove)
    creditHandshakeBytes(k, from)
    mergePathsAt(k)
    handshakeCandidate = k
    handshakeMirror = true
}

/** Server: a Handshake packet was decrypted, so the client holds handshake keys: the flight is no longer retransmitted to a second address. */
internal fun ConnectionCore.onClientHandshakeKeys() {
    clientHandshakeKeysSeen = true
    if (!handshakeMirror) return
    handshakeMirror = false
    handshakeMirrorDue = false
    val k = handshakeCandidate ?: return
    val to = handshakeRebindTo
    if (to == null || !k.isRemote(to)) return // the path moved there already: the candidate holds the other address
    if (!handshakeMirrorSent) {
        // the client got the flight where the path is: nothing came of the second address
        dropHandshakeCandidate()
        handshakeRebindFrom = null
        handshakeRebindTo = null
    } else if (k.state != PathState.Validating) {
        startValidation(k) // the client may have read the flight there: it answers a challenge of its own from there
    }
}

/**
 * The active path [p] takes the candidate [k]'s address and [k] the address [p] leaves, each with its own budget and validation
 * ([Path.swapAddressWith]). An address that is not one of the first rebind's two never becomes the candidate: it is dropped. The
 * address left is validated if it is not already being validated (section 9.3.3).
 */
private fun ConnectionCore.swapWithHandshakeCandidate(
    p: Path,
    k: Path,
) {
    p.swapAddressWith(k)
    if (isRebindAddress(k.remote)) challengeLeftAddress(k) else dropHandshakeCandidate()
}

/**
 * The candidate [k] answered its own PATH_CHALLENGE (the data matched; where the PATH_RESPONSE came from proves nothing, section
 * 8.2.3): the client is at that address now. Unless the active address already answered its own, the active path takes [k]'s
 * address, validated; nothing a handshake-time packet carries moves it again before the handshake completes, everything in flight
 * is resent there at once, and the other address is dropped. This is the fallback of section 9.3.2 taken as soon as the address
 * is known to work, rather than at the move's deadline.
 */
private fun ConnectionCore.adoptHandshakeCandidate(k: Path) {
    val p = paths.active
    if (p.state == PathState.Validated || p.id != PathId.Initial) {
        dropHandshakeCandidate()
        return
    }
    val old = p.remote
    p.swapAddressWith(k)
    resetForNewIp(p, old)
    p.amplification.validated = true
    clearValidation(p)
    p.state = PathState.Validated
    p.validatedAt = now
    paths.lastValidated = p
    handshakeFallback = null
    pendingHandshakeMove = null
    handshakeCredit = null
    handshakeMovesFrozen = true
    handshakeFlightTo = p.remote
    handshakeFlightElsewhere = false
    lastReceivedOnActivePath = now
    dropHandshakeCandidate()
    resendInFlightAtOnce()
    events += ConnectionEvent.PathValidated(p.id)
    issueNewToken(p.remote)
    qlog?.metricsUpdated(stats, now)
}

/**
 * End of a packet's frames: a candidate that answered its own PATH_CHALLENGE in it is adopted ([adoptHandshakeCandidate]) unless the
 * same packet also validated the active address, which then keeps the path (its answer dropped the candidate already).
 */
internal fun ConnectionCore.finishPathResponses() {
    if (!candidateAnswered) return
    candidateAnswered = false
    val k = handshakeCandidate ?: return
    if (k.state == PathState.Validated) adoptHandshakeCandidate(k)
}

/**
 * Ends the handshake-time candidate, if any: its path is removed (no event: the application never saw it). A handshake that
 * completed while it was still open left the active address to it (confirmHandshake): one still unvalidated then counts as
 * validated by the handshake, as it would have at completion.
 *
 * Why that is sound: with no [HandshakeFallback] on the active path, its address is either one a proof validated (the client's
 * Handshake packet or acknowledgement, a PATH_RESPONSE: those also lift the amplification limit) or the address the connection
 * began on, restored after an unvalidated move ([restoreHandshakeAddress]); an address a move took the path to keeps its fallback
 * until then and is not settled here. That is what confirmHandshake settles when no candidate is open. The path state only names
 * that address as validated for section 9.3.2's revert; RFC 9000 section 8.1's anti-amplification limit stays bound to
 * [AmplificationLimit.validated], which this function never sets, so it lets no unproven address receive more than three times what
 * it sent. Other code lifts the limit for a path it takes as validated: [revertTo] for the last validated peer address and
 * [keepActiveOnValidatedAddress] for an address validated on another path; that rests on the validation of that address, not on this
 * settlement.
 */
internal fun ConnectionCore.dropHandshakeCandidate() {
    val k = handshakeCandidate ?: return
    handshakeCandidate = null
    handshakeMirror = false
    handshakeMirrorDue = false
    k.handshakeCandidate = false
    if (k.state != PathState.Closed) paths.remove(k)
    releasePathCid(k)
    val a = paths.active
    if (handshakeConfirmedAt != null && a.id == PathId.Initial && handshakeFallback?.path !== a && a.state == PathState.Unknown) {
        a.state = PathState.Validated
        a.validatedAt = now
        paths.lastValidated = a
    }
}

private fun ConnectionCore.onRestored() {
    qlog?.metricsUpdated(stats, now)
}

/**
 * The retired controllers ([Paths.retired]) are settled, outside every walk of loss detection over its sent lists (`LossDetection.busy`):
 * after each packet received, each run of the timers, before each send and after an application's `closePath`. A controller that is a
 * path's again stays a path's; a built-in one with nothing in flight is let go, and so is every one once no packet is stored at all; an
 * application's controller is not trusted for its count and waits. Past `QuicLimits.retiredControllers` the oldest one's packets are
 * abandoned (`LossDetection.abandon`, [requeueAbandoned]): with the four paths, at most eight controllers are referenced at all, so
 * neither memory nor the work of one loss detection grows with the addresses a peer used (RFC 9002 section 7: per-path congestion
 * control; RFC 9000 section 9.4: the old path's packets "MUST NOT contribute" to the new path's, which an abandonment never does).
 */
internal fun ConnectionCore.settleRetired() {
    val r = paths.retired ?: return
    if (r.isEmpty() || loss.busy) return
    if (loss.storesNothing()) {
        for (i in 0 until r.size) if (!paths.isLive(r[i])) loss.forget(r[i]) // a path's own again keeps its records, as below
        r.clear()
        return
    }
    var i = 0
    while (i < r.size) {
        val cc = r[i]
        if (paths.isLive(cc)) {
            r.removeAt(i)
        } else if (cc.bytesInFlight == 0L &&
            (cc is io.kuicksilver.quic.NewReno || cc is io.kuicksilver.quic.Cubic || cc is io.kuicksilver.quic.Bbr)
        ) {
            loss.forget(cc)
            r.removeAt(i)
        } else {
            i++
        }
    }
    while (r.size > config.limits.retiredControllers) {
        val cc = r.removeAt(0)
        loss.abandon(cc, now) { space, p -> requeueAbandoned(space, p) }
        loss.forget(cc)
    }
}
