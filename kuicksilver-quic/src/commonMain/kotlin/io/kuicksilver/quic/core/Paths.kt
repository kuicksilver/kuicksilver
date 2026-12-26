// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.CongestionController
import io.kuicksilver.quic.PathId
import io.kuicksilver.quic.PathState
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.recovery.Pacer
import io.kuicksilver.quic.recovery.RttEstimator
import kotlin.time.Duration

/**
 * One network path of a connection (RFC 9000 section 9): the peer address as seen from a local socket, with
 * its own congestion controller, RTT estimator, pacer, anti-amplification budget, MTU and validation state.
 */
@OptIn(ExperimentalKuicksilverApi::class)
internal class Path(
    val id: PathId,
    remote: InetSocketAddress,
    val socket: PathId,
    var cc: CongestionController,
    initialRtt: Duration,
) {
    /** The peer's address; its IP key is kept beside it because a host name and its IP literal must count as one address (Kotlin/Native compares the strings). */
    var remote: InetSocketAddress = remote
        set(value) {
            field = value
            remoteKey = AddressClass.ipKey(value)
            addressEpoch++
            owner?.remotesChanged()
        }

    /** The [Paths] this path belongs to while it is one of them: told when [remote] changes. */
    var owner: Paths? = null

    /** Counts changes of [remote]: a packet sent in this epoch went to the current address ([io.kuicksilver.quic.recovery.SentPacket.addressEpoch]). */
    var addressEpoch: Int = 0
        private set
    var remoteKey: AddressClass.IpKey = AddressClass.ipKey(remote)
        private set

    /** True when [a] is this path's peer: equal as ktor sees it, or the same port and the same IP once host names are resolved. */
    fun isRemote(a: InetSocketAddress): Boolean = remote == a || (remote.port == a.port && remoteKey == AddressClass.ipKey(a))

    /**
     * Server: our address on this path, the one the client sent to, learned from the datagram that opened the path on a wildcard
     * socket that reports destinations ([io.kuicksilver.quic.PacketBatch.localAddress]); every datagram of the path leaves from it,
     * so a reply on a multi-address host or a VIP comes from the address the client knows. A path opened by a datagram whose
     * destination the socket could not tell takes it from the first authenticated one that has it (`learnLocalAddress`). Fixed once known, as
     * quinn-proto's `FourTuple::local_ip` and quic-go's `sendConn` packet info: only a client migrates (RFC 9000 section 9), so a
     * datagram from the path's client address that reached another of our addresses (the client's own, or an attacker's copy) is
     * processed on this path and changes nothing here. Null where the socket cannot tell (the portable sockets, a specific bind) and
     * on a client, whose source the kernel picks (quinn-proto's `local_ip` is `None` for clients).
     */
    var local: InetSocketAddress? = null

    var state: PathState = PathState.Unknown
    val amplification = AmplificationLimit()

    /** Datagram size in use; 1200 (the first path: `QuicConfig.initialUdpPayloadSize` on a DF socket) until PMTUD changes it. */
    var mtu: Int = 1200

    /** Client: the path to the server's preferred address (RFC 9000 section 9.6), switched to once validated. */
    var preferred: Boolean = false

    /**
     * Client, a [preferred] path probed from the socket of an application's migration (`ConnectionCore.addPath`): that application
     * path, which owns the socket. Once this one validates, the application path takes its address (RFC 9000 section 9.6.3).
     */
    var carrier: Path? = null

    /**
     * Server: this path is the handshake-time candidate (see `ConnectionCore.onHandshakeAddressChange`): the client address of a
     * handshake-time rebind that the active path does not have at the moment, validated on its own (RFC 9000 sections 8.2 and 9.3.3).
     * It sends nothing but PATH_CHALLENGE (and PATH_RESPONSE) to that address, with the active path's connection ID, and is never
     * reported to the application.
     */
    var handshakeCandidate: Boolean = false

    /**
     * Server: the path the gate made for a packet from a new address (`ConnectionCore.admitsPacketFrom`, before its frames) had its first
     * sight: a PATH_CHALLENGE or the packet's end set it up as a path the client opened (`onPathChallenge`, `onPathPacket`). True for
     * every path made anywhere else.
     */
    var opened: Boolean = true

    /** Server: the client's non-probing packets arrived on this preferred-socket path before its validation finished (RFC 9000 section 9.6.1). */
    var preferredMovePending: Boolean = false

    /** Server: the number of the non-probing packet on this preferred-socket path that asked for the move ([preferredMovePending]). */
    var preferredMovePn: Long = -1L

    /** The largest packet sent on this path: a Packet Too Big that claims a smaller one was too large is about another path, or forged. */
    var largestSent: Int = 0
    var rtt: RttEstimator = RttEstimator(initialRtt)

    /**
     * The [addressEpoch] from which [rtt] takes samples: the epoch of its start over for a new IP (`ConnectionCore.resetForNewIp`).
     * A packet sent to the address before ([io.kuicksilver.quic.recovery.SentPacket.addressEpoch] below it) went on the old path,
     * which "MUST NOT contribute to congestion control or RTT estimation for the new path" (RFC 9000 section 9.4).
     */
    var rttEpoch: Int = 0
    var pacer: Pacer = Pacer()

    /** The data of the latest PATH_CHALLENGE sent in this validation (0 before the first). */
    var challenge: Long = 0
        private set

    /** The last [SENT_CHALLENGES] challenges of this validation: a PATH_RESPONSE to any of them validates (as quic-go). */
    private val sentChallenges = LongArray(SENT_CHALLENGES)
    private val sentUndersized = BooleanArray(SENT_CHALLENGES)

    /** How many PATH_CHALLENGEs this validation sent (0 before its first). */
    var sentChallengeCount = 0
        private set

    /** Records [data] as the next PATH_CHALLENGE of this validation (RFC 9000 section 13.3: a different payload each time). */
    fun onChallengeSent(data: Long) {
        challenge = data
        sentChallenges[sentChallengeCount % SENT_CHALLENGES] = data
        sentUndersized[sentChallengeCount % SENT_CHALLENGES] = false
        sentChallengeCount++
    }

    /** The last challenge went out in a datagram below 1200 bytes (the anti-amplification limit, RFC 9000 section 8.2.1). */
    fun markLastChallengeUndersized() {
        if (sentChallengeCount > 0) sentUndersized[(sentChallengeCount - 1) % SENT_CHALLENGES] = true
    }

    /** True when [data] answers one of the recent challenges of this validation. */
    fun answers(data: Long): Boolean = indexOf(data) >= 0

    /** True when [data] answers a challenge that was sent in a datagram below 1200 bytes. */
    fun answeredUndersized(data: Long): Boolean {
        val i = indexOf(data)
        return i >= 0 && sentUndersized[i]
    }

    private fun indexOf(data: Long): Int {
        for (i in 0 until minOf(sentChallengeCount, SENT_CHALLENGES)) if (sentChallenges[i] == data) return i
        return -1
    }

    /** A new validation: earlier challenges no longer count (RFC 9000 section 8.2.3 ties a response to its own validation). */
    fun forgetChallenges() {
        challenge = 0
        sentChallengeCount = 0
        firstChallengeAt = TimeMark.NEVER
        firstValidationTimeout = Duration.ZERO
    }

    /**
     * The validation timeout when [firstChallengeAt] was set: the deadline follows a larger PTO, but never past the first challenge
     * plus 3 x this (RFC 9000 section 8.2.4: "SHOULD abandon path validation based on a timer").
     */
    var firstValidationTimeout: Duration = Duration.ZERO

    /**
     * When this validation's first PATH_CHALLENGE left ([TimeMark.NEVER] before it): RFC 9000 section 8.2.4's timeout runs from it,
     * three times the larger of the current PTO and a new path's, so the deadline follows a PTO that grows, up to the cap of
     * [firstValidationTimeout] (`extendForCurrentPto`).
     */
    var firstChallengeAt: TimeMark = TimeMark.NEVER

    /** When the latest PATH_CHALLENGE went out on this path (any validation); [TimeMark.NEVER] before the first. */
    var lastChallengeAt: TimeMark = TimeMark.NEVER

    /** A validation of this path asked for less than a PTO after its latest PATH_CHALLENGE starts at this time (`revalidatePreviousPath`). */
    var revalidateAt: TimeMark = TimeMark.NEVER

    /** A PATH_CHALLENGE must go out on this path at the next poll that has the window, the anti-amplification budget and an ID for it. */
    var challengePending: Boolean = false

    /**
     * The poll (`PacketBuilder`'s count) that could not send this path's owed PATH_RESPONSEs: it found no peer connection ID it may use
     * there (RFC 9000 section 9.5), no anti-amplification budget (under 64 bytes, section 8.1), no room in the window past the bound of
     * path frames (`holdsPathFrames`, a pending PATH_CHALLENGE then waits too), or built nothing. They stay queued, and that poll goes
     * on to the other paths; the next one tries again ([Paths.nextProbe]).
     */
    var responsesHeldInPoll: Long = -1L

    /**
     * The same for the responses owed on this path from another local address than its own (stray, [Paths.nextStrayPath]): held when
     * no peer ID no path used is left, or no room to retire it after, when the budget is under 64 bytes, when the window is full past
     * the bound of path frames, or when their datagram built nothing. Kept apart from [responsesHeldInPoll], so a stray that waits never holds
     * the path's own responses, which leave with the path's own ID.
     */
    var strayResponsesHeldInPoll: Long = -1L

    /** PATH_RESPONSEs queued for this path ([Paths.queueResponse]) from its own local address, and from another one (stray). */
    var ownResponses: Int = 0
    var strayResponses: Int = 0

    /** Validation gives up at this time (RFC 9000 section 8.2.4: 3 x the larger of the PTO and a new path's PTO). */
    var challengeDeadline: TimeMark = TimeMark.NEVER

    /** The next PATH_CHALLENGE repeat while validating: one PTO after the first, then doubling (RFC 9002 section 6.2.1 applied to probes). */
    var nextChallengeAt: TimeMark = TimeMark.NEVER

    /** PATH_CHALLENGE repeats sent in the current validation; the gap before the next one is PTO x 2^min(retries, 6). */
    var challengeRetries: Int = 0

    /** When a packet from the peer last arrived on this path (its creation for a path we opened); the oldest is evicted first. */
    var lastReceivedAt: TimeMark = TimeMark.NEVER

    /** After a failed validation the path is not probed again before this time. */
    var standbyUntil: TimeMark = TimeMark.NEVER

    /** When validation last succeeded; the latest validated path is the fallback (RFC 9000 section 9.3.2). */
    var validatedAt: TimeMark = TimeMark.NEVER

    /** What the socket of this path can do (ECN marking, GSO...). */
    var caps: io.kuicksilver.quic.IoCapabilities = io.kuicksilver.quic.IoCapabilities.Portable

    /** ECN validation of this path (RFC 9000 section 13.4.2); every new path validates afresh. */

    /** ECN validation of this path's address (RFC 9000 section 13.4.2: per network path); started over when its IP changes. */
    var ecn = EcnValidator()

    /** When [ecn] started over for a new address (null: with the path): packets sent before went to the old one and feed it nothing. */
    var ecnSince: TimeMark? = null

    /** DPLPMTUD of this path; null without `df` on the socket, or with `QuicConfig.pmtud = false` and a start of 1200 (then the MTU stays 1200). */
    var pmtud: Pmtud? = null
    var ecnFailureReported: Boolean = false

    /** The address was validated by a client Handshake packet (RFC 9000 section 8.1) while a PATH_CHALLENGE sent during the handshake is still unanswered: its deadline settles the path instead of failing it. */
    var handshakeValidated: Boolean = false

    /**
     * A client path under validation that has no peer connection ID of its own and found none spare (RFC 9000 section 9.5): no
     * PATH_CHALLENGE goes out, and [challengeDeadline] is when the wait for a NEW_CONNECTION_ID gives up.
     */
    var awaitingCid: Boolean = false

    /**
     * Server: the client's packets on this path carry another of our IDs than those on the active path, a deliberate migration (RFC
     * 9000 section 9.5): our current ID must not follow it there.
     */
    var peerChangedDcid: Boolean = false

    /** Server: a 1-RTT packet of the client arrived on this path while another was active, so [peerChangedDcid] is known, not a default. */
    var peerDcidKnown: Boolean = false

    /**
     * Server: the active path after a revert (RFC 9000 section 9.3.2) with no peer connection ID it may use there (section 9.5): nothing
     * is sent until the client provides one (section 9.3: "it will not be able to send anything on the new path until the peer
     * provides one").
     */
    var waitsForPeerCid: Boolean = false

    /** Server, while [waitsForPeerCid]: the peer ID the connection kept from the path it left, which this path must not send with. */
    var keptPeer: ConnectionIdManager.Peer? = null

    /** Server, while [waitsForPeerCid]: the ID of ours (sequence number) the client used on the path the connection left; -1 if unknown. */
    var waitDcidSeq: Long = -1L

    /** Server, while [waitsForPeerCid]: the address is validated again once the path can send (a PATH_CHALLENGE cannot leave before). */
    var revalidateOnceSending: Boolean = false

    /**
     * Server: the application probed the path while it waited for a peer connection ID (`probePath`). Its validation starts once
     * the path can send; if it still cannot at this time, one validation timeout after the probe, the probe gives up with
     * [io.kuicksilver.quic.PathFailureReason.NoSpareConnectionId] and the path keeps its state. A path the connection left while
     * it waited sends with an ID of its own: the probe then goes out with its section 9.3.3 validation, or, if that one is still
     * deferred at this time, this moves to its `revalidateAt` and the deferred validation carries the probe (`onProbeWaitOver`).
     * A switch back to the path starts the probe's validation at once (`switchPath`). Either way its first PATH_CHALLENGE leaves
     * no sooner than a PTO after the path's latest one (section 8.2.1). NEVER while no probe waits.
     */
    var probeWaitsUntil: TimeMark = TimeMark.NEVER

    /** Server: the sequence number of the ID of ours the client's latest 1-RTT packet on this path carried; -1 before one. */
    var lastRxDcidSeq: Long = -1L

    /**
     * Client: the ID of ours the server's latest 1-RTT packet on this path carried and its sequence number (-1 before one), for
     * the diagnostics of `ConnectionInfo.paths` only: no decision of the client rests on it.
     */
    var clientRxCid: io.kuicksilver.quic.wire.ConnectionId? = null
    var clientRxCidSeq: Long = -1L

    /** Server: this active path failed a validation once while its peer address was validated elsewhere, too long ago, and validates again. */
    var revalidatedForStaleAddress: Boolean = false

    /** Server: the client probed this path (a PATH_CHALLENGE from it while another path was active), typically to migrate there. */
    var peerProbed: Boolean = false

    /** The peer connection ID this path's packets carry while it is not the active path (RFC 9000 section 9.5: never the active path's); null until it first sends. */
    var peerCid: ConnectionIdManager.Peer? = null

    /** Takes [from]'s congestion state and leaves [from] with [fresh]: probes to the old address never sit on the new path's window. */
    fun inheritFrom(
        from: Path,
        fresh: CongestionController,
    ) {
        cc = from.cc
        rtt = from.rtt
        pacer = from.pacer
        mtu = from.mtu
        from.startController(fresh)
    }

    /**
     * [fresh] controls the path from now on, with a pacer of its own. It learns the datagram size the path keeps: windows are counted in
     * datagrams (RFC 9002 section 7.2: max_datagram_size), and a controller starts at 1200 bytes.
     */
    fun startController(fresh: CongestionController) {
        cc = fresh
        pacer = Pacer()
        if (mtu != 1200) fresh.onMtuUpdate(mtu)
    }

    /**
     * Exchanges the peer address with [other], together with everything bound to that address rather than to the path: its
     * anti-amplification accounting (RFC 9000 section 8.1 counts per address), its validation (state, challenges sent and their
     * schedule and pace, section 8.2) and when it was validated. Congestion state, RTT, MTU, DPLPMTUD, ECN and connection IDs stay
     * with the path; the caller starts them over when the active path's IP changes (`ConnectionCore.resetForNewIp`, section 9.4). Used
     * by a handshake-time rebind between the active path and the candidate: each address keeps its own validation.
     */
    fun swapAddressWith(other: Path) {
        val r = remote
        remote = other.remote
        other.remote = r
        val received = amplification.received
        val sent = amplification.sent
        val validated = amplification.validated
        amplification.restore(other.amplification.received, other.amplification.sent, other.amplification.validated)
        other.amplification.restore(received, sent, validated)
        val st = state
        state = other.state
        other.state = st
        val at = validatedAt
        validatedAt = other.validatedAt
        other.validatedAt = at
        val hv = handshakeValidated
        handshakeValidated = other.handshakeValidated
        other.handshakeValidated = hv
        swapChallengesWith(other)
        val revalidate = revalidateAt
        revalidateAt = other.revalidateAt
        other.revalidateAt = revalidate
    }

    /**
     * Exchanges with [other] the validation in flight: the challenges sent (a PATH_RESPONSE to any of them validates the address
     * they went to, RFC 9000 section 8.2.3), their schedule and pace (section 8.2.1, [lastChallengeAt] included) and the deadline
     * with what it follows (section 8.2.4). Part of [swapAddressWith]; on its own when a fresh path takes an address with its
     * validation (`ConnectionCore.openHandshakeCandidate`).
     */
    fun swapChallengesWith(other: Path) {
        val c = challenge
        challenge = other.challenge
        other.challenge = c
        for (i in 0 until SENT_CHALLENGES) {
            val d = sentChallenges[i]
            sentChallenges[i] = other.sentChallenges[i]
            other.sentChallenges[i] = d
            val u = sentUndersized[i]
            sentUndersized[i] = other.sentUndersized[i]
            other.sentUndersized[i] = u
        }
        val n = sentChallengeCount
        sentChallengeCount = other.sentChallengeCount
        other.sentChallengeCount = n
        val pending = challengePending
        challengePending = other.challengePending
        other.challengePending = pending
        val deadline = challengeDeadline
        challengeDeadline = other.challengeDeadline
        other.challengeDeadline = deadline
        val next = nextChallengeAt
        nextChallengeAt = other.nextChallengeAt
        other.nextChallengeAt = next
        val retries = challengeRetries
        challengeRetries = other.challengeRetries
        other.challengeRetries = retries
        val lastAt = lastChallengeAt
        lastChallengeAt = other.lastChallengeAt
        other.lastChallengeAt = lastAt
        val firstAt = firstChallengeAt
        firstChallengeAt = other.firstChallengeAt
        other.firstChallengeAt = firstAt
        val firstVt = firstValidationTimeout
        firstValidationTimeout = other.firstValidationTimeout
        other.firstValidationTimeout = firstVt
    }

    override fun toString(): String = "Path(${id.value}, $remote, $state)"

    private companion object {
        const val SENT_CHALLENGES = 8
    }
}

/** The paths of a connection: at most [maxPaths], one active; the queue of PATH_RESPONSEs to send (at most 3). */
@OptIn(ExperimentalKuicksilverApi::class)
internal class Paths(
    first: Path,
    private val maxPaths: Int = 4,
) {
    val all = ArrayList<Path>(2).also { it += first }
    var active: Path = first

    /**
     * Told when the set of peer addresses of these paths may have changed: a path was added or removed or took another address. The
     * endpoint keeps its Stateless Reset candidates by every address a path sends to (RFC 9000 section 10.3.1).
     */
    var onRemotesChanged: (() -> Unit)? = null

    init {
        first.owner = this
    }

    fun remotesChanged() {
        onRemotesChanged?.invoke()
    }

    /** The most recent path that passed validation, to fall back to (RFC 9000 section 9.3.2). */
    var lastValidated: Path = first
    private var nextId = 1

    /** Path ids below this were issued (and those not in [all] since closed or evicted); ids are never reused. */
    val issuedIds: Int get() = nextId

    /**
     * PATH_RESPONSEs owed, in arrival order (RFC 9000 section 8.2.2: "MUST respond by echoing the data contained in the PATH_CHALLENGE
     * frame in a PATH_RESPONSE frame"): every challenge is queued and answered once. [responseFrom] is the local address the challenge
     * reached when that is not its path's own (a server on a wildcard socket with several addresses), null for the path's: the response
     * "MUST be sent on the network path where the PATH_CHALLENGE was received", so such a one leaves from that address. Every poll
     * sends what it may; a response that cannot leave yet (no peer connection ID it may use there, section 9.5, or no room to retire
     * a stray's; no anti-amplification budget left, section 8.1; the congestion window full with `QuicLimits.pathFramePackets` packets
     * of path frames unacknowledged, section 8.2.2) stays queued until it can, or until its path goes. Past
     * [FREE_RESPONSES] waiting each challenge costs a glitch token, and at [MAX_RESPONSES] the connection closes
     * (ConnectionCore.onPathChallenge): a flood ends the connection rather than going unanswered. The packets of those sent have a
     * bound of their own, `QuicLimits.pathFramePacketsPerConnection` (PacketReceiver).
     */
    var responseData = LongArray(4)
    var responsePath = arrayOfNulls<Path>(4)
    var responseFrom = arrayOfNulls<InetSocketAddress>(4)
    var responses = 0

    /** Queue entries looked at to find a response (all the scans of the queue): the cost of the owed responses per poll and datagram. */
    var responseScansForTest = 0L

    /** Told about a path dropped to make room for a new one (the core retires its peer connection ID). */
    var onEvicted: ((Path) -> Unit)? = null

    fun byRemote(
        socket: PathId,
        a: InetSocketAddress,
    ): Path? {
        for (i in 0 until all.size) {
            val p = all[i]
            if (p.socket == socket &&
                p.isRemote(a)
            ) {
                return p
            }
        }
        return null
    }

    fun byId(id: PathId): Path? {
        for (i in 0 until all.size) if (all[i].id == id) return all[i]
        return null
    }

    /**
     * A new path for [remote]; null when four paths exist and none of them can be dropped. The active and the last validated path
     * always stay; a path neither validating nor active goes first, then the validating path heard from longest ago, provided nothing
     * arrived on it since [abandonValidatingHeardBefore] (null: validating paths stay) — RFC 9000 section 8.2.4 lets a migration
     * abandon the validation of an older path.
     */
    fun add(
        socket: PathId?,
        remote: InetSocketAddress,
        cc: CongestionController,
        initialRtt: Duration,
        evict: Boolean = true,
        now: TimeMark = TimeMark.NEVER,
        abandonValidatingHeardBefore: TimeMark? = null,
    ): Path? {
        if (all.size >=
            maxPaths
        ) {
            if (!evict) return null
            evict(victim(abandonValidatingHeardBefore) ?: return null)
        }
        return place(socket, remote, cc, initialRtt, now)
    }

    /**
     * A new path for [remote] beside [maxPaths] others: the server's gate makes it before the frames of the packet that opens it, and one
     * path gives way once they were read (`ConnectionCore.settlePathOverflow`), so [all] holds one more only during that packet.
     */
    fun addBeyondLimit(
        socket: PathId?,
        remote: InetSocketAddress,
        cc: CongestionController,
        initialRtt: Duration,
        now: TimeMark,
    ): Path = place(socket, remote, cc, initialRtt, now)

    private fun place(
        socket: PathId?,
        remote: InetSocketAddress,
        cc: CongestionController,
        initialRtt: Duration,
        now: TimeMark,
    ): Path {
        val id = PathId(nextId++)
        val p = Path(id, remote, socket ?: id, cc, initialRtt)
        p.lastReceivedAt = now
        all += p
        p.owner = this
        remotesChanged()
        return p
    }

    /** Drops [victim] to make room for a new path (its queued PATH_RESPONSEs go too) and tells [onEvicted]. */
    fun evict(victim: Path) {
        remove(victim)
        onEvicted?.invoke(victim)
    }

    /** More paths than [maxPaths]: one made by [addBeyondLimit] waits for another to give way. */
    val isOverFull: Boolean get() = all.size > maxPaths

    /**
     * The path that gives way to a new one: never the active or the last validated one, nor [except]; a path neither validating nor
     * active first, then the validating path heard from longest ago, provided nothing arrived on it since [abandonValidatingHeardBefore]
     * (null: validating paths stay). Null when none may go.
     */
    fun victim(
        abandonValidatingHeardBefore: TimeMark?,
        except: Path? = null,
    ): Path? {
        var best: Path? = null
        for (i in 0 until all.size) {
            val p = all[i]
            if (p === active || p === lastValidated || p === except) continue
            if (p.state != PathState.Validating) return p
            if (abandonValidatingHeardBefore != null &&
                p.lastReceivedAt < abandonValidatingHeardBefore &&
                (best == null || p.lastReceivedAt < best.lastReceivedAt)
            ) {
                best = p
            }
        }
        return best
    }

    /** All path slots are taken. */
    val isFull: Boolean get() = all.size >= maxPaths

    /** The most recently validated path other than [except], if any (one of unknown validation time only when no other is). */
    fun fallback(
        except: Path,
        usable: (Path) -> Boolean = { true },
    ): Path? {
        var best: Path? = null
        for (i in 0 until all.size) {
            val p = all[i]
            if (p !== except &&
                p.state == PathState.Validated &&
                usable(p) &&
                (best == null || validatedLater(p.validatedAt, best.validatedAt))
            ) {
                best = p
            }
        }
        return best
    }

    /** [a] is a later validation time than [b]; an unknown one ([TimeMark.NEVER]) is earlier than any known one. */
    private fun validatedLater(
        a: TimeMark,
        b: TimeMark,
    ): Boolean = a != TimeMark.NEVER && (b == TimeMark.NEVER || a > b)

    /**
     * Controllers of removed paths and of paths whose IP changed (`resetForNewIp`), oldest first, while packets they counted may
     * still be in flight: null until the first. `ConnectionCore.settleRetired` releases them, and abandons the oldest one's
     * packets past `QuicLimits.retiredControllers`.
     */
    var retired: ArrayList<io.kuicksilver.quic.CongestionController>? = null

    /** [cc] stops being a path's current controller (a removal, a reset): kept while its packets may be in flight. */
    fun retire(cc: io.kuicksilver.quic.CongestionController) {
        val r = retired ?: ArrayList<io.kuicksilver.quic.CongestionController>(4).also { retired = it }
        for (i in 0 until r.size) if (r[i] === cc) return
        r += cc
    }

    /** Whether [cc] is the controller of a path of [all]. */
    fun isLive(cc: io.kuicksilver.quic.CongestionController): Boolean {
        for (i in 0 until all.size) if (all[i].cc === cc) return true
        return false
    }

    fun remove(p: Path) {
        if (all.remove(p)) retire(p.cc)
        p.state = PathState.Closed
        dropResponses { it === p }
        if (p.owner === this) {
            p.owner = null
            remotesChanged()
        }
    }

    /**
     * The connection started closing or draining: no PATH_RESPONSE goes any more (a closing endpoint sends only
     * CONNECTION_CLOSE, a draining one nothing, RFC 9000 sections 10.2.1, 10.2.2), so the owed ones are dropped now rather than
     * held, up to [MAX_RESPONSES], until the connection is gone.
     */
    fun dropAllResponses() = dropResponses { true }

    /** Removes the queued responses whose path [drop] selects. */
    private inline fun dropResponses(drop: (Path) -> Boolean) {
        var w = 0
        for (i in 0 until responses) {
            val p = responsePath[i]!!
            if (drop(p)) {
                if (responseFrom[i] == null) p.ownResponses-- else p.strayResponses--
                continue
            }
            responseData[w] = responseData[i]
            responsePath[w] = responsePath[i]
            responseFrom[w] = responseFrom[i]
            w++
        }
        for (i in w until responses) {
            responsePath[i] = null
            responseFrom[i] = null
        }
        responses = w
    }

    /**
     * Queues a PATH_RESPONSE for [path], to leave from [from] (null: the path's own local address); false when [MAX_RESPONSES]
     * are already waiting (the caller closes the connection).
     */
    fun queueResponse(
        data: Long,
        path: Path,
        from: InetSocketAddress? = null,
    ): Boolean {
        if (responses >= MAX_RESPONSES) return false
        if (responses == responseData.size) {
            val n = minOf(responses * 2, MAX_RESPONSES)
            responseData = responseData.copyOf(n)
            responsePath = responsePath.copyOf(n)
            responseFrom = responseFrom.copyOf(n)
        }
        responseData[responses] = data
        responsePath[responses] = path
        responseFrom[responses] = from
        responses++
        if (from == null) path.ownResponses++ else path.strayResponses++
        return true
    }

    /** A response waits for [path] from its own local address. */
    fun hasResponseFor(path: Path): Boolean = path.ownResponses > 0

    /** Removes and returns the first queued response for [path] from its own local address, or null. */
    fun takeResponseFor(path: Path): Long? = take(path, null)

    /** The responses owed on [from] are owed on [to], which took its address (the same network path, RFC 9000 section 8.2.2). */
    fun moveResponses(
        from: Path,
        to: Path,
    ) {
        if (from === to || from.ownResponses + from.strayResponses == 0) return
        for (i in 0 until responses) if (responsePath[i] === from) responsePath[i] = to
        to.ownResponses += from.ownResponses
        to.strayResponses += from.strayResponses
        from.ownResponses = 0
        from.strayResponses = 0
    }

    /** Removes and returns the first queued response for [path] owed from the local address [from], or null. */
    fun takeResponseFrom(
        path: Path,
        from: InetSocketAddress,
    ): Long? = take(path, from)

    private fun take(
        path: Path,
        from: InetSocketAddress?,
    ): Long? {
        if (if (from == null) path.ownResponses == 0 else path.strayResponses == 0) return null
        for (i in 0 until responses) {
            responseScansForTest++
            if (responsePath[i] === path && responseFrom[i] == from) {
                val d = responseData[i]
                for (k in i until responses - 1) {
                    responseData[k] = responseData[k + 1]
                    responsePath[k] = responsePath[k + 1]
                    responseFrom[k] = responseFrom[k + 1]
                }
                responses--
                responsePath[responses] = null
                responseFrom[responses] = null
                if (from == null) path.ownResponses-- else path.strayResponses--
                return d
            }
        }
        return null
    }

    /** The index of the first response owed to [path] from another local address than its own, or -1. */
    fun nextStrayResponseFor(path: Path): Int {
        if (path.strayResponses == 0) return -1
        for (i in 0 until responses) {
            responseScansForTest++
            if (responsePath[i] === path && responseFrom[i] != null) return i
        }
        return -1
    }

    /**
     * The first path owed a response from another local address than its own ([responseFrom] set, [Path.strayResponses]), or null;
     * one whose strays were held in poll [held] ([Path.strayResponsesHeldInPoll]: no ID, no budget, or nothing built) is passed over. Looks at the
     * paths' counts, not at the queue.
     */
    fun nextStrayPath(held: Long = -1L): Path? {
        for (k in 0 until all.size) {
            val p = all[k]
            if (p.strayResponses > 0 && (held < 0 || p.strayResponsesHeldInPoll != held)) return p
        }
        return null
    }

    /**
     * The next path owed a probe datagram of its own; the active path comes first when its PATH_CHALLENGE is pending, so the first
     * datagram on a rebound path is the probe and not a coalesced flight or a PMTU probe (RFC 9000 section 9.1). A path whose responses
     * were held in poll [held] ([Path.responsesHeldInPoll]: no peer ID, no budget, no window, or nothing built) is owed nothing more in
     * that poll. With [skipActive] (the active path waits for a peer ID) the active path is owed nothing.
     */
    fun nextProbe(
        held: Long = -1L,
        skipActive: Boolean = false,
    ): Path? {
        if (active.challengePending && !skipActive && !active.heldIn(held)) return active
        for (i in 0 until all.size) {
            val p = all[i]
            if (p !== active && (p.challengePending || hasResponseFor(p)) && !p.heldIn(held)) return p
        }
        return null
    }

    private fun Path.heldIn(poll: Long): Boolean = poll >= 0 && responsesHeldInPoll == poll

    internal companion object {
        /** Responses that may wait at once before each further PATH_CHALLENGE costs a glitch token. */
        const val FREE_RESPONSES = 3

        /** Responses that may wait at once at all (with glitch protection off as well): the next challenge closes the connection. */
        const val MAX_RESPONSES = 1024
    }
}
