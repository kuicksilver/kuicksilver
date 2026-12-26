// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.PathChangeReason
import io.kuicksilver.quic.PathFailureReason
import io.kuicksilver.quic.PathState
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.endpoint.EndpointPair
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * The orders in which a server path's validation can start, wait and switch (docs/spec/path-validation.md): a deferred section
 * 9.3.3 re-validation (`revalidateAt`), an application probe waiting for a peer ID (`probeWaitsUntil`), a revert's re-validation
 * once the path can send (`revalidateOnceSending`), a waiting active path (`waitsForPeerCid`), a validation waiting for an ID
 * (`awaitingCid`), and the switches away from and back to the path; and the client's orders that share them (rows C1 to C3).
 * Every row is driven in 10 ms steps, the timers and polls of one end with no peer answering, and every row is held to the same
 * invariants ([Watch]):
 *
 * - RFC 9000 section 9.5: no datagram to the path's address without an ID usable there;
 * - section 8.1: no more than 3 x the bytes received from an address not validated;
 * - section 8.2.1: no PATH_CHALLENGE to the path sooner than a PTO after the previous one, but for the full-size one an
 *   undersized challenge's answer calls for ([Watch.answerUndersized]);
 * - section 8.2.4: a validation is abandoned at its first PATH_CHALLENGE (its start when none could leave) plus the validation
 *   timeout, neither later nor sooner;
 * - one validation at a time: at most one outcome per row;
 * - the outcome's reason is the right one: NoSpareConnectionId only while no ID is usable, ValidationTimeout only after a
 *   PATH_CHALLENGE left, AntiAmplificationLimit only when none could;
 * - a wait for an ID (`awaitingCid`) belongs to a validation: only a Validating path waits.
 */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class PathValidationOrderTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** The invariants of a row on the path [k] of [s] (the server's, or the client's in the client rows), checked at every step [drive] makes. */
    private class Watch(
        val s: ConnectionCore,
        val k: Path,
    ) {
        val vt: Duration = s.validationTimeout()
        val violations = ArrayList<String>()
        val outcomes = ArrayList<ConnectionEvent.PathFailed>()
        val validated = ArrayList<TimeMark>()
        var datagrams = 0
        var challenges = 0

        /**
         * Section 8.2.1's one exception: the answer to an undersized challenge "MUST" be followed by a second validation with a
         * full-size PATH_CHALLENGE, which may leave within a PTO of the answered one ([answerUndersized]).
         */
        private var fullSizeDue = false
        private var lastChallenge = k.lastChallengeAt
        private var validating = k.state == PathState.Validating
        private var awaiting = k.awaitingCid
        private var sent = k.sentChallengeCount
        private var start = if (validating) s.now else TimeMark.NEVER
        private var vtAtStart = vt
        private var firstSinceStart = TimeMark.NEVER
        private var vtAtFirst = vt
        private var vtFirstOnly = vt

        /** Whether a datagram to [k]'s address may leave now (section 9.5). */
        private fun usable(): Boolean = if (k === s.paths.active) !k.waitsForPeerCid else s.dcidChoiceFor(k) != DcidChoice.None

        /**
         * A validation (re)started since the last look: from another state, a wait for an ID that ended, or a validation started
         * over on a path already validating (its challenges forgotten).
         */
        private fun look() {
            if (k.awaitingCid && k.state != PathState.Validating && violations.none { it.startsWith("awaitingCid") }) {
                violations += "awaitingCid on a ${k.state} path at ${s.now}"
            }
            val now = k.state == PathState.Validating
            if (now && (!validating || (awaiting && !k.awaitingCid) || k.sentChallengeCount < sent)) {
                start = s.now
                vtAtStart = s.validationTimeout()
                firstSinceStart = TimeMark.NEVER
            }
            validating = now
            awaiting = k.awaitingCid
            sent = k.sentChallengeCount
        }

        /** The peer answers [k]'s latest challenge, which left in a datagram below 1200 bytes (section 8.2.1). */
        fun answerUndersized() {
            if (!k.answeredUndersized(k.challenge)) violations += "setup: k's latest challenge was not undersized"
            fullSizeDue = true
            s.onPathResponse(k.challenge)
            look()
        }

        fun drive(
            d: Duration,
            step: Duration = 10.milliseconds,
        ) {
            val end = s.now + d
            while (s.now < end) {
                look()
                s.onTimeout(s.now + step)
                look()
                // the deadline follows a larger PTO at a repeat the timer defers too, never past 3 x the first challenge's VT
                if (firstSinceStart != TimeMark.NEVER && validating && s.validationTimeout() > vtAtFirst) {
                    vtAtFirst = minOf(s.validationTimeout(), vtFirstOnly * 3)
                }
                val ok = usable()
                val out = PacketBatch(16)
                try {
                    val n = s.poll(out, s.now)
                    val toK = (0 until n).count { out.address(it) == k.remote && out.path(it) == k.socket }
                    datagrams += toK
                    val limit = k.amplification
                    if (!limit.validated && limit.sent > 3 * limit.received) {
                        violations += "8.1: ${limit.sent} bytes sent for ${limit.received} received at ${s.now}"
                    }
                    if (toK > 0 && !ok) violations += "9.5: $toK datagram(s) to ${k.remote} at ${s.now} with no ID usable there"
                } finally {
                    out.close()
                }
                // a validation the poll itself started over (resumeSendableWaiters) before the challenge it sent: that challenge is
                // the new validation's first
                look()
                if (k.lastChallengeAt != lastChallenge) {
                    val at = k.lastChallengeAt
                    challenges++
                    // the PTO the connection has now, the one an Initial would wait (it changes with the active path)
                    val pto = s.pto()
                    if (lastChallenge != TimeMark.NEVER && at - lastChallenge < pto && !fullSizeDue) {
                        violations += "8.2.1: a PATH_CHALLENGE ${at - lastChallenge} after the previous one, PTO $pto"
                    }
                    fullSizeDue = false
                    if (firstSinceStart == TimeMark.NEVER) {
                        firstSinceStart = at
                        vtAtFirst = s.validationTimeout()
                        vtFirstOnly = vtAtFirst
                    } else if (s.validationTimeout() > vtAtFirst) {
                        // section 8.2.4: "the larger of the current PTO", capped at 3 x the first challenge's VT
                        vtAtFirst = minOf(s.validationTimeout(), vtFirstOnly * 3)
                    }
                    lastChallenge = at
                }
                for (e in generateSequence { s.nextEvent() }) {
                    if (e is ConnectionEvent.PathValidated && e.path == k.id) validated += s.now
                    if (e !is ConnectionEvent.PathFailed || e.path != k.id) continue
                    outcomes += e
                    val first = firstSinceStart != TimeMark.NEVER
                    val base = if (first) firstSinceStart else start
                    val limit = if (first) vtAtFirst else vtAtStart
                    if (base != TimeMark.NEVER && s.now - base > limit + 20.milliseconds) {
                        violations += "8.2.4: ${e.reason} ${s.now - base} after the validation's first challenge or start, VT $limit"
                    }
                    // "This timeout allows for multiple PTOs to expire prior to failing path validation": the period runs from the
                    // first PATH_CHALLENGE, however late it left
                    if (first && s.now - base < limit - 20.milliseconds) {
                        violations += "8.2.4: ${e.reason} only ${s.now - base} after the validation's first challenge, VT $limit"
                    }
                    if (e.reason == PathFailureReason.NoSpareConnectionId && usable()) {
                        violations += "reason: NoSpareConnectionId at ${s.now} while an ID is usable"
                    }
                    if (e.reason == PathFailureReason.ValidationTimeout && !first) {
                        violations += "reason: ValidationTimeout with no PATH_CHALLENGE sent"
                    }
                    if (e.reason == PathFailureReason.AntiAmplificationLimit && first) {
                        violations += "reason: AntiAmplificationLimit after a PATH_CHALLENGE left"
                    }
                }
                look()
            }
        }

        fun check(row: String) {
            if (outcomes.size + validated.size > 1) violations += "one validation: outcomes ${outcomes.map { it.reason }} and $validated"
            if (violations.isNotEmpty()) throw AssertionError("$row: $violations")
        }
    }

    private class Row(
        val name: String,
        /** The PathFailed reasons expected for the path, in order; null leaves them to the invariants. */
        val expect: List<PathFailureReason>?,
        /** The row drives the client's connection instead of the server's. */
        val client: Boolean = false,
        val body: PathValidationOrderTest.(ConnectionCore) -> Watch,
    )

    /** The server's connection of [p] once the handshake is confirmed, or the client's with [client]. */
    private fun coreOf(
        p: EndpointPair,
        client: Boolean,
    ): ConnectionCore {
        val c = p.connect()
        kotlin.test.assertTrue(p.confirmed(c))
        repeat(5) { p.step() }
        return if (client) c else p.server.connections().single()
    }

    private fun addValidated(
        s: ConnectionCore,
        socket: io.kuicksilver.quic.PathId,
        a: InetSocketAddress,
    ): Path {
        val q = s.paths.add(socket, a, s.config.congestionController(), s.config.newPathInitialRtt, evict = false)!!
        q.state = PathState.Validated
        q.validatedAt = s.now
        q.lastReceivedAt = s.now
        s.paths.lastValidated = q
        return q
    }

    private fun leaveSpares(
        s: ConnectionCore,
        keep: Int,
    ) {
        fun spares() = s.cids.peerStateForTest().count { it.substringAfterLast(':').isEmpty() }
        while (spares() > keep) s.cids.releasePathPeer(s.cids.takePathPeer()!!)
    }

    private fun giveId(
        s: ConnectionCore,
        seq: Long,
        retirePriorTo: Long = 0,
    ) {
        val frame =
            PacketBuffer
                .of(ByteArray(8) { (0x60 + seq).toByte() } + ByteArray(16) { 0x44 })
        try {
            s.onNewConnectionId(seq, retirePriorTo, frame, 0, 8, 8)
        } finally {
            frame.close()
        }
    }

    /**
     * The server's revert onto k, which waits for an ID of the client's (section 9.5); with [revalidating], k is validated again
     * once it can send (`revalidateOnceSending`).
     */
    private fun waitingK(
        s: ConnectionCore,
        revalidating: Boolean = false,
    ): Path {
        val failed = s.paths.active
        val a = InetSocketAddress("10.0.0.8", 40008)
        addValidated(s, io.kuicksilver.quic.PREFERRED_SOCKET, a)
        val k = s.paths.add(failed.socket, a, s.config.congestionController(), s.config.newPathInitialRtt, evict = false)!!
        k.local = failed.local
        if (revalidating) s.startValidation(k) else k.state = PathState.Validated
        k.validatedAt = s.now - 1.seconds
        k.lastReceivedAt = s.now
        leaveSpares(s, 0)
        s.onPathFailed(failed)
        check(k === s.paths.active && k.waitsForPeerCid)
        while (s.nextEvent() != null) { /* the revert's own events */ }
        return k
    }

    /** The client's move from k to a new address x of the same socket. */
    private fun leave(
        s: ConnectionCore,
        k: Path,
        challengeOld: Boolean,
    ): Path {
        val x = addValidated(s, k.socket, InetSocketAddress("10.0.0.9", 40009))
        x.local = k.local
        s.switchPath(x, if (challengeOld) PathChangeReason.PeerMigration else PathChangeReason.ValidationFailed, challengeOld)
        return x
    }

    private fun back(
        s: ConnectionCore,
        k: Path,
    ) = s.switchPath(k, PathChangeReason.PeerMigration, challengeOld = false)

    /** A path of the server's to a new client address [a], validated for amplification unless [budget] (bytes received there). */
    private fun newAddress(
        s: ConnectionCore,
        a: InetSocketAddress = InetSocketAddress("10.0.0.7", 40007),
        budget: Int? = null,
    ): Path {
        val active = s.paths.active
        val k = s.paths.add(active.socket, a, s.config.congestionController(), s.config.newPathInitialRtt, evict = false)!!
        k.local = active.local
        if (budget == null) k.amplification.validated = true else k.amplification.onReceived(budget)
        return k
    }

    /** A path of the client's on a new socket to the server's address, not probed yet. */
    private fun clientPath(c: ConnectionCore): Path = c.paths.byId(c.addPath(c.paths.active.remote, c.now))!!

    /**
     * The peer of [Watch.k]'s validation stops acknowledging at its first PATH_CHALLENGE and, shortly before each repeat timer,
     * acknowledges in order a packet it withheld: an RTT sample of the time since the first challenge plus [lead], which raises the
     * PTO before every repeat is due. It keeps the connection alive meanwhile (RFC 9000 section 10.1). The validation must still
     * end within 3 x the validation timeout at its first challenge (section 8.2.4: "SHOULD abandon path validation based on a
     * timer"); that cap is returned.
     */
    private fun Watch.inflatePtoBeforeTimers(
        lead: Duration,
        step: Duration,
        maxAckDelay: Duration = 25.milliseconds,
    ): Duration {
        drive(20.milliseconds)
        if (challenges != 1) violations += "setup: $challenges challenges before the PTO grew"
        val first = k.lastChallengeAt
        val cap = s.validationTimeout() * 3
        val end = s.now + 10.minutes
        while (s.now < end && k.state == PathState.Validating) {
            s.timers.lastActivity = s.now
            if (k.nextChallengeAt <= s.now + step) {
                val active = s.paths.active
                active.rtt.onSample(s.now - first + lead, Duration.ZERO, true, maxAckDelay)
            }
            drive(step)
        }
        if (k.state == PathState.Validating) violations += "still validating ${s.now - first} after the first challenge, cap $cap"
        if (s.now - first > cap + step + 20.milliseconds) violations += "8.2.4: ended ${s.now - first} after the first challenge, cap $cap"
        return cap
    }

    private val timeout = PathFailureReason.ValidationTimeout

    /** Row Z4's bound on repeat timer firings in one validation timeout: the backoff's doubling, capped at 64 PTO. */
    private val maxHeldWakeups = 30
    private val noId = PathFailureReason.NoSpareConnectionId

    private val rows =
        listOf(
            // 1: left, its section 9.3.3 validation started at once (no challenge within a PTO); an ID for k after the move
            Row("1 left, not deferred", listOf(timeout)) { s ->
                val k = waitingK(s)
                s.probePath(k.id, s.now)
                leave(s, k, challengeOld = true)
                giveId(s, 40)
                Watch(s, k).apply { drive(vt + 2.seconds) }
            },
            // 2: left within a PTO of k's last challenge, the validation deferred to that PTO, before the probe's deadline
            Row("2 left, deferred, revalidateAt before the probe's deadline", listOf(timeout)) { s ->
                val k = waitingK(s)
                s.probePath(k.id, s.now)
                k.lastChallengeAt = s.now
                leave(s, k, challengeOld = true)
                giveId(s, 40)
                Watch(s, k).apply { drive(vt + 2.seconds) }
            },
            // 3 (rv-bound9 rvb9_gap): as 2, the move half a PTO before the probe's deadline, which then moves to revalidateAt
            Row("3 left, deferred, revalidateAt after the probe's deadline", listOf(timeout)) { s ->
                val k = waitingK(s)
                s.probePath(k.id, s.now)
                val d = k.probeWaitsUntil
                val pto = s.pto()
                while (s.now < d - pto / 2) s.onTimeout(minOf(s.now + 20.milliseconds, d - pto / 2))
                while (s.nextEvent() != null) { /* none of k's */ }
                k.lastChallengeAt = s.now
                leave(s, k, challengeOld = true)
                giveId(s, 40)
                Watch(s, k).apply { drive(vt + 2.seconds) }
            },
            // 4 (rv-bound9 rvb9_activeAgain, rv-bound10 rvb10_activeAgainGap): left with the validation deferred, back before D
            Row("4 left, deferred, back before the probe's deadline", null) { s ->
                val k = waitingK(s)
                s.probePath(k.id, s.now)
                k.lastChallengeAt = s.now
                leave(s, k, challengeOld = true)
                Watch(s, k).apply {
                    drive(100.milliseconds)
                    back(s, k)
                    drive(vt + 2.seconds)
                    if (challenges == 0) violations += "no PATH_CHALLENGE once k can send"
                }
            },
            // 5: as 3, back between the probe's deadline (moved to revalidateAt) and revalidateAt
            Row("5 left, deferred, back between the probe's deadline and revalidateAt", null) { s ->
                val k = waitingK(s)
                s.probePath(k.id, s.now)
                val d = k.probeWaitsUntil
                val pto = s.pto()
                while (s.now < d - pto / 2) s.onTimeout(minOf(s.now + 20.milliseconds, d - pto / 2))
                while (s.nextEvent() != null) { /* none of k's */ }
                k.lastChallengeAt = s.now
                leave(s, k, challengeOld = true)
                Watch(s, k).apply {
                    drive(pto * 3 / 4)
                    back(s, k)
                    drive(vt + 2.seconds)
                    if (challenges == 0) violations += "no PATH_CHALLENGE once k can send"
                }
            },
            // 6: a switch away from k with no section 9.3.3 validation, within a PTO of k's last challenge
            Row("6 left without a 9.3.3 validation, within a PTO of the last challenge", listOf(timeout)) { s ->
                val k = waitingK(s)
                s.probePath(k.id, s.now)
                k.lastChallengeAt = s.now
                leave(s, k, challengeOld = false)
                giveId(s, 40)
                Watch(s, k).apply {
                    drive(vt + 2.seconds)
                    if (challenges < 3) violations += "$challenges PATH_CHALLENGEs, not 3 (section 8.2.4: multiple PTOs)"
                }
            },
            // 6b: as 6, the active path's PTO grows while the first PATH_CHALLENGE waits (RTT samples on the path the client moved
            // to): the gap is the PTO when the challenge leaves, not the one at the validation's start
            Row("6b as 6, the PTO grows before the first challenge leaves", listOf(timeout)) { s ->
                val k = waitingK(s)
                s.probePath(k.id, s.now)
                k.lastChallengeAt = s.now
                val x = leave(s, k, challengeOld = false)
                giveId(s, 40)
                Watch(s, k).apply {
                    drive(100.milliseconds)
                    if (challenges > 0) violations += "setup: a PATH_CHALLENGE before the PTO grew"
                    val pto = s.pto()
                    x.rtt.onSample(400.milliseconds, Duration.ZERO, true, 25.milliseconds) // its first sample: a PTO of 1.225 s
                    if (s.pto() <= pto) violations += "setup: the PTO did not grow (${s.pto()}, was $pto)"
                    drive(vt * 2)
                    if (challenges < 3) violations += "$challenges PATH_CHALLENGEs, not 3"
                }
            },
            // 7 (rv-bound9 rvb9_noId): as 1, with no ID for k: nothing goes there, the validation fails for lack of an ID
            Row("7 left, no ID for k", listOf(noId)) { s ->
                val k = waitingK(s)
                s.probePath(k.id, s.now)
                leave(s, k, challengeOld = false)
                Watch(s, k).apply { drive(vt + 1.seconds) }
            },
            // 8: as 7, the ID comes while k's validation waits for it: the validation starts afresh with it
            Row("8 waiting for an ID, then NEW_CONNECTION_ID", listOf(timeout)) { s ->
                val k = waitingK(s)
                s.probePath(k.id, s.now)
                leave(s, k, challengeOld = false)
                Watch(s, k).apply {
                    drive(500.milliseconds)
                    giveId(s, 40)
                    drive(vt + 2.seconds)
                }
            },
            // 9: as 7, the client comes back to k while its validation waits: k sends with the current ID as the active path
            Row("9 waiting for an ID, then the switch back to k", null) { s ->
                val k = waitingK(s)
                s.probePath(k.id, s.now)
                leave(s, k, challengeOld = false)
                Watch(s, k).apply {
                    drive(500.milliseconds)
                    back(s, k)
                    drive(vt + 2.seconds)
                }
            },
            // 10 (rv-bound10 rvb10_keptLater): as 7, then the client's packets on k carry the same ID of ours as on the active
            // path (a NAT rebinding it did not choose): the current ID is usable there (section 9.5's MAY), the validation resumes
            Row("10 waiting for an ID, then the current ID becomes usable there", listOf(timeout)) { s ->
                val k = waitingK(s)
                s.probePath(k.id, s.now)
                leave(s, k, challengeOld = false)
                Watch(s, k).apply {
                    drive(500.milliseconds)
                    val linked = s.cids.currentPeer?.linkedDcidSeq ?: -1
                    val seq = if (linked >= 0) linked.toLong() else 0L
                    s.activeDcidSeq = seq
                    s.paths.active.lastRxDcidSeq = seq
                    s.rxDcidSeq = seq
                    s.rxDcidNewest = true
                    s.onPathPacket(k.socket, k.remote, 1_000_000L, nonProbing = false)
                    if (s.dcidChoiceFor(k) != DcidChoice.Kept) violations += "setup: k's choice is ${s.dcidChoiceFor(k)}"
                    drive(vt + 2.seconds)
                    if (challenges == 0) violations += "no PATH_CHALLENGE once the current ID is usable on k"
                }
            },
            // 10b: as 7, a spare reserved elsewhere is given back unused (returnUnusedPathPeer): the validation resumes with it
            Row("10b waiting for an ID, then a spare is given back", listOf(timeout)) { s ->
                val k = waitingK(s)
                s.probePath(k.id, s.now)
                leave(s, k, challengeOld = false)
                giveId(s, 40)
                val spare = s.cids.takePathPeer()!! // reserved elsewhere: none left for k
                Watch(s, k).apply {
                    drive(500.milliseconds)
                    if (!k.awaitingCid) violations += "setup: k does not wait for an ID"
                    s.cids.returnUnusedPathPeer(spare)
                    drive(vt + 2.seconds)
                    if (challenges == 0) violations += "no PATH_CHALLENGE once a spare is back"
                }
            },
            // 10c: as 10b, a PATH_RESPONSE owed from another of our addresses (a stray one) takes the spare given back in the same
            // poll: the wait goes on with its own deadline, it is not started over with a new period
            Row("10c waiting for an ID, a spare given back and taken by a stray PATH_RESPONSE", listOf(noId)) { s ->
                val k = waitingK(s)
                s.probePath(k.id, s.now)
                val x = leave(s, k, challengeOld = false)
                giveId(s, 40)
                val spare = s.cids.takePathPeer()!! // reserved elsewhere: none left for k
                Watch(s, k).apply {
                    drive(500.milliseconds)
                    if (!k.awaitingCid) violations += "setup: k does not wait for an ID"
                    for (seq in 0L..64L) s.cids.onRetireAcked(seq) // the client acknowledged our RETIRE_CONNECTION_IDs: room for one more
                    if (!s.cids.canRetireOneMore()) violations += "setup: no room to retire the stray response's ID"
                    x.amplification.validated = true // the client's datagrams there
                    s.paths.queueResponse(0x5a5aL, x, InetSocketAddress("10.0.9.9", 4433))
                    s.cids.returnUnusedPathPeer(spare)
                    drive(vt + 2.seconds)
                    if (s.paths.responses != 0) violations += "setup: the stray PATH_RESPONSE did not leave"
                }
            },
            // 11 (rv-bound10 rvb10_extend): a validation under way loses its ID (a Retire Prior To, no spare left); its wait for
            // one ends with the validation period it already had, not a new one
            Row("11 an ID lost in the middle of a validation", null) { s ->
                val a = s.paths.active
                val cc = s.config.congestionController()
                val k = s.paths.add(a.socket, InetSocketAddress("10.0.0.7", 40007), cc, s.config.newPathInitialRtt, evict = false)!!
                k.local = a.local
                k.amplification.validated = true
                s.startValidation(k)
                Watch(s, k).apply {
                    drive(1500.milliseconds)
                    if (challenges == 0) violations += "setup: no PATH_CHALLENGE before the ID went"
                    giveId(s, 60, retirePriorTo = 60)
                    drive(vt * 3)
                    if (outcomes.isEmpty()) violations += "the validation never ended"
                }
            },
            // 12: as 7, then the active path fails and the server reverts (section 9.3.2)
            Row("12 waiting for an ID, then the active path fails", null) { s ->
                val k = waitingK(s)
                s.probePath(k.id, s.now)
                val x = leave(s, k, challengeOld = false)
                Watch(s, k).apply {
                    drive(500.milliseconds)
                    s.onPathFailed(x)
                    drive(vt + 2.seconds)
                }
            },
            // 13: the probe of the waiting active path k gets no ID: only the probe gives up, k stays validated and active
            Row("13 waiting active path, the probe gives up", listOf(noId)) { s ->
                val k = waitingK(s)
                s.probePath(k.id, s.now)
                Watch(s, k).apply {
                    drive(vt + 1.seconds)
                    val active = k === s.paths.active
                    if (k.state != PathState.Validated || !active) violations += "k is ${k.state}, active $active"
                }
            },
            // 13b: as 13, the ID comes within the wait: the probe's validation starts with it
            Row("13b waiting active path, the ID comes", null) { s ->
                val k = waitingK(s)
                s.probePath(k.id, s.now)
                Watch(s, k).apply {
                    drive(1.seconds)
                    giveId(s, 40)
                    drive(vt + 2.seconds)
                    if (challenges == 0) violations += "no PATH_CHALLENGE once the ID came"
                }
            },
            // 14: a revert's re-validation (revalidateOnceSending) and a probe both wait on k; away and back: one validation
            Row("14 revalidateOnceSending and a probe, away and back", null) { s ->
                val k = waitingK(s, revalidating = true)
                s.probePath(k.id, s.now)
                leave(s, k, challengeOld = false)
                Watch(s, k).apply {
                    drive(200.milliseconds)
                    back(s, k)
                    drive(vt + 2.seconds)
                }
            },
            // P (rv-bound10 NIT 3): the application probes a path the client left while its section 9.3.3 validation is deferred:
            // the probe's validation keeps the deferral's gap, its first PATH_CHALLENGE no sooner than revalidateAt
            Row("P a probe while the 9.3.3 validation is deferred", listOf(timeout)) { s ->
                val k = waitingK(s)
                k.lastChallengeAt = s.now
                leave(s, k, challengeOld = true)
                giveId(s, 40)
                val due = k.revalidateAt
                Watch(s, k).apply {
                    if (due == TimeMark.NEVER) violations += "setup: the 9.3.3 validation is not deferred"
                    drive(100.milliseconds)
                    s.probePath(k.id, s.now)
                    drive(vt + 2.seconds)
                    if (challenges < 3) violations += "$challenges PATH_CHALLENGEs for the probe, not 3"
                }
            },
            // U: an undersized PATH_CHALLENGE (the address's budget below 1200 bytes) is answered: the full-size validation section
            // 8.2.1 requires starts at once, its challenge within a PTO of the answered one (the invariant's one exception)
            Row("U an undersized challenge is answered", listOf(timeout)) { s ->
                val k = newAddress(s, budget = 120)
                s.startValidation(k)
                Watch(s, k).apply {
                    drive(10.milliseconds)
                    if (challenges != 1) violations += "setup: $challenges challenges before the answer"
                    answerUndersized()
                    drive(vt + 2.seconds)
                    if (challenges < 2) violations += "no full-size PATH_CHALLENGE after the undersized one's answer"
                }
            },
            // Z1: a new client address that sent too little for any PATH_CHALLENGE (section 8.1): none ever leaves, the validation
            // fails at its start plus the validation timeout, and not for a challenge that timed out
            Row("Z1 the anti-amplification budget at zero throughout", listOf(PathFailureReason.AntiAmplificationLimit)) { s ->
                val k = newAddress(s, budget = 0)
                s.startValidation(k)
                Watch(s, k).apply {
                    drive(vt + 2.seconds)
                    if (challenges > 0) violations += "$challenges PATH_CHALLENGEs with no budget"
                }
            },
            // Z2: as Z1, the address sends more half-way through the period: the first PATH_CHALLENGE starts the period
            Row("Z2 the anti-amplification budget at zero when due, then more from the address", listOf(timeout)) { s ->
                val k = newAddress(s, budget = 0)
                s.startValidation(k)
                Watch(s, k).apply {
                    drive(1500.milliseconds)
                    k.amplification.onReceived(1200)
                    drive(vt + 2.seconds)
                    if (challenges < 3) violations += "$challenges PATH_CHALLENGEs once the budget came, not 3"
                }
            },
            // Z3: as Z2, the budget comes in a datagram after the backoff's last timer before VT (a path with a small PTO): the
            // held first challenge leaves with it
            Row("Z3 the anti-amplification budget late in the period", listOf(timeout)) { s ->
                val k = newAddress(s, budget = 0)
                s.startValidation(k)
                Watch(s, k).apply {
                    drive(2300.milliseconds)
                    s.receiver.countOnly(1200, k.remote, k.socket) // a datagram from the address
                    drive(vt + 2.seconds)
                    if (challenges < 3) violations += "$challenges PATH_CHALLENGEs once the budget came, not 3"
                }
            },
            // Z4 (rv-bound13 f5): as Z1 on a path with a tiny PTO (max_ack_delay 0, a 1 ms RTT): the first challenge the budget
            // holds wakes the repeat timer with its backoff, not every PTO for the whole validation timeout
            Row("Z4 a first challenge the budget holds, a tiny PTO", listOf(PathFailureReason.AntiAmplificationLimit)) { s ->
                s.loss.peerMaxAckDelay = Duration.ZERO
                val active = s.paths.active
                repeat(30) { active.rtt.onSample(1.milliseconds, Duration.ZERO, true, Duration.ZERO) }
                val k = newAddress(s, budget = 20)
                s.startValidation(k)
                Watch(s, k).apply {
                    var wakeups = 0
                    var next = k.nextChallengeAt
                    val end = s.now + vt + 1.seconds
                    while (s.now < end) {
                        drive(1.milliseconds, step = 1.milliseconds)
                        if (k.nextChallengeAt != next) {
                            wakeups++
                            next = k.nextChallengeAt
                        }
                    }
                    if (wakeups > maxHeldWakeups) violations += "$wakeups repeat timer firings for a first challenge the budget holds"
                }
            },
            // Z5 (rv-bound14 g1): as Z4, the path holding a challenge L of an earlier validation: late in the period the PTO grows so
            // that the gap from L ends 30 ms before the deadline, the backoff's next firing comes after it, and then a datagram
            // brings the budget inside that gap: the first challenge leaves when the gap ends, not never
            Row("Z5 the budget inside a section 8.2.1 gap grown late in the period", listOf(timeout)) { s ->
                s.loss.peerMaxAckDelay = Duration.ZERO
                val active = s.paths.active
                repeat(30) { active.rtt.onSample(1.milliseconds, Duration.ZERO, true, Duration.ZERO) }
                val k = newAddress(s, budget = 20)
                k.lastChallengeAt = s.now - 1.milliseconds
                val l = k.lastChallengeAt
                s.startValidation(k)
                val d = k.challengeDeadline
                Watch(s, k).apply {
                    drive(d - 100.milliseconds - s.now)
                    if (challenges != 0) violations += "setup: $challenges challenges before the budget"
                    if (k.nextChallengeAt <= d) k.nextChallengeAt = d + 50.milliseconds // the backoff's next firing past the deadline
                    s.loss.peerMaxAckDelay = (d - 30.milliseconds - l) - (s.pto() - s.loss.peerMaxAckDelay)
                    if (l + s.pto() != d - 30.milliseconds) violations += "setup: the gap ends ${l + s.pto() - d} from the deadline"
                    s.receiver.countOnly(1200, k.remote, k.socket) // a datagram from the address
                    drive(200.milliseconds, step = 1.milliseconds)
                    if (challenges == 0) violations += "no PATH_CHALLENGE once the budget came and the gap ended"
                    drive(s.validationTimeout() + 1.seconds)
                }
            },
            // Z6 (i15 f1): a download moves to a new client address, whose ACKs are all it sends (35 bytes each, so 105 may leave), and
            // the first PATH_CHALLENGE is lost. Stream data always waits and takes each budget as it comes, so every repeat falls due
            // with less than a datagram's budget left: it leaves before the data with the next ACK, not at a later repeat timer
            Row("Z6 a repeat the budget holds, stream data always waiting", listOf(timeout)) { s ->
                val k = newAddress(s, budget = 35)
                k.state = PathState.Unknown
                s.switchPath(k, PathChangeReason.PeerMigration, challengeOld = false)
                s.startValidation(k)
                repeat(30) { k.rtt.onSample(20.milliseconds, Duration.ZERO, true, Duration.ZERO) } // a PTO near 50 ms
                val id = s.openStream(false, StreamPriority.Default)
                s.writeStream(id, ByteArray(200_000), 0, 200_000, false)
                Watch(s, k).apply {
                    repeat(60) {
                        drive(10.milliseconds, step = 1.milliseconds)
                        s.receiver.countOnly(35, k.remote, k.socket)
                    }
                    if (datagrams <= 10) violations += "setup: $datagrams datagrams, the data does not use the budget"
                    if (challenges < 3) violations += "$challenges PATH_CHALLENGEs in 600 ms (PTO ${s.pto()}), not 3"
                    drive(vt + 2.seconds)
                }
            },
            // Z7 (i15 f1): as Z6 on a path that is not the active one, where nothing but path frames leaves: the repeat fell due with
            // no budget and leaves with the datagram that brings it, long before the repeat timer's next firing
            Row("Z7 a repeat the budget holds, a path not active", listOf(timeout)) { s ->
                val k = newAddress(s, budget = 22) // 66 bytes may leave: one PATH_CHALLENGE
                s.startValidation(k)
                Watch(s, k).apply {
                    drive(20.milliseconds)
                    while (k.challengeRetries < 4 && violations.isEmpty() && k.state == PathState.Validating) drive(10.milliseconds)
                    if (challenges != 1) violations += "setup: $challenges challenges before the budget"
                    if (k.nextChallengeAt - s.now < 50.milliseconds) violations += "setup: the repeat timer is due anyway"
                    s.receiver.countOnly(35, k.remote, k.socket)
                    drive(10.milliseconds)
                    if (challenges != 2) violations += "$challenges PATH_CHALLENGEs once the budget came, not 2"
                    drive(vt + 2.seconds)
                }
            },
            // Z8: as Z7, the PTO grows while the budget holds the repeat: the datagram that brings the budget comes less than the new
            // PTO after the challenge before, and the repeat waits for the rest of that gap (section 8.2.1)
            Row("Z8 a repeat the budget holds, the PTO grows meanwhile", listOf(timeout)) { s ->
                val k = newAddress(s, budget = 22) // 66 bytes may leave: one PATH_CHALLENGE
                s.startValidation(k)
                Watch(s, k).apply {
                    drive(20.milliseconds)
                    while (k.challengeRetries < 3 && violations.isEmpty() && k.state == PathState.Validating) drive(10.milliseconds)
                    val l = k.lastChallengeAt
                    val active = s.paths.active
                    active.rtt.onSample(2500.milliseconds, Duration.ZERO, true, 25.milliseconds)
                    s.receiver.countOnly(1200, k.remote, k.socket)
                    drive(10.milliseconds)
                    if (challenges != 1) violations += "$challenges PATH_CHALLENGEs inside the gap"
                    drive(l + s.pto() + 20.milliseconds - s.now)
                    if (challenges != 2) violations += "$challenges PATH_CHALLENGEs at the gap's end, not 2"
                    drive(s.validationTimeout() * 2)
                }
            },
            // 6c: the active path's PTO grows right after the first PATH_CHALLENGE left: the validation timeout follows it (section
            // 8.2.4: "three times the larger of the current PTO"), so three challenges still leave
            Row("6c the PTO grows after the first challenge", listOf(timeout)) { s ->
                val k = newAddress(s)
                s.startValidation(k)
                Watch(s, k).apply {
                    drive(20.milliseconds)
                    if (challenges != 1) violations += "setup: $challenges challenges before the PTO grew"
                    val active = s.paths.active
                    active.rtt.onSample(2500.milliseconds, Duration.ZERO, true, 25.milliseconds) // a PTO near 2.9 s
                    drive(vt * 4)
                    if (challenges < 3) violations += "$challenges PATH_CHALLENGEs, not 3"
                }
            },
            // 6d: the peer inflates the PTO just before every repeat timer (it acknowledges, in order, packets it withheld since the
            // first challenge): the repeats wait, but the validation still ends within 3 x the first challenge's VT (section 8.2.4:
            // "SHOULD abandon path validation based on a timer")
            Row("6d the PTO grows before every repeat timer", listOf(timeout)) { s ->
                val k = newAddress(s)
                s.startValidation(k)
                Watch(s, k).apply { inflatePtoBeforeTimers(lead = 1.seconds, step = 10.milliseconds) }
            },
            // 6e (rv-bound13 f7): as 6d in 50 ms steps, the peer keeping the connection alive
            Row("6e as 6d, 50 ms steps", listOf(timeout)) { s ->
                val k = newAddress(s)
                s.startValidation(k)
                Watch(s, k).apply { inflatePtoBeforeTimers(lead = 1.seconds, step = 50.milliseconds) }
            },
            // 6f (rv-bound13 f8): as 6e, each sample only 30 ms beyond the time since the first challenge
            Row("6f as 6e, a lead of 30 ms", listOf(timeout)) { s ->
                val k = newAddress(s)
                s.startValidation(k)
                Watch(s, k).apply { inflatePtoBeforeTimers(lead = 30.milliseconds, step = 50.milliseconds) }
            },
            // 6g: as 6e with the largest max_ack_delay a peer may send (16383 ms): a fresh path's PTO of 16.4 s, a VT of 52 s, and
            // the cap of 3 x that VT, about 156 s, still holds
            Row("6g as 6e, max_ack_delay 16383 ms", listOf(timeout)) { s ->
                s.loss.peerMaxAckDelay = 16383.milliseconds
                val k = newAddress(s)
                s.startValidation(k)
                Watch(s, k).apply {
                    val cap = inflatePtoBeforeTimers(lead = 1.seconds, step = 50.milliseconds, maxAckDelay = 16383.milliseconds)
                    if (cap < 150.seconds || cap > 160.seconds) violations += "setup: the cap is $cap, not about 156 s"
                }
            },
            // C1: the client probes a path within a PTO of the path's last challenge: the first PATH_CHALLENGE waits for L + PTO
            Row("C1 client: a probe within a PTO of the path's last challenge", listOf(timeout), client = true) { c ->
                val k = clientPath(c)
                k.state = PathState.Validated
                k.lastChallengeAt = c.now
                c.probePath(k.id, c.now)
                Watch(c, k).apply {
                    drive(vt + 2.seconds)
                    if (challenges < 3) violations += "$challenges PATH_CHALLENGEs, not 3 or more"
                }
            },
            // C2: the client probes with no spare ID of the server's: the validation waits for one (A), then a NEW_CONNECTION_ID
            Row("C2 client: a probe waiting for an ID, then NEW_CONNECTION_ID", listOf(timeout), client = true) { c ->
                leaveSpares(c, 0)
                val k = clientPath(c)
                c.probePath(k.id, c.now)
                Watch(c, k).apply {
                    if (!k.awaitingCid) violations += "setup: the probe does not wait for an ID"
                    drive(500.milliseconds)
                    giveId(c, 40)
                    drive(vt + 2.seconds)
                    if (challenges == 0) violations += "no PATH_CHALLENGE once the ID came"
                }
            },
            // C3: as C2, a spare the client reserved elsewhere is given back unused: the validation resumes with it
            Row("C3 client: a probe waiting for an ID, then a spare is given back", listOf(timeout), client = true) { c ->
                leaveSpares(c, 1)
                val spare = c.cids.takePathPeer()!! // reserved elsewhere: none left for k
                val k = clientPath(c)
                c.probePath(k.id, c.now)
                Watch(c, k).apply {
                    if (!k.awaitingCid) violations += "setup: the probe does not wait for an ID"
                    drive(500.milliseconds)
                    c.cids.returnUnusedPathPeer(spare)
                    drive(vt + 2.seconds)
                    if (challenges == 0) violations += "no PATH_CHALLENGE once a spare is back"
                }
            },
            // 16: k removed while its deferred validation and the probe's deadline are set: nothing more of k's
            Row("16 removed with revalidateAt and the probe's deadline set", emptyList()) { s ->
                val k = waitingK(s)
                s.probePath(k.id, s.now)
                k.lastChallengeAt = s.now
                leave(s, k, challengeOld = true)
                s.paths.remove(k)
                Watch(s, k).apply {
                    drive(vt + 1.seconds)
                    if (datagrams > 0) violations += "$datagrams datagram(s) to a removed path"
                }
            },
        )

    @Test fun everyOrderHoldsTheValidationInvariants() {
        val failures = ArrayList<String>()
        for (row in rows) {
            val p = EndpointPair()
            p.use { _ ->
                try {
                    val w = row.body(this, coreOf(p, row.client))
                    w.check(row.name)
                    if (row.expect != null) assertEquals(row.expect, w.outcomes.map { it.reason }, row.name)
                } catch (e: AssertionError) {
                    failures += e.message ?: row.name
                }
            }
        }
        if (failures.isNotEmpty()) throw AssertionError(failures.joinToString("\n"))
    }
}
