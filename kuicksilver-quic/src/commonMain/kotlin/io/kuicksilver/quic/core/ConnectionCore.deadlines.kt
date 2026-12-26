// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.quic.core

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.EcnState
import io.kuicksilver.quic.PathFailureReason
import io.kuicksilver.quic.PathState
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.TimeoutKind
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.core.checkPmtuBlackHoles
import io.kuicksilver.quic.core.discardZeroRttKeys
import io.kuicksilver.quic.core.dropHandshakeCandidate
import io.kuicksilver.quic.core.ecnPathFailed
import io.kuicksilver.quic.core.extendForCurrentPto
import io.kuicksilver.quic.core.fail
import io.kuicksilver.quic.core.idleDeadline
import io.kuicksilver.quic.core.keepAliveDeadline
import io.kuicksilver.quic.core.largePacketUnanswered
import io.kuicksilver.quic.core.markClosed
import io.kuicksilver.quic.core.nextChallengeDelay
import io.kuicksilver.quic.core.onBlockedRepeatTimer
import io.kuicksilver.quic.core.onPathFailed
import io.kuicksilver.quic.core.onRevalidateDue
import io.kuicksilver.quic.core.probeOtherHandshakeSpace
import io.kuicksilver.quic.core.pto
import io.kuicksilver.quic.core.requeueForProbe
import io.kuicksilver.quic.core.revertHandshakeMove
import io.kuicksilver.quic.core.setMtu
import io.kuicksilver.quic.core.settleHandshakeValidated
import io.kuicksilver.quic.core.silentClose
import io.kuicksilver.quic.core.validationTimeout
import io.kuicksilver.quic.recovery.SpaceId
import io.kuicksilver.tls.TlsRole

// The bodies of ConnectionCore.nextTimeoutOrNever and ConnectionCore.onTimeout: every timer of a connection (RFC 9000 sections 10 and 8.2, RFC 9002 section 6).

/** [ConnectionCore.nextTimeoutOrNever]: the earliest deadline of any timer, [TimeMark.NEVER] when none is armed. */
internal fun ConnectionCore.earliestDeadline(): TimeMark {
    var t: TimeMark = TimeMark.NEVER
    eachDeadline { _, d -> if (d < t) t = d }
    return t
}

/**
 * Names the timer [ConnectionCore.nextTimeoutOrNever] reports (the first of the earliest ones) with its deadline: what a
 * harness prints when a deadline cannot be served.
 */
internal fun ConnectionCore.earliestDeadlineName(): String {
    var t: TimeMark = TimeMark.NEVER
    var name = "none"
    eachDeadline { n, d ->
        if (d < t) {
            t = d
            name = n
        }
    }
    return name
}

/**
 * Every timer of the connection with its deadline ([TimeMark.NEVER]: not armed), the one list both functions above read.
 * A deadline is reported only while [ConnectionCore.onTimeout] or the [ConnectionCore.poll] after it can serve it (the
 * ACK and keep-alive entries): every deadline reported is one a timer serves.
 */
private inline fun ConnectionCore.eachDeadline(visit: (name: String, deadline: TimeMark) -> Unit) {
    if (state == ConnectionState.Closed) return
    if (state == ConnectionState.Closing || state == ConnectionState.Draining) {
        visit("close", timers.closeDeadline ?: TimeMark.NEVER)
        return
    }
    if (testStuckDeadline) visit("test hook", TimeMark(0))
    visit("loss", loss.timeout())
    for (i in 0 until 3) {
        if (spaceDiscarded[i]) continue
        visit("ack", loss.space(SpaceId.entries[i]).ack.timerDeadline(config.maxAckDelay))
    }
    visit("pacer", builder.pacerWakeup)
    if (state == ConnectionState.Handshaking || trustCommitAwaited) timers.handshakeDeadline?.let { visit("handshake", it) }
    handshakeFallback?.let { visit("handshake fallback", it.deadline) }
    visit("idle", idleDeadline())
    visit("keep-alive", keepAliveDeadline())
    visit("blocked repeat", timers.blockedRepeatAt)
    visit("lifetime", lifetimeDeadline)
    keyPhase?.let { visit("key discard", it.discardAt) }
    visit("key update retry", keyUpdateRetryAt)
    visit("0-RTT key discard", zeroRttReadDiscardAt)
    for (i in 0 until paths.all.size) {
        val p = paths.all[i]
        if (p.state == PathState.Validating) {
            visit("path validation", p.challengeDeadline)
            visit("path challenge", p.nextChallengeAt)
        }
        visit("path revalidation", p.revalidateAt)
        visit("probe waiting for a peer ID", p.probeWaitsUntil)
        p.pmtud?.let { m -> visit("pmtud", m.timeout()) }
    }
    visit("retired connection ID", cids.nextRetiredExpiry())
    visit("loss settle", loss.settleDeadline())
}

/**
 * After a [ConnectionCore.poll] that put [sent] datagrams out at [now]: an ACK that was due and did not leave although
 * nothing else did is [io.kuicksilver.quic.recovery.AckTracker.unserved] (the frame found no room, the anti-amplification
 * budget is spent, the path waits for a connection ID of the peer, the key is exhausted). RFC 9000 section 13.2.1 still has
 * it sent: every later poll tries again, and the next packet of its space carries it.
 */
internal fun ConnectionCore.noteUnservedAcks(
    sent: Int,
    now: TimeMark,
) {
    for (i in 0 until 3) {
        if (spaceDiscarded[i]) continue
        val a = loss.space(SpaceId.entries[i]).ack
        a.unserved = sent == 0 && a.ackDeadline(config.maxAckDelay) <= now
    }
}

/** [ConnectionCore.onTimeout]: runs every timer due at [now]. */
internal fun ConnectionCore.runDueTimers(now: TimeMark) {
    if (state == ConnectionState.Closed) return
    this.now = now
    if (state == ConnectionState.Closing ||
        state == ConnectionState.Draining
    ) {
        timers.closeDeadline?.let {
            if (it <= now) {
                timers.closedLateBy = now - it // how late the timer ran: a held-up loop (GC, a starved host), no longer period
                markClosed()
            }
        }
        return
    }
    if (state ==
        ConnectionState.Handshaking
    ) {
        timers.handshakeDeadline?.let {
            if (it <=
                now
            ) {
                silentClose(handshakeTimeout())
                return
            }
        }
    }
    if (trustCommitAwaited && timers.handshakeDeadline?.let { it <= now } == true) {
        closeInternal(handshakeTimeout(), now) // the server has our Finished and serves the connection: it is told
        return
    }
    if (idleDeadline() <=
        now
    ) {
        silentClose(
            QuicException.ConnectionLost.Timeout(TimeoutKind.Idle, timers.effectiveIdle(config.maxIdleTimeout, peerIdleMs, pto())),
        )
        return
    }
    if (lifetimeDeadline <= now) {
        fail(TransportError.NO_ERROR, 0, "connection lifetime reached", null)
        return
    }
    // before the path loop: an unvalidated handshake-time move is undone, not given another validation period nor failed (it may
    // outlive the handshake when a raced copy carried the client's Finished)
    handshakeFallback?.let { if (it.deadline <= now) revertHandshakeMove(it) }
    cids.expireRetired(now)
    loss.settleIdle(now)
    if (zeroRttReadDiscardAt <= now) discardZeroRttKeys()
    for (i in 0 until paths.all.size) {
        val p = paths.all[i]
        p.pmtud?.onTimeout(now)
    }
    for (i in paths.all.size - 1 downTo 0) paths.all.getOrNull(i)?.let { if (it.revalidateAt <= now) onRevalidateDue(it) }
    for (i in 0 until paths.all.size) paths.all[i].let { if (it.probeWaitsUntil <= now) onProbeWaitOver(it) }
    var pi = paths.all.size - 1
    while (pi >=
        0
    ) {
        val p = paths.all.getOrNull(pi)
        pi--
        if (p == null ||
            p.state != PathState.Validating
        ) {
            continue
        }
        if (p.challengeDeadline <=
            now
        ) {
            if (p.handshakeCandidate) {
                dropHandshakeCandidate() // the other address of a handshake-time rebind did not answer: only it goes, unreported
            } else if (p.awaitingCid) {
                onPathFailed(p, PathFailureReason.NoSpareConnectionId)
            } else if (p === paths.active && p.handshakeValidated &&
                handshakeCandidate?.let { it.state == PathState.Validating && it.challengeDeadline > now } == true
            ) {
                // the other address of a handshake-time rebind may still answer its own challenge: the one the client was reached
                // at settles only once that validation ended unanswered
                p.challengeDeadline = handshakeCandidate!!.challengeDeadline
            } else if (p === paths.active &&
                p.handshakeValidated
            ) {
                settleHandshakeValidated(p)
            } else if (p === paths.active && handshakeFallback?.let { it.path === p && !it.isAddress(p.remote) } == true &&
                !p.amplification.validated
            ) {
                // the address a handshake-time move took the path to failed its validation (it may have started before the move's
                // own deadline: a validation travels with its address between the active path and the candidate): the move is
                // undone as at that deadline (RFC 9000 section 9.3.2)
                revertHandshakeMove(handshakeFallback!!)
            } else if (p === paths.active &&
                state == ConnectionState.Handshaking
            ) {
                // every handshake-time move that leaves the active path validating keeps a HandshakeFallback whose deadline undoes it
                // (revertHandshakeMove); an address restored with a validation still under way restarts it here, so that a deadline
                // never stays in the past
                p.challengePending = true
                p.challengeDeadline = now + validationTimeout()
                p.nextChallengeAt = now + nextChallengeDelay(p)
            } else if (p.sentChallengeCount == 0 && !holdsPathFrames(p)) {
                // no PATH_CHALLENGE left in the whole period (section 8.1 held every one): no challenge timed out
                onPathFailed(p, PathFailureReason.AntiAmplificationLimit)
            } else {
                onPathFailed(p)
            }
        } else if (p.nextChallengeAt <=
            now
        ) {
            val last = p.lastChallengeAt
            val pto = pto()
            if (last != TimeMark.NEVER && now - last < pto) {
                extendForCurrentPto(p) // the repeat waits for the larger PTO, and so does the timeout (section 8.2.4)
                // section 8.2.1 with the PTO the connection has now, the one an Initial would wait: the timer was set with an
                // earlier, smaller one (the active path changed, or its RTT grew), so the challenge waits for the rest of the gap
                p.nextChallengeAt = last + pto
            } else {
                p.challengePending = true
                p.nextChallengeAt = now + nextChallengeDelay(p)
            }
        }
    } // RFC 9000 section 8.2.4
    // QuicEndpointConfig.maxConnectionLifetime: a transport close with NO_ERROR
    if (state == ConnectionState.Closed || state == ConnectionState.Closing || state == ConnectionState.Draining) return
    if (keepAliveDeadline() <= now) timers.keepAlivePending = true
    onBlockedRepeatTimer(now)
    if (loss.timeout() <=
        now
    ) {
        val probe = loss.onTimeout(now)
        checkPmtuBlackHoles()
        if (probe !=
            null
        ) {
            probePending[probe.space.ordinal] = probe.packets
            requeueForProbe(probe.space, probe.packets)
            if (probe.space != SpaceId.Application && handshakeMirror) handshakeMirrorDue = true
            probeOtherHandshakeSpace(probe.space)
            if (probe.space ==
                SpaceId.Application
            ) {
                path.let { p ->
                    if (p.ecn.state ==
                        EcnState.Unknown
                    ) {
                        p.ecn.onPto()
                        ecnPathFailed(p)
                    }
                }
            }
            // in every space: a configured start above 1200 (initialUdpPayloadSize) sends the handshake at that size, and a path that
            // cannot carry it acknowledges nothing, so the handshake would never finish (RFC 9000 section 14.1 lets Initial datagrams
            // exceed 1200 bytes only "if the sender believes that the network path and peer both support the size"). While the
            // path has acknowledged nothing at all (no RTT sample) the start is wholly unconfirmed and one PTO is enough: with
            // both ends misconfigured each side's fallback waits for the other's, and two PTOs each (about 3 s) outran the 10 s
            // handshake timeout; a late acknowledgment of the large datagram restores the size
            path.let { p ->
                p.pmtud?.let { m ->
                    if (loss.ptoCount >= (if (p.rtt.hasSample) 2 else 1) &&
                        m.current > 1200 &&
                        largePacketUnanswered(p)
                    ) {
                        m.onBlackHole(now)
                        setMtu(p, m.current) // 1200
                    }
                }
            }
        }
        // RFC 9000 appendix A.4: a 1-RTT PTO with all ten test packets outstanding means the marked packets vanish; two PTOs above the base
        // MTU with nothing acknowledged are a PMTU black hole (RFC 8899 section 4.3)
    }
    if (builder.pacerWakeup <= now) builder.pacerWakeup = TimeMark.NEVER
    keyPhase?.onTimeout(now)
    if (now >= keyUpdateRetryAt) keyUpdateRetryAt = TimeMark.NEVER // a wake-up for a caller retrying initiateKeyUpdate, nothing more
}

/**
 * The handshake [QuicException.ConnectionLost.Timeout] of this connection, its message naming the peer and what came back
 * from it: a client that received no datagram at all is on a path where UDP is likely blocked, or reached a port without a
 * QUIC server; one that did saw the handshake stall.
 */
internal fun ConnectionCore.handshakeTimeout(): QuicException.ConnectionLost.Timeout {
    val peer = runCatching { remoteAddress.toString() }.getOrNull()
    val detail =
        when {
            role == TlsRole.Server -> {
                "with $peer, the handshake stalled ($packetsReceived packets received)"
            }

            trustCommitAwaited -> {
                "to $peer, the handshake completed and ConnectionEvent.TrustCommitRequested was not answered: the server's key is not stored"
            }

            bytesReceived == 0L -> {
                "to $peer, no packet came back from the server (UDP blocked on this network, or no QUIC server on that port)"
            }

            else -> {
                "to $peer, the server answered, then the handshake stalled ($packetsReceived packets received)"
            }
        }
    return QuicException.ConnectionLost.Timeout(TimeoutKind.Handshake, config.handshakeTimeout, detail)
}
