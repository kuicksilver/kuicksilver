// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.recovery

import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.wire.AckFrameView
import io.kuicksilver.quic.wire.QuicWireException
import io.kuicksilver.tls.TlsRole
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Duration.Companion.seconds

internal enum class CongestionKind { Acked, Lost }

/** A reusable notification for the congestion controller. */
internal class CongestionEvent {
    var kind: CongestionKind = CongestionKind.Acked
    var bytes: Int = 0
    var sentTime: TimeMark = TimeMark(0)
    var now: TimeMark = TimeMark(0)
    var persistentCongestion: Boolean = false

    /** The path the packets travelled on: each path has its own congestion controller (RFC 9000 section 9.4). */
    var pathId: Int = 0

    /** The controller that counted the packets (null for packets sent before the connection had paths). */
    var cc: io.kuicksilver.quic.CongestionController? = null
}

/** A PTO expired: send [packets] ack-eliciting probes in [space] (RFC 9002 section 6.2.4). */
internal class PtoProbe(
    val space: SpaceId,
    val packets: Int,
)

internal interface LossListener {
    /**
     * One ACK frame that raised the largest acknowledged packet, for one path it newly acknowledged packets on: whether the frame
     * carried ECN counts, whether the counts moved consistently with the last ones of the space ([countsValid]: no decrease, no ECT(1),
     * growth of at least the newly acknowledged marked packets of all paths), how many newly acknowledged packets of [pathId] were sent
     * marked, whether the CE count grew (reported once, to the path of the largest newly acknowledged packet), that packet's send time.
     */
    fun onEcnAck(
        space: SpaceId,
        countsPresent: Boolean,
        countsValid: Boolean,
        newlyAckedMarked: Int,
        ceGrew: Boolean,
        now: TimeMark,
        largestSentTime: TimeMark,
        pathId: Int,
    ) {}

    /** A new RTT sample of the active path (for HyStart++ and the like). */
    fun onRttSample(
        now: TimeMark,
        latest: kotlin.time.Duration,
        min: kotlin.time.Duration,
    ) {}

    fun onAcked(
        space: SpaceId,
        p: SentPacket,
    )

    /**
     * A packet newly acknowledged by the ACK frame being processed, reported before that frame's loss detection runs (TCP's order:
     * delivery state first), for the delivery-rate sampler; [onAcked] follows after the losses.
     */
    fun onDelivered(
        p: SentPacket,
        now: TimeMark,
    ) {}

    /**
     * A packet declared lost earlier was acknowledged after all (RFC 9002 section 6.1: the loss was spurious): [bytes] counted by
     * [cc] on [pathId]. Reported once per packet, during the ACK frame that acknowledged it, before its loss detection.
     */
    fun onSpuriousLoss(
        space: SpaceId,
        pn: Long,
        bytes: Int,
        cc: io.kuicksilver.quic.CongestionController?,
        pathId: Int,
        now: TimeMark,
        /** When the packet was declared lost. */
        declaredAt: TimeMark,
    ) {}

    /** A lost packet left the memory of spurious-loss detection unacknowledged (or its space was discarded): the loss stands. */
    fun onLossSettled(
        cc: io.kuicksilver.quic.CongestionController?,
        now: TimeMark,
        /** When the packet was declared lost. */
        declaredAt: TimeMark,
    ) {}

    fun onLost(
        space: SpaceId,
        p: SentPacket,
    )

    fun onCongestion(event: CongestionEvent)

    /**
     * The RTT estimator of path [pathId], null for a path that is gone: persistent congestion of a path's packets is judged by its
     * own RTT (RFC 9002 sections 7.6.1, 7.6.2), not by the active path's.
     */
    fun rttOf(pathId: Int): RttEstimator? = null

    /** An ACK frame is about to be processed: what the controllers have in flight now is their state "before the ACK". */
    fun onAckFrameStart() {}

    /** The loss timer fired ([LossDetection.onTimeout]): the losses it declares belong to no ACK frame. */
    fun onLossTimer() {}

    /** A space settled idle ([LossDetection.settleIdle]): room kept for a crowd of controllers or paths may go. */
    fun onIdle() {}

    /** Whether the listener keeps such room: an empty space then waits to settle idle ([onIdle]). */
    fun holdsIdleRoom(): Boolean = false

    /**
     * The ranges of an ACK frame of [space], after its newly acknowledged packets were delivered: for packets that left the sent
     * history without being remembered as lost (PMTU probes), whose acknowledgment after all still means something.
     */
    fun onAckRanges(
        space: SpaceId,
        ack: AckFrameView,
        now: TimeMark,
    ) {}

    /** One ACK frame newly acknowledged packets and every one of them was reported: per-ACK controllers (BBR) update their model now. */
    fun onAckProcessed(now: TimeMark) {}

    /**
     * [bytes] of one packet left flight without a congestion signal (its space or its 0-RTT keys were discarded): taken from [cc],
     * the controller that counted them, which after a migration or rebinding need not be the active path's.
     */
    fun onDiscarded(
        cc: io.kuicksilver.quic.CongestionController?,
        bytes: Int,
    )
}

/** The Initial and Handshake bits of [LossDetection]'s discarded spaces. */
private const val LONG_HEADER_SPACES = 3

/** The largest PTO backoff exponent (RFC 9002 section 6.2.1: PTO x 2^pto_count) before the doubling stops. */
private const val MAX_PTO_BACKOFF_SHIFT = 30

/** Room for this many packets in the acknowledged and lost lists stays when a space goes idle; more is given back. */
private const val LISTS_SHRINK_ABOVE = 16

/** Paths of one ACK frame [LossDetection.processEcn] tells apart by a scan; more go through a [GroupTable]. */
private const val ECN_PATHS_SCANNED = 4

// the room of ECN's paths and of a new loss grouping's groups, before their first use and after [LossDetection.settleIdle]: shared,
// never written (size 0)
private val NO_INTS = IntArray(0)
private val NO_LONGS = LongArray(0)
private val NO_BOOLEANS = BooleanArray(0)
private val NO_RTTS = arrayOfNulls<RttEstimator>(0)

/**
 * The grouping of one detection's lost packets (`LossDetection.detectLost`): the table of (path, controller) pairs and, per group, its
 * bytes, its newest send time, its estimator and its persistent congestion run; [persistentRtts] the estimators of the groups that
 * established persistent congestion. One object made by the first detection that loses packets, so an idle connection that never lost
 * any holds one reference for all of it; before, [NO_GROUPING].
 */
private class LossGrouping(
    val table: GroupTable = GroupTable(),
) {
    var bytes = NO_INTS
    var largest = NO_LONGS
    var est = NO_RTTS
    var runStart = NO_LONGS
    var prevPn = NO_LONGS
    var prevSent = NO_LONGS
    var persistent = NO_BOOLEANS
    var persistentRtts = NO_RTTS
}

/**
 * The grouping of a connection before its first detection that loses packets and after [LossDetection.settleIdle]: shared, never
 * written. Made with the first connection, so the class is loaded then and not in the steady state, at the trap of a compiled
 * `LossDetection.detectLost` (as [NO_GROUPS] loads `GroupTable`).
 */
private val NO_GROUPING = LossGrouping(NO_GROUPS)

/** Loss detection and the PTO timer (RFC 9002 sections 5–6, appendix A), over the three packet number spaces. */
internal class LossDetection(
    rtt: RttEstimator,
    private val config: QuicConfig,
    private val role: TlsRole,
    private val listener: LossListener,
) {
    /** The active path's estimator; the core swaps it on migration. */
    var rtt: RttEstimator = rtt

    /** Only acknowledgements of packets sent on this path produce RTT samples. */
    var activePath: Int = 0

    /**
     * And only of packets sent to its address since its estimator started over ([io.kuicksilver.quic.core.Path.rttEpoch]): RFC 9000
     * section 9.4, "Packets sent on the old path MUST NOT contribute to congestion control or RTT estimation for the new path".
     */
    var rttEpochFrom: Int = 0
    private val spaces = Array(3) { PacketNumberSpace(SpaceId.entries[it], ackRanges = config.limits.ackRanges) }
    private val event = CongestionEvent()
    private val lost = ArrayList<SentPacket>()

    /**
     * The lost packets of one detection grouped by path and controller ([detectLost]), each group's id its first packet's rank:
     * a peer that changes its address again and again leaves packets of any number of controllers in one detection, every one of
     * them hears of its losses, and the grouping stays linear in the lost packets. The table and the per-group arrays
     * ([LossGrouping]) are made at the first detection that loses packets and given back to nothing when a space settles idle
     * ([giveBackGroupRoom]); until then it is the shared [NO_GROUPING].
     */
    private var grouping = NO_GROUPING

    /** Slots the grouping of lost packets ([detectLost]) examined, for the complexity tests. */
    internal val lossGroupProbesForTest: Long get() = grouping.table.probesForTest

    /** [holdsGroupRoom], for the tests. */
    internal val groupRoomForTest: Boolean get() = holdsGroupRoom

    /** Whether the grouping of lost packets, ECN or the listener ([LossListener.holdsIdleRoom]) holds room an idle connection gives back ([settleIdle]). */
    private val holdsGroupRoom: Boolean
        get() = grouping !== NO_GROUPING || ecnPathIds !== NO_GROUPS || ecnPaths.size > ECN_PATHS_SCANNED || listener.holdsIdleRoom()

    private val acked = ArrayList<SentPacket>()

    /** The most packets [acked] or [lost] held since they were last shrunk (their arrays keep that room until [settleIdle]). */
    private var listsPeak = 0

    var handshakeConfirmed: Boolean = false

    /** Bit per [SpaceId] ordinal: the space was discarded ([discard]). */
    private var discardedSpaces = 0

    /** Client: the server has received a Handshake packet from us (our address is validated); server: always relevant through [handshakeConfirmed]. */
    var peerAddressValidated: Boolean = false
    var ptoCount: Int = 0
        private set

    /**
     * The active path became one with an RTT estimator of its own: the PTOs in a row without an answer were on the path left, so
     * the new one starts with its PTO not backed off (RFC 9002 section 6.2.1; appendix A.4: pto_count starts at 0). The timer still
     * runs from the last ack-eliciting packet: one unanswered for longer than the new PTO is probed at once, on the new path.
     */
    fun resetPtoBackoff() {
        ptoCount = 0
    }

    var bytesInFlight: Long = 0
        private set
    var peerAckDelayExponent: Int = 3
    var peerMaxAckDelay: Duration = 25.milliseconds

    /**
     * Where a client's PTO without ack-eliciting packets in flight counts from (RFC 9002 section 6.2.2.1): the last ack-eliciting
     * Initial or Handshake packet that was sent or acknowledged, the last PTO, or the last keys discarded. Appendix A.8 counts it
     * from the moment the timer is set, which appendix A.5 does for every packet in flight. A client's Initial packets that only
     * acknowledge are among those, for their padding (RFC 9000 section 14.1), so a peer that sends PINGs more often than a PTO
     * would put the timer off for as long as it likes, where the client "MUST set the PTO timer".
     */
    private var antiDeadlockBase: TimeMark = TimeMark(0)

    fun space(id: SpaceId): PacketNumberSpace = spaces[id.ordinal]

    fun storedPackets(id: SpaceId): Int = space(id).sent.size

    /** Sent packets examined by [onAck] (the walk and the compaction), for the complexity tests. */
    internal var visitedForTest = 0

    fun onPacketSent(
        space: SpaceId,
        p: SentPacket,
        now: TimeMark,
    ) {
        val sp = this.space(space)
        if (p.pn > sp.largestSent) sp.largestSent = p.pn
        if (!p.ackEliciting && !p.inFlight) {
            sp.release(p)
            return
        }
        sp.sent.add(p)
        sp.emptySince = TimeMark.NEVER
        if (p.inFlight) bytesInFlight += p.size
        if (p.ackEliciting) {
            sp.lastAckElicitingTime = now
            sp.ackElicitingInFlight++
            if (space != SpaceId.Application) antiDeadlockBase = now
        }
        if (p.frames.isPathFrame) (pathFrames ?: PathFramePackets().also { pathFrames = it }).add(p.cc)
    }

    /** The stored packets with a PATH_CHALLENGE or PATH_RESPONSE; null while there are none. */
    private var pathFrames: PathFramePackets? = null

    /** How many packets with a PATH_CHALLENGE or PATH_RESPONSE that [cc] counted are neither acknowledged nor lost yet. */
    fun pathFramePackets(cc: io.kuicksilver.quic.CongestionController): Int = pathFrames?.count(cc) ?: 0

    /** The same over all controllers. */
    val pathFramePackets: Int get() = pathFrames?.total ?: 0

    /** [p] left [sp]'s sent history, whatever took it out: the counts of what is outstanding follow. */
    private fun uncount(
        sp: PacketNumberSpace,
        p: SentPacket,
    ) {
        if (p.ackEliciting) sp.ackElicitingInFlight--
        if (!p.frames.isPathFrame) return
        val f = pathFrames ?: return
        f.remove(p.cc)
        if (f.isEmpty) pathFrames = null
    }

    /**
     * True while [onAck] or [onTimeout] runs: their listener calls may remove a path, whose controller is then retired, but its
     * packets are abandoned ([abandon]) only once the walk over the sent lists is over (`ConnectionCore.settleRetired`).
     */
    var busy: Boolean = false
        private set

    fun onAck(
        space: SpaceId,
        ack: AckFrameView,
        now: TimeMark,
        /** When the packet carrying the ACK arrived: earlier than [now] for one that waited for its keys (RFC 9002 section 5.3). */
        arrivedAt: TimeMark = now,
    ) {
        busy = true
        try {
            onAckFrame(space, ack, now, arrivedAt)
        } finally {
            busy = false
        }
    }

    /**
     * Our ack-eliciting packets the peer acknowledged, each counted once: what the PINGs of a peer that only receives are measured by
     * (`core.PingAllowance`).
     */
    var elicitingAcked = 0L
        private set

    private fun onAckFrame(
        space: SpaceId,
        ack: AckFrameView,
        now: TimeMark,
        arrivedAt: TimeMark,
    ) {
        val sp = this.space(space)
        if (ack.largest >
            sp.largestSent
        ) {
            throw QuicWireException(
                TransportError.PROTOCOL_VIOLATION,
                0x02,
                "ACK for a packet never sent: largest ${ack.largest} > sent ${sp.largestSent} in $space " +
                    "($role, active path $activePath, ${sp.sent.size} in flight, next pn ${sp.nextPn}, " +
                    "largest acked ${sp.largestAcked}, ${ack.rangeCount} ranges, first [${ack.smallest(
                        0,
                    )}..${ack.largest(0)}])",
            )
        }
        if (sp.lastSkipped >=
            0
        ) {
            for (i in 0 until ack.rangeCount) {
                if (sp.lastSkipped in
                    ack.smallest(i)..ack.largest(i)
                ) {
                    throw QuicWireException(TransportError.PROTOCOL_VIOLATION, 0x02, "ACK for a skipped packet number")
                }
            }
        }
        listener.onAckFrameStart()
        val prevLargestAcked = sp.largestAcked
        if (ack.largest > sp.largestAcked) sp.largestAcked = ack.largest
        acked.clear()
        // RFC 9002 appendix A.7 without a pass over everything in flight (RFC 9000 section 21.9): ranges come in descending order,
        // each is found by binary search and walked downwards, so the first match is the largest newly acknowledged packet
        val sent = sp.sent
        for (r in 0 until ack.rangeCount) {
            val smallest = ack.smallest(r)
            if (sent.isEmpty() || ack.largest(r) < sent.pnAt(sent.start)) break // this and every later range lie below the oldest packet
            var i = sent.lowerBound(ack.largest(r) + 1) - 1
            val lo = sent.lowerBound(smallest)
            while (i >= lo) {
                visitedForTest++
                val p = sent.at(i)
                if (p != null) {
                    acked += p
                    sent.removeAt(i)
                }
                i--
            }
            // every acknowledged number counts, also of packets loss detection never stored (ACK-only ones): RFC 9002 section 7.6.2
            // asks that "none of the packets sent between the send times of these two packets are acknowledged", any packet
            sp.recordAcked(smallest, ack.largest(r))
        }
        for (k in acked.indices) listener.onDelivered(acked[k], now)
        settleLost(sp, now)
        if (sp.lostCount > 0) findSpurious(sp, space, ack, now)
        listener.onAckRanges(space, ack, now)
        if (acked.isEmpty()) return
        visitedForTest += sent.trim()
        pruneAcked(sp)
        val largestNewlyAcked = acked[0] // the walk goes downwards: the first match is the largest
        if (largestNewlyAcked.pn == ack.largest && largestNewlyAcked.ackEliciting && largestNewlyAcked.pathId == activePath &&
            largestNewlyAcked.addressEpoch >= rttEpochFrom
        ) {
            val maxMicros = Long.MAX_VALUE / 1000 shr peerAckDelayExponent
            val ackDelay =
                (
                    (
                        if (ack.ackDelay >
                            maxMicros
                        ) {
                            maxMicros
                        } else {
                            ack.ackDelay
                        }
                    ) shl peerAckDelayExponent
                ).let { micros ->
                    if (micros >
                        Long.MAX_VALUE / 1000
                    ) {
                        Duration.INFINITE
                    } else {
                        (micros * 1000).nanoseconds
                    }
                } // saturate: a peer-chosen value must not wrap
            // "an endpoint SHOULD subtract such local delays from its RTT sample" (section 5.3): a packet held for its keys is
            // sampled at its arrival, unless it claims a packet sent after that (only a guessing peer can): then at [now] as before
            val sampleAt = if (arrivedAt >= largestNewlyAcked.timeSent) arrivedAt else now
            rtt.onSample(sampleAt - largestNewlyAcked.timeSent, ackDelay, handshakeConfirmed, peerMaxAckDelay)
            if (rtt.persistentCongestionFrom == TimeMark.NEVER) rtt.persistentCongestionFrom = now
            listener.onRttSample(now, rtt.latest, rtt.min)
        }
        // RFC 9000 section 13.4.2.1: only an ACK that raises the largest acknowledged packet carries counts newer than the last ones
        if (ack.largest > prevLargestAcked) processEcn(sp, space, ack, now, largestNewlyAcked)
        detectLost(sp, now)
        keepAckedTimes(sp) // after this space's losses: the times serve the other spaces' checks
        for (k in acked.indices) {
            val p = acked[k]
            if (p.inFlight) bytesInFlight -= p.size
            if (p.ackEliciting && space != SpaceId.Application) antiDeadlockBase = now
            if (p.ackEliciting) elicitingAcked++
            uncount(sp, p)
            listener.onAcked(space, p)
            if (p.inFlight) {
                event.kind = CongestionKind.Acked
                event.bytes = p.size
                event.sentTime = p.timeSent
                event.now = now
                event.persistentCongestion =
                    false
                event.pathId = p.pathId
                event.cc = p.cc
                listener.onCongestion(event)
            }
            sp.release(p)
        }
        if (acked.size > listsPeak) listsPeak = acked.size
        acked.clear() // the records are the pool's again: no reference stays here
        listener.onAckProcessed(now)
        if (peerCompletedAddressValidation()) ptoCount = 0
        markIfEmpty(sp, now)
    }

    /** [sp] has nothing left in flight and a burst's records or room to give back: [settleDeadline] counts from [now]. */
    private fun markIfEmpty(
        sp: PacketNumberSpace,
        now: TimeMark,
    ) {
        if (!sp.sent.isEmpty() || sp.emptySince != TimeMark.NEVER) return
        if (sp.hasIdleExcess || listsPeak > LISTS_SHRINK_ABOVE || holdsGroupRoom) sp.emptySince = now
    }

    /**
     * When the first space that went empty with something to give back has stayed empty for an idle period ([idlePeriod]),
     * [TimeMark.NEVER] when no space waits. Recomputed from the RTT estimate at each call.
     */
    fun settleDeadline(): TimeMark {
        var t = TimeMark.NEVER
        for (i in spaces.indices) {
            val since = spaces[i].emptySince
            if (since != TimeMark.NEVER && since < t) t = since
        }
        return if (t == TimeMark.NEVER) t else t + idlePeriod()
    }

    /**
     * The room of the loss grouping and of ECN's paths goes back to nothing, and the listener lets go of its own
     * ([LossListener.onIdle]): an idle connection holds none. Only a crowd's room makes an empty space wait for this
     * ([holdsGroupRoom]); the few slots of ECN's scan go whenever a space settles.
     */
    private fun giveBackGroupRoom() {
        grouping = NO_GROUPING
        ecnPathIds = NO_GROUPS
        ecnPaths = NO_INTS
        ecnMarkedPerPath = NO_INTS
        listener.onIdle()
    }

    /**
     * Each space empty for an idle period gives back half its spare records ([PacketNumberSpace.giveBackIdle]) and waits another
     * period for the next half; once it has nothing more to give, the acknowledged and lost lists' room goes too. An idle
     * connection so comes down to the same records whatever it once had in flight.
     */
    fun settleIdle(now: TimeMark) {
        val period = idlePeriod()
        var done = false
        for (i in spaces.indices) {
            val sp = spaces[i]
            if (sp.emptySince == TimeMark.NEVER || sp.emptySince + period > now) continue
            if (!sp.sent.isEmpty()) {
                sp.emptySince = TimeMark.NEVER
                continue
            }
            if (sp.giveBackIdle()) {
                sp.emptySince = TimeMark.NEVER
                done = true
            } else {
                sp.emptySince = now
            }
        }
        if (done) giveBackGroupRoom()
        if (done && listsPeak > LISTS_SHRINK_ABOVE) {
            acked.trimToSize()
            lost.trimToSize()
            listsPeak = 0
        }
    }

    /** The most packets [acked] or [lost] held since their room was last given back, for the tests. */
    internal val listsPeakForTest: Int get() = listsPeak

    /**
     * How long a space stays empty before it counts as idle: three PTO periods of the Application space without backoff
     * (what RFC 9000 section 10.1 asks an idle timeout to exceed), and at least 1 s, the floor of TCP's retransmission timeout
     * (RFC 6298 section 2.4) after which an idle TCP sender restarts its window (RFC 5681 section 4.1). Requests to a server
     * a second or less apart reuse their records; a space halves its spare records once per period beyond that.
     */
    private fun idlePeriod(): Duration {
        val p = ptoPeriod(SpaceId.Application) * 3
        return if (p > 1.seconds) p else 1.seconds
    }

    /**
     * Before the handshake is confirmed several spaces carry packets: the send times of [sp]'s newly acknowledged ones are kept
     * for persistent congestion across spaces ([crossSpaceAckBetween]). A space's times go with the space ([discard]: RFC 9002
     * section 7.6.2 lets a sender without state for a space judge the others without it), the Application space's once the
     * Initial and Handshake spaces are both gone, as they are once the handshake is confirmed.
     */
    private fun keepAckedTimes(sp: PacketNumberSpace) {
        if (handshakeConfirmed || discardedSpaces and LONG_HEADER_SPACES == LONG_HEADER_SPACES) return
        for (k in acked.indices) sp.recordAckedTime(acked[k].timeSent)
    }

    /**
     * A packet of a space other than [sp] sent strictly between [a] and [b] was acknowledged (RFC 9002 section 7.6.2), by an ACK
     * frame processed before this one: an ACK in a later packet of the same datagram is not known yet (appendix A.7 order).
     */
    private fun crossSpaceAckBetween(
        sp: PacketNumberSpace,
        a: TimeMark,
        b: TimeMark,
    ): Boolean {
        for (i in spaces.indices) {
            val other = spaces[i]
            if (other !== sp && other.anyAckedSentBetween(a, b)) return true
        }
        return false
    }

    /** Lost packets of [sp] remembered longer than the persistent congestion period are settled: their loss stands. */
    private fun settleLost(
        sp: PacketNumberSpace,
        now: TimeMark,
    ) {
        if (sp.lostCount == 0) return
        val keepFrom = (now - persistentCongestionDuration()).nanos
        while (sp.lostCount > 0 && sp.lostAt[sp.lostHead] < keepFrom) dropOldestLost(sp, now)
    }

    private fun dropOldestLost(
        sp: PacketNumberSpace,
        now: TimeMark,
    ) {
        val h = sp.lostHead
        val cc = sp.lostCc[h]
        val live = sp.lostSize[h] > 0
        sp.lostCc[h] = null
        sp.lostHead = (h + 1) % LOST_KEEP
        sp.lostCount--
        if (live) listener.onLossSettled(cc, now, TimeMark(sp.lostAt[h]))
    }

    private fun rememberLost(
        sp: PacketNumberSpace,
        p: SentPacket,
        now: TimeMark,
    ) {
        if (sp.lostCount == LOST_KEEP) dropOldestLost(sp, now)
        val i = (sp.lostHead + sp.lostCount) % LOST_KEEP
        sp.lostPn[i] = p.pn
        sp.lostSize[i] = p.size
        sp.lostAt[i] = now.nanos
        sp.lostPath[i] = p.pathId
        sp.lostCc[i] = p.cc
        sp.lostCount++
    }

    /**
     * Lost packets the ACK frame acknowledges: the ring ascends, the ranges descend, so one merge walk from the newest lost packet
     * costs at most the ring plus the ranges.
     */
    private fun findSpurious(
        sp: PacketNumberSpace,
        space: SpaceId,
        ack: AckFrameView,
        now: TimeMark,
    ) {
        var r = 0
        var k = sp.lostCount - 1
        while (k >= 0 && r < ack.rangeCount) {
            val i = (sp.lostHead + k) % LOST_KEEP
            val pn = sp.lostPn[i]
            if (pn > ack.largest(r)) {
                k--
                continue
            } // above this range, so above every later (smaller) one: not acknowledged
            if (pn < ack.smallest(r)) {
                r++
                continue
            } // below this range: try the next (smaller) one
            if (sp.lostSize[i] > 0) {
                val bytes = sp.lostSize[i]
                sp.lostSize[i] = 0
                listener.onSpuriousLoss(space, pn, bytes, sp.lostCc[i], sp.lostPath[i], now, TimeMark(sp.lostAt[i]))
            }
            k--
        }
    }

    /**
     * The paths of the acknowledged packets of one ACK frame ([processEcn]) and their marked packets: the first
     * [ECN_PATHS_SCANNED] found by a scan, more (any number may appear) through a table made then ([NO_GROUPS] before), ids in
     * the order found.
     */
    private var ecnPaths = NO_INTS
    private var ecnMarkedPerPath = NO_INTS
    private var ecnPathIds = NO_GROUPS

    /** The room of [ecnPaths], for the tests. */
    internal val ecnRoomForTest: Int get() = ecnPaths.size

    /** Slots the table of [processEcn] probed (the scan before it takes at most [ECN_PATHS_SCANNED] steps), for the complexity tests. */
    internal val ecnTableProbesForTest: Long get() = ecnPathIds.probesForTest

    /**
     * The ECN part of an ACK that raised the largest acknowledged packet (RFC 9000 section 13.4.2): the counts are compared with the
     * last ones of the space (kept in [PacketNumberSpace.peerEcn]) and must not decrease, must not show ECT(1) and must grow by at
     * least the newly acknowledged marked packets; every path with newly acknowledged packets then learns the verdict with its own
     * marked count, and CE growth is reported once, to the path of the largest newly acknowledged packet (as quic-go's ecn.go
     * validates per path from the connection-wide counts).
     */
    private fun processEcn(
        sp: PacketNumberSpace,
        space: SpaceId,
        ack: AckFrameView,
        now: TimeMark,
        largest: SentPacket,
    ) {
        var paths = 0
        var totalMarked = 0
        var table = NO_GROUPS // the scan until a crowd of paths
        for (k in acked.indices) {
            val p = acked[k]
            val i = ecnPathIndex(p.pathId, paths, table)
            if (i == paths) {
                if (i == ecnPaths.size) {
                    val n = maxOf(ECN_PATHS_SCANNED, i * 2)
                    ecnPaths = ecnPaths.copyOf(n)
                    ecnMarkedPerPath = ecnMarkedPerPath.copyOf(n)
                }
                ecnPaths[i] = p.pathId
                ecnMarkedPerPath[i] = 0
                paths++
                if (paths == ECN_PATHS_SCANNED + 1) {
                    // a crowd of paths: a table from now on, holding the scanned ones under their indices
                    if (ecnPathIds === NO_GROUPS) ecnPathIds = GroupTable()
                    val t = ecnPathIds
                    t.clear()
                    for (j in 0 until paths) t.idOf(ecnPaths[j], null)
                    table = t
                }
            }
            if (p.ecnMarked) {
                ecnMarkedPerPath[i]++
                totalMarked++
            }
        }
        val counts = ack.ecn
        var valid = false
        var ceGrew = false
        if (counts != null) {
            val ect0 = counts[0] - (if (sp.peerEcnSeen) sp.peerEcn[0] else 0L)
            val ect1 = counts[1] - (if (sp.peerEcnSeen) sp.peerEcn[1] else 0L)
            val ce = counts[2] - (if (sp.peerEcnSeen) sp.peerEcn[2] else 0L)
            valid = ect0 >= 0 && ect1 == 0L && ce >= 0 && ect0 + ect1 + ce >= totalMarked
            ceGrew = ce > 0
            sp.peerEcn[0] = counts[0]
            sp.peerEcn[1] = counts[1]
            sp.peerEcn[2] = counts[2]
            sp.peerEcnSeen = true
        }
        for (i in 0 until paths) {
            val pid = ecnPaths[i]
            if (ecnMarkedPerPath[i] == 0 && pid != largest.pathId) continue // nothing of this path to validate
            listener.onEcnAck(
                space,
                counts != null,
                valid,
                ecnMarkedPerPath[i],
                ceGrew && pid == largest.pathId,
                now,
                largest.timeSent,
                pid,
            )
        }
    }

    /** The index of [pid] among the [paths] of [processEcn]'s frame so far, or [paths] for a new one ([table] once there are many, [NO_GROUPS] before). */
    private fun ecnPathIndex(
        pid: Int,
        paths: Int,
        table: GroupTable,
    ): Int {
        if (table !== NO_GROUPS) return table.idOf(pid, null)
        for (j in 0 until paths) if (ecnPaths[j] == pid) return j
        return paths
    }

    /** The time threshold of RFC 9002 section 6.1.2: 9/8 of the larger of the smoothed and the latest RTT, at least 1 ms. */
    internal fun lossDelay(): Duration {
        val d =
            if (rtt.smoothed >
                rtt.latest
            ) {
                rtt.smoothed
            } else {
                rtt.latest
            }
        ; val delay = (d.inWholeNanoseconds * 9 / 8).nanoseconds
        return if (delay <
            1.milliseconds
        ) {
            1.milliseconds
        } else {
            delay
        }
    }

    private fun detectLost(
        sp: PacketNumberSpace,
        now: TimeMark,
    ) {
        sp.lossTime = TimeMark.NEVER
        val delay = lossDelay()
        val lostSendTime = now - delay
        lost.clear()
        // only packets below the largest acknowledged can be lost, and every one more than 3 below it is (packet threshold): the walk
        // costs the packets it declares lost plus at most 3 survivors and the tombstones between them
        val sent = sp.sent
        val end = sent.lowerBound(sp.largestAcked + 1)
        for (i in sent.start until end) {
            val p = sent.at(i) ?: continue
            if (p.timeSent <= lostSendTime || sp.largestAcked >= p.pn + 3) {
                lost += p
                sent.removeAt(i)
            } else {
                val t = p.timeSent + delay
                if (t < sp.lossTime) sp.lossTime = t
            }
        }
        if (lost.isEmpty()) return
        sent.trim()
        var lostBytes = 0
        settleLost(sp, now)
        for (k in lost.indices) {
            val p = lost[k]
            if (p.inFlight) {
                bytesInFlight -= p.size
                if (p.pmtuProbe) {
                    listener.onDiscarded(p.cc, p.size) // RFC 9000 section 14.4: out of flight, no congestion signal
                } else {
                    rememberLost(sp, p, now)
                    lostBytes += p.size
                }
            }
            uncount(sp, p)
            listener.onLost(sp.id, p)
        }
        var persistentPaths = 0
        var rtts = NO_RTTS // the grouping's persistentRtts, once this detection grouped its losses
        // one loss event per path the lost packets travelled on: a migration must not charge the new path for the old one's losses
        // (RFC 9000 section 9.4), grouped by the controller that counted the packets (a rebinding moves a controller between
        // paths), the path id riding along for ECN and diagnostics; one pass gives each packet its group and follows each group's
        // persistent congestion run, then the groups report in the order of their first packets
        if (lostBytes > 0) {
            if (grouping === NO_GROUPING) grouping = LossGrouping()
            val gr = grouping
            val lossGroups = gr.table
            lossGroups.clear() // also of a detection a throwing listener left halfway
            for (k in lost.indices) {
                val p = lost[k]
                if (!p.inFlight || p.pmtuProbe) continue
                val g = lossGroups.idOf(p.pathId, p.cc)
                if (lossGroups.lastWasNew) startGroup(gr, g, p.pathId)
                gr.bytes[g] += p.size
                if (p.timeSent.nanos > gr.largest[g]) gr.largest[g] = p.timeSent.nanos
                val est = gr.est[g]
                if (est != null && !gr.persistent[g] && p.ackEliciting) persistentStep(sp, gr, g, est, p)
            }
            for (g in 0 until lossGroups.size) {
                val persistent = gr.persistent[g]
                if (persistent) {
                    if (persistentPaths == gr.persistentRtts.size) {
                        gr.persistentRtts = gr.persistentRtts.copyOf(maxOf(4, persistentPaths * 2))
                    }
                    gr.persistentRtts[persistentPaths++] = gr.est[g]
                    rtts = gr.persistentRtts
                }
                event.kind = CongestionKind.Lost
                event.bytes = gr.bytes[g]
                event.sentTime = TimeMark(gr.largest[g])
                event.now = now
                event.persistentCongestion =
                    persistent
                event.pathId = lossGroups.key(g)
                event.cc = lossGroups.obj(g) as io.kuicksilver.quic.CongestionController?
                listener.onCongestion(event)
            }
            for (g in 0 until lossGroups.size) gr.est[g] = null
            lossGroups.clear()
        }
        for (k in lost.indices) sp.release(lost[k])
        if (lost.size > listsPeak) listsPeak = lost.size
        lost.clear()
        for (i in 0 until persistentPaths) {
            // RFC 9002 section 5.2: min_rtt restarts from the newest sample, and (as ngtcp2) a new persistent congestion period
            // needs packets sent after it, so a lasting RTT increase is not declared persistent congestion again and again
            val est = rtts[i]!!
            rtts[i] = null
            est.onPersistentCongestion()
            est.persistentCongestionFrom = now
        }
    }

    /** Group [g] of [detectLost] starts with a packet of path [pid]: its estimator, if it can judge persistent congestion. */
    private fun startGroup(
        gr: LossGrouping,
        g: Int,
        pid: Int,
    ) {
        if (g == gr.bytes.size) {
            val n = maxOf(4, g * 2)
            gr.bytes = gr.bytes.copyOf(n)
            gr.largest = gr.largest.copyOf(n)
            gr.est = gr.est.copyOf(n)
            gr.runStart = gr.runStart.copyOf(n)
            gr.prevPn = gr.prevPn.copyOf(n)
            gr.prevSent = gr.prevSent.copyOf(n)
            gr.persistent = gr.persistent.copyOf(n)
        }
        gr.bytes[g] = 0
        gr.largest[g] = Long.MIN_VALUE
        gr.runStart[g] = TimeMark.NEVER.nanos
        gr.prevPn[g] = -1L
        gr.prevSent[g] = TimeMark.NEVER.nanos
        gr.persistent[g] = false
        val est = if (pid == activePath) rtt else listener.rttOf(pid)
        gr.est[g] = if (est != null && est.hasSample && est.persistentCongestionFrom != TimeMark.NEVER) est else null
    }

    /**
     * RFC 9002 section 7.6.2 for the lost packets of one group (one path, one controller), [p] its next ack-eliciting one in packet
     * number order: two ack-eliciting packets declared lost, "across all packet number spaces, none of the packets sent between
     * the send times of these two packets are acknowledged" (this space by the acknowledged packet numbers, ACK-only packets
     * included; a number never sent, such as a skipped one, is only acknowledged by a peer that guesses, RFC 9000 section 21.4;
     * other spaces by the send times [keepAckedTimes] keeps of their stored packets, as A.9 judges the lost packets of one
     * detection), more than the persistent congestion duration of that path's RTT estimate [est] apart, and both sent after its
     * first RTT sample ("The persistent congestion period SHOULD NOT start until there is at least one RTT sample"; ngtcp2
     * filters by first_rtt_sample_ts the same way).
     */
    private fun persistentStep(
        sp: PacketNumberSpace,
        gr: LossGrouping,
        g: Int,
        est: RttEstimator,
        p: SentPacket,
    ) {
        if (p.timeSent < est.persistentCongestionFrom) return
        val prevSent = TimeMark(gr.prevSent[g])
        // "across all packet number spaces, none of the packets sent between the send times of these two packets are
        // acknowledged": this space by packet number, the others by send time
        if (gr.runStart[g] == TimeMark.NEVER.nanos ||
            sp.anyAckedBetween(gr.prevPn[g], p.pn) ||
            crossSpaceAckBetween(sp, prevSent, p.timeSent)
        ) {
            gr.runStart[g] = p.timeSent.nanos
        }
        gr.prevPn[g] = p.pn
        gr.prevSent[g] = p.timeSent.nanos
        if (p.timeSent - TimeMark(gr.runStart[g]) > persistentCongestionDuration(est)) gr.persistent[g] = true
    }

    /** The acknowledged ranges below the oldest packet still held can never separate two lost packets. */
    private fun pruneAcked(sp: PacketNumberSpace) {
        val sent = sp.sent
        if (sent.isEmpty()) sp.clearAcked() else sp.pruneAckedBelow(sent.pnAt(sent.start))
    }

    private fun peerCompletedAddressValidation(): Boolean = role == TlsRole.Server || peerAddressValidated || handshakeConfirmed

    private fun pto(space: SpaceId): Duration {
        val d = ptoPeriod(space)
        // the backoff stops doubling at 2^30 (12 days of PTO at 1 ms): 1 shl 31 is negative and 1 shl 32 is 1 again, so 31
        // unanswered PTOs (possible with both idle timeouts disabled) used to make the timer fire at once, and 32 reset it
        return d * (1 shl minOf(ptoCount, MAX_PTO_BACKOFF_SHIFT))
    }

    /** The PTO period of [space] without backoff (RFC 9002 section 6.2.1). */
    private fun ptoPeriod(space: SpaceId): Duration {
        val v4 = rtt.rttVar * 4
        var d = rtt.smoothed + (if (v4 > 1.milliseconds) v4 else 1.milliseconds)
        if (space == SpaceId.Application && handshakeConfirmed) d += peerMaxAckDelay
        return d
    }

    /** The persistent congestion period (RFC 9002 section 7.6.1) of [est] (the active path's by default): (sRTT + max(4 rttvar, granularity) + max_ack_delay) × 3. */
    fun persistentCongestionDuration(est: RttEstimator = rtt): Duration {
        val v4 =
            est.rttVar * 4
        return (est.smoothed + (if (v4 > 1.milliseconds) v4 else 1.milliseconds) + peerMaxAckDelay) * 3
    }

    /** The space the last [earliestLossTime] / [ptoTimeAndSpace] result refers to (fields instead of a Pair: no allocation per timer query). */
    private var timerSpace = SpaceId.Initial

    private fun earliestLossTime(): TimeMark {
        var best = TimeMark.NEVER
        for (i in spaces.indices) {
            val sp = spaces[i]
            if (sp.lossTime <
                best
            ) {
                best = sp.lossTime
                timerSpace = sp.id
            }
        }
        return best
    }

    /** Server: true while the anti-amplification limit leaves nothing to send; no PTO is armed then (RFC 9002 section 6.2.2.1). */
    var amplificationBlocked: (() -> Boolean)? = null

    private fun ptoTimeAndSpace(): TimeMark {
        if (amplificationBlocked?.invoke() == true) return TimeMark.NEVER
        // Application packets arm no PTO before the handshake is confirmed (section 6.2.1), so 0-RTT or 1-RTT packets in flight
        // must not stand in for the Initial and Handshake ones: a client whose only ack-eliciting packets are 0-RTT, whose 1-RTT
        // acknowledgements it cannot read yet, would arm no timer at all (appendix A.8 counts every space; section 6.2.2.1 rules)
        var anyElicitingInFlight = false
        for (i in spaces.indices) {
            val sp = spaces[i]
            if (sp.ackElicitingInFlight > 0 && (sp.id != SpaceId.Application || handshakeConfirmed)) anyElicitingInFlight = true
        }
        if (!anyElicitingInFlight) { // padding-only packets count as in flight but elicit nothing
            if (peerCompletedAddressValidation()) return TimeMark.NEVER
            // client before the server validated its address: arm a PTO anyway so a lost flight is repaired (anti-deadlock, section 6.2.2.1)
            val space = if (handshakeKeysAvailable) SpaceId.Handshake else SpaceId.Initial
            timerSpace = space
            return antiDeadlockBase + pto(space)
        }
        var best = TimeMark.NEVER
        for (i in spaces.indices) {
            val sp = spaces[i]
            if (sp.ackElicitingInFlight <= 0) continue
            // RFC 9002 section 6.2.1: no 1-RTT PTO before the handshake is confirmed
            if (sp.id == SpaceId.Application && !handshakeConfirmed) continue
            if (sp.lastAckElicitingTime == TimeMark.NEVER) continue
            val t = sp.lastAckElicitingTime + pto(sp.id)
            if (t < best) {
                best = t
                timerSpace = sp.id
            }
        }
        return best
    }

    /**
     * The [n] oldest unacknowledged packets of [space] whose frames a PTO probe can send again ([SentFrames.probeContent]) and that
     * no earlier probe took; each is marked [SentPacket.probed]. A probe's own copy is a newer packet that a later PTO takes, so
     * successive probes cycle through everything outstanding instead of repeating the oldest packets: when those hold only a PING
     * or NEW_CONNECTION_ID frames and every acknowledgement is lost, the data behind them would otherwise never be resent.
     */
    fun takeForProbe(
        space: SpaceId,
        n: Int,
        out: MutableList<SentPacket>,
    ) {
        val sp = this.space(space)
        for (p in sp.sent) {
            if (out.size >=
                n
            ) {
                break
            }
            if (p.ackEliciting && !p.probed && p.frames.probeContent()) {
                p.probed = true
                out += p
            }
        }
    }

    /** Set by the core once Handshake keys exist (anti-deadlock probes then go to the Handshake space). */
    var handshakeKeysAvailable: Boolean = false

    /** The next time [onTimeout] must run, or [TimeMark.NEVER] when no timer is armed. */
    fun timeout(): TimeMark {
        val loss = earliestLossTime()
        return if (loss != TimeMark.NEVER) loss else ptoTimeAndSpace()
    }

    /** Runs the expired timer: lost packets are reported through the listener; a PTO returns the probe to send. */
    fun onTimeout(now: TimeMark): PtoProbe? {
        busy = true
        try {
            return onTimer(now)
        } finally {
            busy = false
        }
    }

    private fun onTimer(now: TimeMark): PtoProbe? {
        val loss = earliestLossTime()
        if (loss <= now) {
            val sp = space(timerSpace)
            listener.onLossTimer()
            detectLost(sp, now)
            markIfEmpty(sp, now)
            return null
        }
        if (ptoTimeAndSpace() == TimeMark.NEVER) return null
        ptoCount++
        antiDeadlockBase = now
        return PtoProbe(timerSpace, if (bytesInFlight > 0) 2 else 1)
    }

    /** Drops the keys' space (RFC 9002 section 6.4): its packets leave the in-flight accounting and timers. */

    /**
     * Removes the 0-RTT packets of the Application space (rejected 0-RTT, a Retry or a Version Negotiation restart): out of
     * flight without a congestion signal (RFC 9002 section 6.4), [each] sees them first to queue their frames again.
     */
    fun discardZeroRtt(
        now: TimeMark,
        each: (SentPacket) -> Unit,
    ) {
        val sp = space(SpaceId.Application)
        for (i in sp.sent.start until sp.sent.end) {
            val p = sp.sent.at(i) ?: continue
            if (!p.zeroRtt) continue
            each(p)
            if (p.inFlight) {
                bytesInFlight -= p.size
                listener.onDiscarded(p.cc, p.size)
            }
            uncount(sp, p)
            sp.sent.removeAt(i)
            sp.release(p)
        }
        sp.sent.trim()
        markIfEmpty(sp, now)
    }

    /**
     * Abandons the packets [cc] counted, in every space: a retired controller past `QuicLimits.retiredControllers` (RFC 9002
     * section 6.4's model: out of flight without a congestion signal). [each] sees each first to queue its frames again; an in-flight
     * one is taken off [bytesInFlight] and off [cc] alone ([LossListener.onDiscarded]). No loss is reported or remembered, no RTT
     * sample or persistent-congestion run: nothing of a live path changes. Never while [busy]. Returns how many went.
     */
    fun abandon(
        cc: io.kuicksilver.quic.CongestionController,
        now: TimeMark,
        each: (SpaceId, SentPacket) -> Unit,
    ): Int {
        check(!busy) { "abandon inside a walk over the sent lists" }
        var n = 0
        for (s in spaces.indices) {
            val sp = spaces[s]
            if (sp.sent.isEmpty()) continue
            val id = SpaceId.entries[s]
            for (i in sp.sent.start until sp.sent.end) {
                val p = sp.sent.at(i) ?: continue
                if (p.cc !== cc) continue
                each(id, p)
                if (p.inFlight) {
                    bytesInFlight -= p.size
                    listener.onDiscarded(cc, p.size)
                }
                uncount(sp, p)
                sp.sent.removeAt(i)
                sp.release(p)
                n++
            }
            sp.sent.trim()
            markIfEmpty(sp, now)
        }
        return n
    }

    /** No lost-packet record refers to [cc] any more: a released or abandoned controller is not kept alive by the ring. */
    fun forget(cc: io.kuicksilver.quic.CongestionController) {
        for (s in spaces.indices) {
            val lost = spaces[s].lostCc
            for (i in lost.indices) if (lost[i] === cc) lost[i] = null
        }
    }

    /** No packet is stored in any space. */
    fun storesNothing(): Boolean {
        for (s in spaces.indices) if (!spaces[s].sent.isEmpty()) return false
        return true
    }

    /** Every controller a stored packet or a lost-packet record refers to (the fuzz harness's bound on them). */
    internal fun controllersForTest(): List<io.kuicksilver.quic.CongestionController> {
        val out = ArrayList<io.kuicksilver.quic.CongestionController>()

        fun add(c: io.kuicksilver.quic.CongestionController) {
            if (out.none { it === c }) out += c
        }
        for (sp in spaces) {
            for (i in sp.sent.start until sp.sent.end) {
                sp.sent
                    .at(i)
                    ?.cc
                    ?.let { add(it) }
            }
            for (c in sp.lostCc) if (c != null) add(c)
        }
        return out
    }

    fun discard(
        space: SpaceId,
        now: TimeMark = TimeMark(0),
    ) {
        val sp = this.space(space)
        while (sp.lostCount > 0) dropOldestLost(sp, now)
        for (p in sp.sent) {
            if (p.inFlight) {
                bytesInFlight -= p.size
                listener.onDiscarded(p.cc, p.size)
            }
            uncount(sp, p)
            sp.release(p)
        }
        sp.sent.clear()
        sp.giveBackAll() // nothing is sent in it again (RFC 9001 section 4.9)
        sp.emptySince = TimeMark.NEVER
        sp.clearAcked()
        sp.lossTime = TimeMark.NEVER
        sp.lastAckElicitingTime = TimeMark.NEVER
        sp.ackElicitingInFlight = 0
        ptoCount = 0
        // section 6.2.2: "the PTO and loss detection timers MUST be reset, because discarding keys indicates forward progress"
        if (now > antiDeadlockBase) antiDeadlockBase = now
        discardedSpaces = discardedSpaces or (1 shl space.ordinal)
        sp.forgetAckedTimes()
        val app = spaces[SpaceId.Application.ordinal]
        if (discardedSpaces and LONG_HEADER_SPACES == LONG_HEADER_SPACES) app.forgetAckedTimes()
        // the room this space's losses made (the grouping's) waits for an empty Application space to settle, as it would have
        // for this one
        if (discardedSpaces and (1 shl SpaceId.Application.ordinal) == 0) markIfEmpty(app, now)
    }
}
