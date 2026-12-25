// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.forAllSeeded
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * [Pmtud]'s state machine on its own (RFC 8899 sections 4.6, 5.1, 5.2 and 5.3; RFC 9000 section 14): the binary search between the
 * 1200-byte base and the upper bound in 20-byte steps (first probe of a 1200..1500 range: 1340), PROBE_TIMER and MAX_PROBES, validated
 * Packet Too Big hints, EMSGSIZE, black-hole detection and its undo. The connection-level behaviour is in [PmtudTest].
 */
class PmtudSearchTest {
    private val t0 = TimeMark(1_000_000_000L)

    private fun at(d: Duration) = t0 + d

    /** A search over 1200..[upper] whose first probe (1340 for 1500) was acknowledged: the size in use is that probe's. */
    private fun raised(upper: Int = 1500): Pmtud {
        val m = Pmtud(upperBound = upper)
        val s = m.nextProbeSize(t0)
        m.onProbeSent(1, s)
        m.onProbeAcked(s, 1, t0)
        assertEquals(s, m.current)
        return m
    }

    /**
     * RFC 8899 section 5.2: the search ends when "a validated PTB is received that corresponds to the last successfully probed size
     * (PL_PTB_SIZE = PLPMTU)". A Packet Too Big reporting the base while the base is in use ends it; one below the base is ignored
     * (section 4.6.2: a PL_PTB_SIZE below the minimum is not used).
     */
    @Test fun negative_packetTooBigAtTheBaseEndsTheSearch() {
        val m = Pmtud(upperBound = 1500)
        m.onPtb(1199, t0)
        assertFalse(m.searchDone, "below the base: ignored")
        m.onPtb(1200, t0)
        assertTrue(m.searchDone, "PL_PTB_SIZE = PLPMTU")
        assertEquals(0, m.nextProbeSize(t0))
        assertEquals(t0 + 600.seconds, m.timeout(), "the next search is due after the raise timer")
        m.onTimeout(t0 + 600.seconds)
        assertEquals(1340, m.nextProbeSize(t0 + 600.seconds), "the new search starts over the whole range")
        m.onProbeSent(1, 1340)
        m.onProbeAcked(1340, 1, t0 + 600.seconds)
        assertFalse(m.searchDone, "its first probe is an ordinary one, not a final probe")
    }

    /**
     * RFC 8899 section 4.6.2: a validated PTB above the PLPMTU and below the probed size settles the probe in flight at once (it is
     * "too large"); one that reports the probe's own size says that size passes and leaves the probe in flight.
     */
    @Test fun negative_packetTooBigSettlesOnlyALargerProbe() {
        val m = Pmtud(upperBound = 1500)
        assertEquals(1340, m.nextProbeSize(t0))
        m.onProbeSent(1, 1340)
        m.onPtb(1340, t0)
        assertEquals(1340, m.probeInFlightForTest, "the probe's own size: still in flight")
        assertEquals(0, m.nextProbeSize(t0))
        val above = raised()
        above.onPtb(1350, t0)
        assertFalse(above.searchDone, "1340..1350 is left: one final probe of 1350")
        assertEquals(1350, above.nextProbeSize(t0))
        m.onPtb(1300, t0)
        assertEquals(0, m.probeInFlightForTest, "larger than the reported size: settled")
        assertEquals(1240, m.nextProbeSize(t0), "the search goes on below the reported size")
        assertEquals(1200, m.current, "a hint above the size in use never raises it")
        val capped = Pmtud(upperBound = 1500)
        capped.nextProbeSize(t0)
        capped.onProbeSent(1, 1340)
        capped.onPtb(1340, t0)
        capped.onProbeAcked(1340, 1, t0)
        assertTrue(capped.searchDone, "the probe of the size the PTB reported passed: nothing above it to search")
        assertEquals(t0 + 600.seconds, capped.timeout())
    }

    /**
     * RFC 8899 section 4.6.2, "BASE_PLPMTU <= PL_PTB_SIZE < PLPMTU": "The PLPMTU SHOULD be set to BASE_PLPMTU", provisionally (RFC
     * 9000 section 14.2.1: "Any reduction in the QUIC maximum packet size in response to ICMP messages MAY be provisional until QUIC's
     * loss detection algorithm determines that the quoted packet has actually been lost"). A probe of the old size goes first: its
     * acknowledgment restores the old size and suspends PTB processing (section 8); its failure lets the drop stand, and the search
     * starts at the reported size ("can be used to initialize a search algorithm"). A late acknowledgment of that probe still
     * disproves the PTB.
     */
    @Test fun negative_packetTooBigBelowTheSizeInUseDropsToTheBaseProvisionally() {
        val ok = raised()
        assertTrue(ok.onPtb(1305, t0))
        assertEquals(1200, ok.current, "dropped to the base at once")
        assertEquals(1340, ok.confirmingForTest, "the size the PTB disputes")
        assertEquals(1340, ok.nextProbeSize(t0), "a probe of the old size goes first")
        ok.onProbeSent(2, 1340)
        ok.onProbeAcked(1340, 2, t0)
        assertEquals(1340, ok.current, "it got through: the PTB was wrong")
        assertEquals(0, ok.confirmingForTest)
        assertTrue(ok.ptbSuspendedForTest)
        assertFalse(ok.onPtb(1300, t0), "PTB processing is suspended for a while")
        assertEquals(1340, ok.current)
        assertEquals(1420, ok.nextProbeSize(t0), "the search goes on above, with ordinary probes")
        ok.onProbeSent(3, 1420)
        ok.onProbeAcked(1420, 3, t0)
        assertEquals(1420, ok.current)

        val lost = raised()
        assertTrue(lost.onPtb(1305, t0))
        assertEquals(1340, lost.nextProbeSize(t0))
        lost.onProbeSent(2, 1340)
        val t = lost.timeout()
        lost.onTimeout(t)
        assertEquals(1200, lost.current, "the probe failed: the drop stands")
        assertEquals(0, lost.confirmingForTest)
        assertEquals(1300, lost.nextProbeSize(t), "the search starts at the reported size, on the step grid")
        lost.onProbeSent(3, 1300)
        lost.onProbeAcked(1300, 3, t)
        assertEquals(1300, lost.current)
        lost.onProbeAcked(1340, 2, t)
        assertEquals(1340, lost.current, "a late acknowledgment of the old size still disproves the PTB")
        assertTrue(lost.ptbSuspendedForTest)
    }

    /** An EMSGSIZE about the probe in flight settles that size at once (as MAX_PROBES losses); about any other size it is ignored. */
    @Test fun negative_emsgsizeSettlesOnlyTheProbeInFlight() {
        val m = Pmtud(upperBound = 1500)
        m.onEmsgsize(1340, t0)
        assertEquals(1340, m.nextProbeSize(t0), "no probe in flight yet: nothing to settle")
        m.onEmsgsize(1300, t0)
        assertEquals(1340, m.probeInFlightForTest, "another size: ignored")
        m.onEmsgsize(1340, t0)
        assertEquals(0, m.probeInFlightForTest)
        assertEquals(1260, m.nextProbeSize(t0), "the range ends below the refused size")
        val narrow = Pmtud(upperBound = 1220)
        assertEquals(1220, narrow.nextProbeSize(t0))
        narrow.onEmsgsize(1220, t0)
        assertEquals(1219, narrow.nextProbeSize(t0), "never the refused size again")
        assertEquals(1200, m.current)
        val deferred = Pmtud(upperBound = 1500)
        assertEquals(1340, deferred.nextProbeSize(t0))
        deferred.deferProbe()
        deferred.onEmsgsize(1340, t0)
        assertEquals(1340, deferred.nextProbeSize(t0), "a deferred probe is not in flight: nothing it says about the size")
        val top = Pmtud(upperBound = 1215)
        assertEquals(1215, top.nextProbeSize(t0))
        top.onEmsgsize(1215, t0)
        assertTrue(top.searchDone, "the final probe refused: the search is done")
        assertEquals(0, top.nextProbeSize(t0))
    }

    /** RFC 9000 section 14.3: the peer's max_udp_payload_size lowers the range; a larger one changes nothing. */
    @Test fun negative_peerMaxUdpPayloadSizeOnlyLowersTheRange() {
        val m = Pmtud(upperBound = 1500)
        m.limitUpperBound(1600)
        assertEquals(1500, m.upperBound)
        m.limitUpperBound(1300)
        assertEquals(1300, m.upperBound)
        assertEquals(1240, m.nextProbeSize(t0))
    }

    /**
     * RFC 8899 section 5.1.1: PROBE_TIMER "MUST NOT be smaller than 1 second"; it runs for 16 s or 3 x PTO when that is longer. A
     * probe loss detection declares lost fails then, never sooner than 1 s after it was sent; a loss of another packet changes nothing.
     */
    @Test fun negative_probeTimerAndItsFloor() {
        val m = Pmtud(upperBound = 1500)
        m.nextProbeSize(t0, pto = 10.seconds)
        assertEquals(t0 + 30.seconds, m.timeout(), "3 x PTO")
        m.onProbeSent(5, 1340)
        m.onProbeDeclaredLost(6, at(100.milliseconds))
        assertEquals(t0 + 30.seconds, m.timeout(), "another packet")
        m.onProbeDeclaredLost(5, at(100.milliseconds))
        assertEquals(t0 + 1.seconds, m.timeout(), "declared lost early: fails at the 1 s floor")
        val late = Pmtud(upperBound = 1500)
        late.nextProbeSize(t0, pto = 1.seconds)
        assertEquals(t0 + 16.seconds, late.timeout())
        late.onProbeSent(5, 1340)
        late.onProbeDeclaredLost(5, at(5.seconds))
        assertEquals(t0 + 5.seconds, late.timeout(), "declared lost after the floor: fails then")
        late.onTimeout(at(4.seconds)) // not yet
        assertEquals(1340, late.probeInFlightForTest)
    }

    /**
     * RFC 8899 section 5.2: a probe not acknowledged within PROBE_TIMER increments PROBE_COUNT and is sent again; at MAX_PROBES (3)
     * the size is given up and the search goes on below it. A deferred probe (window full) is asked for again at the same size.
     */
    @Test fun negative_maxProbesLostEndsThatSize() {
        val m = Pmtud(upperBound = 1500)
        var t = t0
        for (i in 1..2) {
            assertEquals(1340, m.nextProbeSize(t))
            t = m.timeout()
            m.onTimeout(t)
        }
        assertEquals(1340, m.nextProbeSize(t), "two lost: the same size once more")
        m.deferProbe()
        assertEquals(TimeMark.NEVER, m.timeout(), "a deferred probe runs no timer")
        assertEquals(1340, m.nextProbeSize(t), "deferred: the same size")
        t = m.timeout()
        m.onTimeout(t)
        assertEquals(1260, m.nextProbeSize(t), "three lost: below 1340")
    }

    /**
     * RFC 8899 section 5.2: an acknowledged probe of the top of the range (MAX_PLPMTU) ends the search; the remaining sub-step range
     * is tried once more with a final probe of its top, and the search is done whatever becomes of it.
     */
    @Test fun negative_finalProbeOfTheTopEndsTheSearch() {
        val m = Pmtud(upperBound = 1215)
        assertEquals(1215, m.nextProbeSize(t0), "a range smaller than a step: one probe of its top")
        m.onProbeSent(1, 1215)
        m.onProbeAcked(1215, 1, t0)
        assertEquals(1215, m.current)
        assertTrue(m.searchDone)
        val lost = Pmtud(upperBound = 1215)
        var t = t0
        repeat(3) {
            assertEquals(1215, lost.nextProbeSize(t))
            t = lost.timeout()
            lost.onTimeout(t)
        }
        assertTrue(lost.searchDone, "the final probe failed: done at the base")
        assertEquals(1200, lost.current)
        assertEquals(t + 600.seconds, lost.timeout())
        lost.onTimeout(t + 600.seconds)
        assertFalse(lost.searchDone, "the raise timer starts a new search")
        assertEquals(1215, lost.nextProbeSize(t + 600.seconds))
    }

    /**
     * A range exactly one step wide (1200..1220) is probed at its top; that probe lost MAX_PROBES times leaves 1200..1219, whose top
     * is tried once more before the search ends.
     */
    @Test fun negative_aOneStepRangeIsNarrowedNotAbandoned() {
        val m = Pmtud(upperBound = 1220)
        var t = t0
        repeat(3) {
            assertEquals(1220, m.nextProbeSize(t))
            t = m.timeout()
            m.onTimeout(t)
        }
        assertFalse(m.searchDone)
        assertEquals(1219, m.nextProbeSize(t), "the final probe of what is left")
    }

    /** A range with nothing above the size in use (upper bound at the base) ends the search at once; it is searched again later. */
    @Test fun negative_anEmptyRangeEndsTheSearch() {
        val m = Pmtud(upperBound = 1200)
        assertEquals(0, m.nextProbeSize(t0))
        assertTrue(m.searchDone)
        assertEquals(t0 + 600.seconds, m.timeout(), "the raise timer runs")
    }

    /**
     * An acknowledged probe of a size a hint had settled proves that size; a probe in flight no larger than the size now proven says
     * nothing more and is settled too.
     */
    @Test fun negative_lateAckOfASettledProbeRaisesTheSize() {
        val m = Pmtud(upperBound = 1500)
        m.nextProbeSize(t0)
        m.onProbeSent(1, 1340)
        m.onPtb(1300, t0)
        assertEquals(1240, m.nextProbeSize(t0))
        m.onProbeSent(2, 1240)
        m.onProbeAcked(1340, 1, t0)
        assertEquals(1340, m.current, "the acknowledgement outweighs the hint")
        assertEquals(0, m.probeInFlightForTest, "the 1240-byte probe proves nothing more")
    }

    /**
     * RFC 8899 section 4.3 (black-hole detection): three packets above the base lost with no full-size packet acknowledged after the
     * first of them fall back to the base and pause the search; small packets, packets older than an acknowledged one and an
     * acknowledgement of a packet sent before the losses do not count.
     */
    @Test fun negative_blackHoleCounting() {
        val m = raised()
        m.onPacketLost(1200, 1)
        m.onPacketLost(1200, 2)
        m.onPacketLost(1200, 3)
        assertFalse(m.takeBlackHole(t0), "packets of the base size cannot vanish in a black hole")
        m.onPacketLost(1400, 4)
        m.onPacketLost(1400, 5)
        m.onPacketLost(1400, 6)
        assertFalse(m.takeBlackHole(t0), "larger than the size in use: sent before a drop, says nothing about it")
        m.onPacketLost(1340, 10)
        assertTrue(m.onPacketAcked(1340, 8).not())
        m.onPacketLost(1340, 11)
        assertFalse(m.takeBlackHole(t0), "two")
        m.onPacketLost(1340, 12)
        assertTrue(m.takeBlackHole(t0), "an acknowledgement of a packet sent before the first loss proves nothing")
        val reset = raised()
        reset.onPacketLost(1340, 10)
        reset.onPacketLost(1340, 11)
        reset.onPacketAcked(1340, 12)
        reset.onPacketLost(1340, 9)
        reset.onPacketLost(1340, 13)
        assertFalse(reset.takeBlackHole(t0), "a full-size packet after the losses arrived; packet 9 is older than it")
        reset.onPacketLost(1340, 14)
        reset.onPacketLost(1340, 15)
        assertTrue(reset.takeBlackHole(t0))
        assertEquals(1200, reset.current)
    }

    /** [raised], whose packets 10..12 at the size in use were lost: a black-hole verdict at [now], datagram 20 the last one sent. */
    private fun Pmtud.verdict(now: TimeMark) {
        for (seq in 10L..12L) onPacketLost(1340, seq)
        onDatagramSent(20)
        assertTrue(takeBlackHole(now))
        assertEquals(1200, current)
    }

    /**
     * A verdict whose lost packets never arrive (a stalled peer whose socket overflowed) is checked with one probe of the size before
     * it, sent once a packet from after the verdict is acknowledged (RFC 8899 section 5.2, the BASE state): acknowledged, it brings
     * the search state back without the pause.
     */
    @Test fun oneProbeOfTheOldSizeUndoesAWrongBlackHoleVerdict() {
        val m = raised()
        m.verdict(t0)
        assertEquals(0, m.nextProbeSize(at(10.milliseconds)), "nothing sent after the verdict was acknowledged yet")
        m.onPacketAcked(1200, 20)
        assertEquals(0, m.nextProbeSize(at(20.milliseconds)), "sent before the verdict: the peer may still be stalled")
        m.onPacketAcked(60, 21)
        assertEquals(1340, m.nextProbeSize(at(30.milliseconds)))
        m.deferProbe()
        assertEquals(1340, m.nextProbeSize(at(40.milliseconds)), "held by the congestion window: asked for again")
        m.onProbeSent(30, 1340)
        assertEquals(0, m.nextProbeSize(at(50.milliseconds)), "one at a time")
        m.onProbeAcked(1340, 30, at(60.milliseconds), 22)
        assertEquals(1340, m.current)
        assertFalse(m.pausedForTest)
        assertEquals(1420, m.nextProbeSize(at(70.milliseconds)), "the search goes on where it was")
    }

    /** The probe of the old size is lost: the pause stands, with no second one, and only its own late acknowledgment ends it. */
    @Test fun negative_aLostProbeOfTheOldSizeLeavesTheBlackHolePause() {
        val m = raised()
        m.verdict(t0)
        m.onPacketAcked(1200, 21)
        assertEquals(1340, m.nextProbeSize(t0))
        m.onProbeSent(30, 1340)
        m.onProbeDeclaredLost(30, at(50.milliseconds))
        m.onTimeout(at(1.seconds))
        m.onPacketAcked(1200, 23)
        assertEquals(0, m.nextProbeSize(at(1.seconds)), "one probe, then the pause")
        assertEquals(0, m.nextProbeSize(at(59.seconds)))
        assertTrue(m.pausedForTest)
        assertEquals(1200, m.current)
        assertEquals(t0 + 60.seconds, m.timeout())
        repeat(3) {
            val t = at((60 + 2 * it).seconds)
            assertEquals(1340, m.nextProbeSize(t), "after the pause the search starts from the base, with all three tries")
            m.onProbeSent(31L + it, 1340)
            m.onProbeDeclaredLost(31L + it, t)
            m.onTimeout(t + 1.seconds)
        }
        assertTrue(m.nextProbeSize(at(66.seconds)) in 1201..1339)

        val late = raised()
        late.verdict(t0)
        late.onPacketAcked(1200, 21)
        assertEquals(1340, late.nextProbeSize(t0))
        late.onProbeSent(30, 1340)
        late.onProbeDeclaredLost(30, at(50.milliseconds))
        late.onTimeout(at(1.seconds))
        assertTrue(late.ackLostProbesIn(30, 30, at(2.seconds)))
        assertEquals(1340, late.current, "it got through after all")
        assertFalse(late.pausedForTest)
    }

    /**
     * RFC 8899 section 5.3.3: a path that carries the probe and then drops the data again is inconsistent; the size stays at the base
     * for the whole pause, so the connection does not go back and forth between the two sizes.
     */
    @Test fun negative_aVerdictSoonAfterItsProbeUndidOneIsNotProbedAgain() {
        fun again(after: Duration): Int {
            val m = raised()
            m.verdict(t0)
            m.onPacketAcked(1200, 21)
            m.nextProbeSize(t0)
            m.onProbeSent(30, 1340)
            m.onProbeAcked(1340, 30, t0, 22)
            for (seq in 23L..25L) m.onPacketLost(1340, seq)
            m.onDatagramSent(26)
            assertTrue(m.takeBlackHole(at(after)))
            m.onPacketAcked(1200, 27)
            return m.nextProbeSize(at(after))
        }
        assertEquals(0, again(59.seconds))
        assertEquals(1340, again(60.seconds))

        // the probe goes late in the pause and is acknowledged after its end
        val end = raised()
        end.verdict(t0)
        end.onPacketAcked(1200, 21)
        assertEquals(1340, end.nextProbeSize(at(59.seconds)))
        end.onProbeSent(30, 1340)
        end.onTimeout(at(60.seconds))
        end.onProbeAcked(1340, 30, at(61.seconds), 22)
        end.lostAgain(at(62.seconds))
        assertEquals(0, end.nextProbeSize(at(62.seconds)))

        // a smaller packet from before the verdict undoes it in part while the probe is in flight
        val part = raised()
        part.verdict(t0)
        part.onPacketAcked(1200, 21)
        assertEquals(1340, part.nextProbeSize(t0))
        part.onProbeSent(30, 1340)
        assertTrue(part.onPacketAcked(1260, 13))
        part.onProbeAcked(1340, 30, t0, 22)
        part.lostAgain(at(1.seconds))
        assertEquals(0, part.nextProbeSize(at(1.seconds)))
    }

    /** Datagrams 23..25 at 1340 bytes were lost and a later small packet acknowledged: a second verdict at [now]. */
    private fun Pmtud.lostAgain(now: TimeMark) {
        assertEquals(1340, current)
        for (seq in 23L..25L) onPacketLost(1340, seq)
        onDatagramSent(26)
        assertTrue(takeBlackHole(now))
        onPacketAcked(1200, 27)
    }

    /** What the probe brings back is the search as it stood: one that had ended below the top of the range stays ended, its re-search due when it was. */
    @Test fun theProbeOfTheOldSizeRestoresAFinishedSearch() {
        val m = raised()
        m.onPtb(1340, t0)
        assertTrue(m.searchDone)
        m.verdict(at(1.seconds))
        assertFalse(m.searchDone)
        m.onPacketAcked(1200, 21)
        assertEquals(1340, m.nextProbeSize(at(1.seconds)))
        m.onProbeSent(30, 1340)
        m.onProbeAcked(1340, 30, at(2.seconds), 22)
        assertEquals(1340, m.current)
        assertTrue(m.searchDone)
        assertEquals(t0 + 600.seconds, m.timeout())
    }

    /**
     * A search probe sent before the verdict and acknowledged after it: sent after the first of the lost packets it proves the verdict
     * wrong, as a data packet does; sent before them it is about the path before, and the pause stands.
     */
    @Test fun negative_anEarlierProbeUndoesAVerdictOnlyWhenSentAfterItsLosses() {
        fun ackOf(seq: Long): Pmtud {
            val m = raised()
            assertEquals(1420, m.nextProbeSize(t0))
            m.onProbeSent(2, 1420)
            m.verdict(t0)
            m.onProbeAcked(1420, 2, t0, seq)
            return m
        }
        val after = ackOf(11)
        assertEquals(1420, after.current)
        assertFalse(after.pausedForTest)
        val before = ackOf(9)
        assertTrue(before.pausedForTest)
        assertEquals(1200, before.current)
    }

    /** What lowers the range meanwhile lowers that probe: never a size above the peer's limit, none when nothing is left above the base. */
    @Test fun negative_theProbeOfTheOldSizeKeepsToThePeersLimit() {
        val m = raised()
        m.verdict(t0)
        m.limitUpperBound(1300)
        m.onPacketAcked(1200, 21)
        assertEquals(1300, m.nextProbeSize(t0))
        val none = raised()
        none.verdict(t0)
        none.limitUpperBound(1200)
        none.onPacketAcked(1200, 21)
        assertEquals(0, none.nextProbeSize(t0))
    }

    /**
     * The black-hole verdict falls back to the base and pauses the search for 60 s; a full-size packet sent after the packets it
     * rested on and acknowledged later disproves it (RFC 8899 section 4.1: an acknowledged packet confirms its size): the search state
     * comes back without the pause. A smaller one restores only its own size.
     */
    @Test fun negative_blackHoleVerdictAndItsUndo() {
        val m = raised()
        for (pn in 10L..12L) m.onPacketLost(1340, pn)
        assertTrue(m.takeBlackHole(t0))
        assertEquals(1200, m.current)
        assertTrue(m.pausedForTest)
        assertEquals(0, m.nextProbeSize(at(1.seconds)), "paused")
        assertEquals(t0 + 60.seconds, m.timeout())
        val edge = raised()
        for (pn in 10L..12L) edge.onPacketLost(1340, pn)
        edge.takeBlackHole(t0)
        edge.onTimeout(at(60.seconds))
        assertFalse(edge.pausedForTest, "the pause ends at its time")
        val paused = raised()
        for (pn in 10L..12L) paused.onPacketLost(1340, pn)
        paused.takeBlackHole(t0)
        assertEquals(1340, paused.nextProbeSize(at(60.seconds)), "the pause is over: the search starts again from the base")
        assertFalse(m.onPacketAcked(1340, 9), "sent before the first loss: proves nothing")
        val atBase = Pmtud(upperBound = 1500)
        atBase.onBlackHole(t0) // repeated PTOs while at the base
        assertTrue(atBase.pausedForTest)
        assertFalse(atBase.onPacketAcked(1300, 5), "nothing above the base was in use: nothing to undo")
        assertTrue(atBase.pausedForTest)
        assertTrue(m.onPacketAcked(1340, 13), "sent after: the verdict was wrong")
        assertEquals(1340, m.current)
        assertFalse(m.onPacketAcked(1200, 30), "smaller than the size in use: changes nothing")
        assertFalse(m.pausedForTest)
        assertTrue(m.nextProbeSize(at(1.seconds)) > 1340, "the search goes on above")

        val part = raised()
        for (pn in 10L..12L) part.onPacketLost(1340, pn)
        part.takeBlackHole(t0)
        assertTrue(part.onPacketAcked(1260, 13))
        assertEquals(1260, part.current, "only the acknowledged size")
        assertFalse(part.pausedForTest)
        assertEquals(1380, part.nextProbeSize(t0), "the search goes on between that size and the top it had")
        part.onProbeSent(14, 1380)
        part.onProbeAcked(1380, 14, t0)
        assertEquals(1380, part.current)
        assertFalse(part.searchDone, "an ordinary probe of the middle, not the final one")

        val stall = raised()
        stall.onPacketAcked(1340, 20)
        stall.onBlackHole(t0) // repeated PTOs: disproved only by a packet newer than every one acknowledged
        assertFalse(stall.onPacketAcked(1340, 19))
        assertEquals(1200, stall.current)
        assertTrue(stall.onPacketAcked(1340, 21))
        assertEquals(1340, stall.current)
    }

    /**
     * Only probes sent after a PTB drop speak about the path since (RFC 8899 section 8 trusts "subsequent probes"): a late
     * acknowledgment of one sent before neither overturns the drop nor raises the size; likewise for a search that replaced an older
     * one, whose probes up to `sentAfterPn` were the older search's.
     */
    @Test fun negative_aProbeSentBeforeTheDropChangesNothing() {
        val m = raised()
        assertEquals(1420, m.nextProbeSize(t0))
        m.onProbeSent(2, 1420)
        assertTrue(m.onPtb(1300, t0))
        assertEquals(0, m.probeInFlightForTest, "the probe in flight is settled by the drop")
        m.onProbeAcked(1420, 2, t0)
        assertEquals(1200, m.current, "sent before the drop: about the path before it")
        assertEquals(1340, m.confirmingForTest, "the drop is still provisional")
        val replaced = Pmtud(upperBound = 1500, sentAfterPn = 50)
        replaced.onProbeAcked(1340, 40, t0)
        assertEquals(1200, replaced.current, "the old search's probe")
        replaced.onProbeAcked(1340, 51, t0)
        assertEquals(1340, replaced.current)
    }

    /**
     * A second black hole, after the search went above the size of the first verdict, keeps the newer state to undo: a full-size
     * packet acknowledged later restores the size in use just before it, not the older one.
     */
    @Test fun negative_aLaterVerdictKeepsTheNewerStateToUndo() {
        val m = raised()
        for (pn in 10L..12L) m.onPacketLost(1340, pn)
        assertTrue(m.takeBlackHole(t0))
        val t1 = at(60.seconds)
        for ((pn, size) in listOf(13L to 1340, 14L to 1420)) {
            assertEquals(size, m.nextProbeSize(t1))
            m.onProbeSent(pn, size)
            m.onProbeAcked(size, pn, t1)
        }
        assertEquals(1420, m.current)
        for (pn in 20L..22L) m.onPacketLost(1420, pn)
        assertTrue(m.takeBlackHole(t1))
        assertEquals(1200, m.current)
        assertTrue(m.onPacketAcked(1420, 23))
        assertEquals(1420, m.current, "the state just before the newer verdict")
    }

    /** Probes declared lost are remembered for their late acknowledgement, the last four of them; an older entry overwritten is forgotten. */
    @Test fun negative_lostProbeMemory() {
        val m = Pmtud(upperBound = 1500)
        m.onProbeSent(7, 1340)
        m.onProbeDeclaredLost(7, t0)
        m.onProbeDeclaredLost(7, t0)
        assertTrue(m.hasLostProbes)
        assertEquals(0, m.takeLostProbeIn(1, 6))
        assertEquals(1340, m.takeLostProbeIn(5, 9))
        assertFalse(m.hasLostProbes, "counted once, taken once")
        assertEquals(0, m.takeLostProbeIn(5, 9))
        val ring = Pmtud(upperBound = 1500)
        for (pn in 1L..4L) {
            ring.onProbeSent(pn, 1300)
            ring.onProbeDeclaredLost(pn, t0)
        }
        ring.onProbeSent(5, 1300)
        assertEquals(0, ring.takeLostProbeIn(1, 1), "overwritten by the fifth probe")
        for (pn in 2L..4L) assertEquals(1300, ring.takeLostProbeIn(pn, pn))
        assertFalse(ring.hasLostProbes, "the overwritten entry no longer counts")
    }

    /**
     * RFC 8899 section 4.1: an acknowledged packet confirms its size. A late acknowledgment of the first packet a black-hole count or
     * verdict rested on (its loss was spurious) counts as one of the packets after it: the count starts over, and a verdict is undone,
     * as for the second or third of them.
     */
    @Test fun negative_theFirstLostPacketAcknowledgedAfterAllDisprovesTheBlackHole() {
        val count = raised()
        count.onPacketLost(1340, 10)
        count.onPacketLost(1340, 11)
        count.onPacketAcked(1340, 10)
        count.onPacketLost(1340, 12)
        assertFalse(count.takeBlackHole(t0), "the count started over at the acknowledgment")
        val verdict = raised()
        for (pn in 10L..12L) verdict.onPacketLost(1340, pn)
        assertTrue(verdict.takeBlackHole(t0))
        assertTrue(verdict.onPacketAcked(1340, 10), "the first of them got through: the verdict was wrong")
        assertEquals(1340, verdict.current)
        assertFalse(verdict.pausedForTest)
    }

    /**
     * What clears a lost packet from the black-hole count is a packet at least as large that was acknowledged from it on (RFC 8899
     * section 4.1: an acknowledged packet confirms its size), not only one of the size in use: a flow whose packets stay a few bytes
     * below it (a DATAGRAM leaves room for an ACK) loses one now and then without a verdict.
     */
    @Test fun negative_lossesAmongDeliveredPacketsBelowTheSizeInUseAreNoBlackHole() {
        val m = raised()
        var seq = 1L
        repeat(100) {
            m.onPacketLost(1330, seq++)
            repeat(30) { m.onPacketAcked(1330, seq++) }
            assertFalse(m.takeBlackHole(t0), "loss ${it + 1}")
        }
        // the same with packets of several sizes, each loss reported after a few packets sent later were acknowledged
        for (k in 0 until 3000) {
            if (k % 10 == 0) continue
            m.onPacketAcked(1300 + k % 7, seq + k)
            if (k % 10 == 3) m.onPacketLost(1300, seq + k - 3)
            assertFalse(m.takeBlackHole(t0), "packet $k")
        }
        assertEquals(1340, m.current)
    }

    /** An acknowledged probe carried its size as well: the losses before it say nothing any more. */
    @Test fun negative_anAcknowledgedProbeSettlesEarlierLosses() {
        val m = raised()
        m.onPacketLost(1330, 10)
        m.onPacketLost(1330, 11)
        val size = m.nextProbeSize(t0)
        m.onProbeSent(5, size)
        m.onProbeAcked(size, 5, t0, seq = 12)
        m.onPacketLost(1330, 9)
        m.onPacketLost(1330, 13)
        m.onPacketLost(1330, 14)
        assertFalse(m.takeBlackHole(t0))
        m.onPacketLost(1330, 15)
        assertTrue(m.takeBlackHole(t0))
    }

    /** Smaller packets that get through hide no black hole, whatever else is lost with the large ones and in whatever order. */
    @Test fun negative_deliveredSmallerPacketsHideNoBlackHole() {
        val m = raised()
        for (k in 0L until 3L) {
            m.onPacketLost(1330, 10 * k + 1)
            m.onPacketAcked(1200, 10 * k + 2)
            m.onPacketAcked(1329, 10 * k + 3)
            assertEquals(k == 2L, m.takeBlackHole(t0), "loss ${k + 1}")
        }
        // a burst takes small and large packets: the later small ones settle only the small losses
        val burst = raised()
        for (seq in 1L..5L) burst.onPacketLost(1250, seq)
        for (seq in 6L..8L) burst.onPacketLost(1330, seq)
        burst.onPacketAcked(1250, 9)
        assertTrue(burst.takeBlackHole(t0))
        // and the other way round
        val reversed = raised()
        for (seq in 1L..3L) reversed.onPacketLost(1330, seq)
        for (seq in 4L..8L) reversed.onPacketLost(1250, seq)
        reversed.onPacketAcked(1250, 9)
        assertTrue(reversed.takeBlackHole(t0))
        // an acknowledged packet sent before the losses proves nothing about the path since
        val late = raised()
        for (seq in 11L..13L) late.onPacketLost(1330, seq)
        late.onPacketAcked(1340, 10)
        assertTrue(late.takeBlackHole(t0))
    }

    /** The count agrees with its definition over every history of losses and acknowledgements it can hold in full. */
    @Test fun theBlackHoleCountFollowsItsDefinition() =
        forAllSeeded(2000, seed = 91L) { rnd, _ ->
            val m = raised()
            val acked = ArrayList<Pair<Int, Long>>() // size to sequence number
            var lost = ArrayList<Pair<Int, Long>>()
            for (seq in (1L..rnd.nextLong(4, 60)).shuffled(rnd)) {
                val size = 1200 + rnd.nextInt(0, 6) * 20
                if (rnd.nextInt(3) > 0) {
                    acked += size to seq
                    val first = lost.filter { it.first <= size }.minOfOrNull { it.second } ?: Long.MAX_VALUE
                    if (size > 1200 && seq >= first) lost = ArrayList(lost.filter { it.first > size })
                    m.onPacketAcked(size, seq)
                } else {
                    if (size > 1200 && acked.none { it.first >= size && it.second > seq }) lost += size to seq
                    m.onPacketLost(size, seq)
                }
                val expected = lost.size >= 3
                assertEquals(expected, m.takeBlackHole(t0), "acknowledged $acked, counted $lost")
                if (expected) return@forAllSeeded
            }
        }
}
