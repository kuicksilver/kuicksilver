// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.NewReno
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.endpoint.EndpointPair
import io.kuicksilver.quic.recovery.CongestionEvent
import io.kuicksilver.quic.recovery.CongestionKind
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds

/**
 * RFC 9002 section 7.8: the window grows only on ACKs of a sender that used it. The core judges that per ACK frame from what was in
 * flight before the frame (as quic-go's isCwndLimited(priorInFlight)), not from what is left after the frame's earlier packets.
 */
@OptIn(ExperimentalKuicksilverApi::class)
class AppLimitedTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val t0 = TimeMark(50_000_000_000L)

    private fun withListener(block: (ConnectionLossListener) -> Unit) = withCore { _, l -> block(l) }

    private fun withCore(block: (ConnectionCore, ConnectionLossListener) -> Unit) {
        val p = EndpointPair()
        p.use { _ ->
            val c: ConnectionCore = p.connect()
            assertTrue(p.confirmed(c))
            block(c, ConnectionLossListener(c))
        }
    }

    /** One ACK frame acknowledging [packets] packets of 1200 bytes sent at [sent], as loss detection reports it. */
    private fun ackFrame(
        l: ConnectionLossListener,
        cc: io.kuicksilver.quic.CongestionController,
        packets: Int,
        sent: TimeMark,
        now: TimeMark,
    ) {
        l.onAckFrameStart()
        val e = CongestionEvent()
        repeat(packets) {
            e.kind = CongestionKind.Acked
            e.bytes = 1200
            e.sentTime = sent
            e.now = now
            e.pathId = 0
            e.cc = cc
            l.onCongestion(e)
        }
        l.onAckProcessed(now)
    }

    @Test fun aFullWindowAcknowledgedInOneFrameGrowsByAllOfIt() {
        // slow start: ten packets fill the 12 000-byte window; one ACK frame for all ten must count all ten (the old test, bytes in
        // flight below cwnd / 2 after each packet, called the second half of the frame application-limited)
        withListener { l ->
            val cc = NewReno(1200)
            repeat(10) { cc.onPacketSent(t0, 1200) }
            ackFrame(l, cc, 10, t0, t0 + 50.milliseconds)
            assertEquals(24_000L, cc.cwnd)
        }
    }

    /** An application's controller whose `hashCode` follows its state (a data class with its window in it). */
    private class StateHashed(
        val inner: NewReno,
    ) : io.kuicksilver.quic.CongestionController by inner {
        override fun hashCode(): Int = (inner.cwnd * 31 + inner.bytesInFlight).toInt()

        override fun equals(other: Any?): Boolean = other is StateHashed && other.inner === inner
    }

    @Test fun aControllerWhoseHashFollowsItsStateKeepsItsStateBeforeTheFrame() {
        // the state before the frame is looked up by the controller's identity: by its hashCode, each acknowledged packet (which
        // changes the window and the bytes in flight) found no entry and took the state after the packets before it as "before"
        withListener { l ->
            val cc = StateHashed(NewReno(1200))
            repeat(10) { cc.onPacketSent(t0, 1200) }
            ackFrame(l, cc, 10, t0, t0 + 50.milliseconds)
            assertEquals(24_000L, cc.cwnd)
        }
    }

    @Test fun theRoomForManyControllersOfOneFrameIsGivenBackAfterASmallerOne() {
        withListener { l ->
            val many = List(20) { NewReno(1200).also { it.onPacketSent(t0, 1200) } }
            l.onAckFrameStart()
            val e = CongestionEvent()
            for (cc in many) {
                e.kind = CongestionKind.Acked
                e.bytes = 1200
                e.sentTime = t0
                e.now = t0 + 50.milliseconds
                e.pathId = 0
                e.cc = cc
                l.onCongestion(e)
            }
            l.onAckProcessed(t0 + 50.milliseconds)
            assertTrue(l.priorCapacityForTest >= 20, "room for the frame's 20 controllers")
            val one = NewReno(1200)
            one.onPacketSent(t0, 1200)
            ackFrame(l, one, 1, t0, t0 + 60.milliseconds) // its start still sees the 20 of the frame before: kept
            ackFrame(l, one, 0, t0, t0 + 70.milliseconds)
            assertEquals(8, l.priorCapacityForTest, "given back after a frame of one controller")
        }
    }

    @Test fun congestionAvoidanceDoesNotGrowOnAFifthOfTheWindowUnused() {
        // congestion avoidance with 80 % of the window in flight: 12 000 bytes unused are far more than a burst, the sender is
        // application-limited (quic-go: available bytes > 3 datagrams), so the window must not grow
        withListener { l ->
            val cc = NewReno(1200)
            var t = t0
            while (cc.cwnd < 120_000L) {
                cc.onPacketSent(t, 1200)
                cc.onAck(t + 50.milliseconds, t, 1200, 50.milliseconds, false)
                t += 1.milliseconds
            }
            cc.onPacketSent(t, 1200)
            cc.onLoss(t + 50.milliseconds, 1200, t, false) // congestion avoidance at 60 000
            val cwnd = cc.cwnd
            t += 100.milliseconds
            repeat(40) { cc.onPacketSent(t, 1200) }
            ackFrame(l, cc, 40, t, t + 50.milliseconds)
            assertEquals(cwnd, cc.cwnd, "48 000 of 60 000 in flight")
        }
    }

    /** NewReno in congestion avoidance at 60 000 bytes. */
    private fun inCongestionAvoidance(): Pair<NewReno, TimeMark> {
        val cc = NewReno(1200)
        var t = t0
        while (cc.cwnd < 120_000L) {
            cc.onPacketSent(t, 1200)
            cc.onAck(t + 50.milliseconds, t, 1200, 50.milliseconds, false)
            t += 1.milliseconds
        }
        cc.onPacketSent(t, 1200)
        cc.onLoss(t + 50.milliseconds, 1200, t, false)
        return cc to t + 100.milliseconds
    }

    @Test fun twoDatagramsOfTheWindowUnusedDoNotGrowIt() {
        // RFC 9002 section 7.8: "When bytes in flight is smaller than the congestion window and sending is not pacing limited, the
        // congestion window is underutilized ... SHOULD NOT be increased". quic-go's margin of three unused datagrams grew it here
        withListener { l ->
            val (cc, t) = inCongestionAvoidance()
            val cwnd = cc.cwnd
            val sent = (cwnd / 1200 - 2).toInt()
            repeat(sent) { cc.onPacketSent(t, 1200) }
            ackFrame(l, cc, sent, t, t + 50.milliseconds)
            assertEquals(cwnd, cc.cwnd, "two datagrams of room were left unused")
        }
    }

    @Test fun slowStartWithAThirdOfTheWindowUnusedDoesNotGrow() {
        // quic-go's slow-start rule (more than half the window in flight) grew it here too
        withListener { l ->
            val cc = NewReno(1200)
            repeat(7) { cc.onPacketSent(t0, 1200) } // 8 400 of 12 000
            ackFrame(l, cc, 7, t0, t0 + 50.milliseconds)
            assertEquals(12_000L, cc.cwnd)
        }
    }

    @Test fun aSenderHeldBackByThePacerIsNotApplicationLimited() {
        // section 7.8: "A sender SHOULD NOT consider itself application limited if it would have fully utilized the congestion
        // window without pacing delay": the active path's sender ended its last poll with data left
        withCore { c, l ->
            val cc = c.cc
            val before = cc.cwnd
            repeat(3) { cc.onPacketSent(t0, 1200) }
            c.builder.appLimited = false
            ackFrame(l, cc, 3, t0, t0 + 50.milliseconds)
            assertTrue(cc.cwnd > before, "pacing-limited: the window grows (${cc.cwnd})")
            val grown = cc.cwnd
            repeat(3) { cc.onPacketSent(t0, 1200) }
            c.builder.appLimited = true
            ackFrame(l, cc, 3, t0, t0 + 60.milliseconds)
            assertEquals(grown, cc.cwnd, "application-limited: it does not")
        }
    }

    @Test fun dataWaitingForApplicationKeysIsApplicationLimited() {
        // before 1-RTT (or 0-RTT) keys, Application data cannot use the window: handshake ACKs must not grow it on its account
        val p = io.kuicksilver.quic.CorePair()
        val batch = io.kuicksilver.quic.PacketBatch(16)
        try {
            val c = p.client
            c.testInjectMaxData = 1 // a frame that waits for 1-RTT keys
            c.poll(batch, p.now)
            assertTrue(c.writeKeys[3] == null, "no 1-RTT keys yet")
            assertTrue(c.builder.appLimited, "nothing the window could carry was left")
        } finally {
            batch.close()
            p.close()
        }
    }
}
