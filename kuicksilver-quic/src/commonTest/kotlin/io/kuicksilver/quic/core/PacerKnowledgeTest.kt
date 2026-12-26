// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.CongestionController
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.NewReno
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.PathChangeReason
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.recovery.CongestionEvent
import io.kuicksilver.quic.recovery.CongestionKind
import io.kuicksilver.quic.recovery.SentFrames
import io.kuicksilver.quic.recovery.SentPacket
import io.kuicksilver.quic.recovery.SpaceId
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * What the core tells the pacer of a path (RFC 9002 section 7.7: "A sender with knowledge that the network path to the receiver can
 * absorb larger bursts MAY use a higher limit"): what became of its packets, its persistent congestion, and whether data waits for it.
 */
@OptIn(ExperimentalKuicksilverApi::class)
class PacerKnowledgeTest {
    /** A window of 1 MB paced at 10 MB/s in bursts of 12 000 bytes. */
    private class Paced(
        val inner: NewReno = NewReno(1200),
    ) : CongestionController by inner {
        override val cwnd: Long = 1_000_000

        override fun pacingRate(smoothedRtt: Duration): Long = 10_000_000

        override val sendQuantum: Int = 12_000
    }

    private fun confirmed(block: (CorePair, ConnectionCore, PacketBatch) -> Unit) {
        val p = CorePair(clientQuic = quicConfig { congestionController = { Paced() } })
        val batch = PacketBatch(64)
        try {
            assertTrue(p.handshake())
            assertTrue(p.runUntil { p.client.state == ConnectionState.Confirmed })
            p.runUntil(1.seconds) { false }
            block(p, p.client, batch)
        } finally {
            batch.close()
            p.close()
        }
    }

    private fun ConnectionCore.heldBurst(): Long {
        val before = pacer.holdsData
        pacer.holdsData = true
        return pacer.burst(cc, rtt.smoothed, path.mtu, now).also { pacer.holdsData = before }
    }

    /** Twelve hundred bytes sent at [at], acknowledged or lost at [now], as loss detection reports them. */
    private fun event(
        c: ConnectionCore,
        kind: CongestionKind,
        at: TimeMark,
        now: TimeMark = at,
        persistent: Boolean = false,
        cc: CongestionController = c.cc,
    ) {
        val e = CongestionEvent()
        e.kind = kind
        e.bytes = 1200
        e.sentTime = at
        e.now = now
        e.pathId = c.path.id.value
        e.cc = cc
        e.persistentCongestion = persistent
        cc.onPacketSent(at, 1200)
        ConnectionLossListener(c).onCongestion(e)
    }

    @Test fun whatBecomesOfThePathsBurstsDecidesTheNext() {
        confirmed { p, c, _ ->
            val l = ConnectionLossListener(c)
            c.pacer.onPersistentCongestion() // forget the handshake
            c.pacer.holdsData = true
            assertEquals(12_000L, c.heldBurst())
            val at = p.now
            repeat(10) { c.pacer.onSent(at, 1200, c.rtt.smoothed) }
            repeat(10) { event(c, CongestionKind.Acked, at, cc = NewReno(1200)) }
            assertEquals(12_000L, c.heldBurst(), "packets of a controller the path no longer has say nothing about it")
            repeat(10) { event(c, CongestionKind.Acked, at) }
            assertEquals(15_000L, c.heldBurst(), "a burst acknowledged whole")

            val next = at + 10.milliseconds
            val past = List(12) { c.pacer.onSent(next, 1200, c.rtt.smoothed) }
            assertEquals(List(10) { false } + List(2) { true }, past)

            fun lost(change: (SentPacket) -> Unit) {
                val lost = SentPacket()
                lost.timeSent = next
                lost.size = 1200
                lost.inFlight = true
                lost.ackEliciting = true
                lost.pathId = c.path.id.value
                lost.cc = c.cc
                lost.pastBurstBase = true
                change(lost)
                l.onLost(SpaceId.Application, lost)
            }
            lost { it.cc = NewReno(1200) }
            assertEquals(15_000L, c.heldBurst(), "a packet of another controller")
            lost { it.frames.flags = it.frames.flags or SentFrames.PMTU_PROBE }
            assertEquals(15_000L, c.heldBurst(), "a PMTU probe that was too large")
            lost { it.pastBurstBase = false }
            assertEquals(15_000L, c.heldBurst(), "a packet of the burst's initial window")
            lost { }
            assertEquals(12_000L, c.heldBurst())
            repeat(2) { l.onSpuriousLoss(SpaceId.Application, 1L, 1200, c.cc, c.path.id.value, c.now, c.now) }
            assertEquals(15_000L, c.heldBurst(), "both were acknowledged after all")
            event(c, CongestionKind.Lost, next, persistent = true)
            assertEquals(12_000L, c.heldBurst(), "persistent congestion")
        }
    }

    @Test fun dataWaitingForThePacerIsHeldDataAndDataWaitingForNothingIsNot() {
        confirmed { p, c, batch ->
            c.writeStream(c.openStream(true), ByteArray(30_000), 0, 30_000, false)
            c.poll(batch, p.now)
            assertTrue(c.pacer.holdsData, "18 000 bytes wait for the pacer")
            assertFalse(c.nextTimeout()!! <= p.now)
            p.runUntil(1.seconds) { false }
            assertFalse(c.pacer.holdsData, "all of it went: what follows is a pause")
        }
    }

    /** The path moved away from while its pacer held data back: nothing of the other path's time is credited when it is active again. */
    @Test fun aPathLeftBehindHoldsNoData() {
        confirmed { p, c, batch ->
            c.writeStream(c.openStream(true), ByteArray(300_000), 0, 300_000, false)
            batch.clear()
            c.poll(batch, p.now)
            val old = c.path
            assertTrue(old.pacer.holdsData)
            val id =
                c.addPath(
                    io.ktor.network.sockets
                        .InetSocketAddress("10.9.9.9", 5000),
                    p.now,
                )
            c.switchPath(c.paths.byId(id)!!, PathChangeReason.ActiveMigration, challengeOld = false)
            assertFalse(old.pacer.holdsData)
            assertTrue(c.path !== old)
            assertFalse(c.pacer.holdsData)
            c.pacer.holdsData = true
            assertEquals(
                c.cc.sendQuantum.toLong(),
                c.pacer.burst(c.cc, 10.milliseconds, c.path.mtu, p.now),
                "a new path starts without knowledge",
            )
        }
    }
}
