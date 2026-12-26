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
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.recovery.CongestionEvent
import io.kuicksilver.quic.recovery.CongestionKind
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * What the core tells the pacer of a path (RFC 9002 section 7.7: "A sender with knowledge that the network path to the receiver can
 * absorb larger bursts MAY use a higher limit"): the bytes it acknowledged, its persistent congestion, and whether data waits for it.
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
        return pacer.burst(cc, rtt.smoothed, path.mtu).also { pacer.holdsData = before }
    }

    private fun event(
        c: ConnectionCore,
        kind: CongestionKind,
        bytes: Int = 1200,
        persistent: Boolean = false,
        cc: CongestionController = c.cc,
    ) {
        val e = CongestionEvent()
        e.kind = kind
        e.bytes = bytes
        e.pathId = c.path.id.value
        e.cc = cc
        e.persistentCongestion = persistent
        cc.onPacketSent(c.now, bytes)
        ConnectionLossListener(c).onCongestion(e)
    }

    @Test fun acknowledgedBytesOfThePathRaiseTheBurstAndPersistentCongestionEndsIt() {
        confirmed { _, c, _ ->
            c.pacer.onPersistentCongestion() // forget the handshake
            assertEquals(12_000L, c.heldBurst())
            repeat(20) { event(c, CongestionKind.Acked, 60_000, cc = NewReno(1200)) }
            assertEquals(12_000L, c.heldBurst(), "packets of a controller the path no longer has say nothing about it")
            event(c, CongestionKind.Acked, 100_000)
            assertEquals(25_000L, c.heldBurst(), "a quarter of what the path acknowledged")
            event(c, CongestionKind.Lost)
            assertEquals(25_000L, c.heldBurst(), "a loss halves the window, which bounds the burst by itself")
            event(c, CongestionKind.Lost, persistent = true)
            assertEquals(12_000L, c.heldBurst())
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
            assertEquals(c.cc.sendQuantum.toLong(), c.pacer.burst(c.cc, 10.milliseconds, c.path.mtu), "a new path starts without knowledge")
        }
    }
}
