// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.native.toByteArray
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.recovery.SpaceId
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * The liveness rule of the timers: once [ConnectionCore.onTimeout] ran and the [ConnectionCore.poll] after it sent nothing,
 * [ConnectionCore.nextTimeout] lies after now. A deadline is derived from the connection's state, so one that neither of
 * the two serves would stay in the past. [CorePair.step], the simulator and the fuzz harnesses check the rule in every
 * round; the tests here hold the states in which a deadline is owed something only a packet can settle (an ACK, a
 * keep-alive PING) while no packet can be sent.
 */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class DeadlineLivenessTest {
    private fun confirmedPair(client: io.kuicksilver.quic.QuicConfig = io.kuicksilver.quic.QuicConfig.Default): CorePair {
        val p = CorePair(clientQuic = client)
        assertTrue(p.handshake())
        assertTrue(p.runUntil { p.client.state == ConnectionState.Confirmed && p.server!!.state == ConnectionState.Confirmed })
        p.runUntil(500.milliseconds) { p.client.stats.bytesInFlight == 0L && p.server!!.stats.bytesInFlight == 0L }
        return p
    }

    /** Timers, then a poll, at [now]; the datagrams it sent. */
    private fun timersAndPoll(
        c: ConnectionCore,
        batch: PacketBatch,
        now: TimeMark,
    ): Int {
        c.onTimeout(now)
        batch.clear()
        return c.poll(batch, now)
    }

    /** The rule itself, for [c] at [now]: rounds of timers and poll that send nothing end with the deadline ahead. */
    private fun assertNoDeadlineDue(
        c: ConnectionCore,
        batch: PacketBatch,
        now: TimeMark,
        what: String,
    ) {
        repeat(16) {
            if (timersAndPoll(c, batch, now) > 0 || c.nextTimeoutOrNever() > now) return
        }
        throw AssertionError(
            "$what: still due at $now after 16 rounds (timer: ${c.earliestDeadlineName()}, ${now - c.nextTimeoutOrNever()} late)",
        )
    }

    /** [n] ack-eliciting 1-RTT packets from [from] (a PING each, one datagram each), handed to [to]. */
    private fun pings(
        p: CorePair,
        from: ConnectionCore,
        to: ConnectionCore,
        n: Int,
        source: InetSocketAddress,
    ) {
        val batch = PacketBatch(4)
        try {
            repeat(n) {
                from.timers.keepAlivePending = true
                batch.clear()
                assertEquals(1, from.poll(batch, p.now), "a PING goes")
                val bytes = batch.buffer(0).toByteArray(batch.length(0))
                val b = PacketBuffer.of(bytes)
                try {
                    to.handleDatagram(b, bytes.size, source, Ecn.NotEct, p.now)
                } finally {
                    b.close()
                }
            }
        } finally {
            batch.close()
        }
    }

    /**
     * A keep-alive PING owed while the congestion window is full and nothing is acknowledged (RFC 9000 section 10.1.2, RFC
     * 9002 section 7): the PING leaves with the next packet, a PTO probe at the latest, so once it is owed the timer has
     * nothing more to do and reports no deadline for it.
     */
    @Test fun aKeepAliveOwedBehindAFullWindowLeavesNoDeadlineDue() {
        confirmedPair(quicConfig { keepAlive = 2.seconds }).use { p ->
            val c = p.client
            p.filterToServer = { _, _ -> false } // the peer is gone: nothing is acknowledged any more
            val id = c.openStream(true)
            c.writeStream(id, ByteArray(400_000), 0, 400_000, false)
            var owedBehindAFullWindow = false
            // CorePair.step checks the rule in every round; here it is also asserted at each instant a deadline falls on
            var guard = 0
            while (c.state != ConnectionState.Closed && guard++ < 100_000) {
                val next = listOfNotNull(c.nextTimeout(), p.server?.nextTimeout()).minOrNull() ?: break
                if (next > p.now) p.now = next
                p.step()
                if (c.state == ConnectionState.Closed) break
                if (c.timers.keepAlivePending && c.cc.cwnd - c.cc.bytesInFlight < 1200) {
                    owedBehindAFullWindow = true
                    assertTrue(c.nextTimeoutOrNever() > p.now, "a PING owed behind a full window keeps no deadline due at ${p.now}")
                }
            }
            assertTrue(owedBehindAFullWindow, "the state was reached: a keep-alive came due with the window full")
            assertEquals(ConnectionState.Closed, c.state, "the idle timeout ends the connection")
        }
    }

    /** The PING a keep-alive owes still goes: with room in the window at once, and the timer counts again from it. */
    @Test fun aKeepAliveOwedStillGoesWithTheNextPacket() {
        confirmedPair(quicConfig { keepAlive = 2.seconds }).use { p ->
            val c = p.client
            val before = c.stats.packetsSent
            assertTrue(p.runUntil(3.seconds) { c.stats.packetsSent > before }, "the keep-alive PING went")
            assertFalse(c.timers.keepAlivePending)
            assertTrue(c.keepAliveDeadline() > p.now, "the next one is counted from the PING")
        }
    }

    /**
     * An ACK owed on a path whose anti-amplification limit allows no packet (RFC 9000 section 8.1): nothing serves its
     * deadline until the peer sends again, which is also when the limit rises; the ACK goes then (section 13.2.1).
     */
    @Test fun anAckOwedWithoutAmplificationBudgetLeavesNoDeadlineDue() {
        confirmedPair().use { p ->
            val s = p.server!!
            val batch = PacketBatch(16)
            try {
                val moved = InetSocketAddress("10.9.9.9", 4444)
                pings(p, p.client, s, 1, moved)
                assertFalse(s.addressValidated, "the client's new address is not validated")
                batch.clear()
                s.poll(batch, p.now) // the PATH_CHALLENGE and the ACK of the first packet
                pings(p, p.client, s, 2, moved) // two ack-eliciting packets: their ACK is owed at once (section 13.2.2)
                s.amplification.onSent(s.amplification.budget().toInt()) // the limit of this address is reached
                assertTrue(s.amplification.budget() < 64, "the server may send nothing: ${s.amplification.budget()} bytes left")
                val app = s.loss.space(SpaceId.Application).ack
                assertTrue(app.ackDeadline(s.config.maxAckDelay) <= p.now, "an ACK is owed now")
                assertNoDeadlineDue(s, batch, p.now, "ACK owed, no budget")
                assertTrue(app.ackDeadline(s.config.maxAckDelay) <= p.now, "it is still owed")
                // the client's next packet brings budget: the ACK leaves with the poll that follows it
                pings(p, p.client, s, 1, moved)
                batch.clear()
                assertTrue(s.poll(batch, p.now) > 0, "the owed ACK goes once the budget allows")
                assertEquals(TimeMark.NEVER, app.ackDeadline(s.config.maxAckDelay), "nothing is owed any more")
            } finally {
                batch.close()
            }
        }
    }

    /**
     * An ACK owed while the active path waits for a connection ID of the peer (RFC 9000 section 9.5: none may be reused
     * on another path, so nothing can be sent). The wait ends with a packet of the peer; until then no timer has work.
     */
    @Test fun anAckOwedWhileThePathWaitsForAPeerConnectionIdLeavesNoDeadlineDue() {
        confirmedPair().use { p ->
            val s = p.server!!
            val batch = PacketBatch(16)
            try {
                s.paths.active.waitsForPeerCid = true
                pings(p, p.client, s, 2, io.kuicksilver.quic.CoreFixtures.clientAddr)
                val app = s.loss.space(SpaceId.Application).ack
                assertTrue(app.ackDeadline(s.config.maxAckDelay) <= p.now, "an ACK is owed now")
                assertNoDeadlineDue(s, batch, p.now, "ACK owed, no connection ID to send with")
                // 25 ms on (max_ack_delay) nothing changed either
                p.advance(25.milliseconds)
                assertNoDeadlineDue(s, batch, p.now, "ACK owed, no connection ID to send with, later")
                s.paths.active.waitsForPeerCid = false
                batch.clear()
                assertTrue(s.poll(batch, p.now) > 0, "the owed ACK goes with the first poll that can send")
                assertEquals(TimeMark.NEVER, app.ackDeadline(s.config.maxAckDelay))
            } finally {
                batch.close()
            }
        }
    }

    /** A delayed ACK (one ack-eliciting packet) keeps its deadline, max_ack_delay ahead, and is sent when it falls. */
    @Test fun aDelayedAckStillHasItsDeadline() {
        confirmedPair().use { p ->
            val s = p.server!!
            val batch = PacketBatch(16)
            try {
                pings(p, p.client, s, 1, io.kuicksilver.quic.CoreFixtures.clientAddr)
                batch.clear()
                assertEquals(0, s.poll(batch, p.now), "one packet: the ACK waits for max_ack_delay")
                assertEquals(p.now + s.config.maxAckDelay, s.nextTimeoutOrNever(), "the ACK's deadline is the next timer")
                p.advance(s.config.maxAckDelay)
                assertEquals(1, timersAndPoll(s, batch, p.now), "the ACK goes at its deadline")
            } finally {
                batch.close()
            }
        }
    }

    /**
     * An ACK frame with more ranges than fit beside a large Initial token (tokens of up to 1024 bytes are kept, RFC 9000
     * section 8.1.3) carries the most recent ranges that fit (section 13.2.3), which settles what was owed (section
     * 13.2.1); a packet with nothing to carry is not built, so no Initial of padding alone follows.
     */
    @Test fun anAckBesideALargeInitialTokenIsCutToFit() {
        CorePair().use { p ->
            val c = p.client
            val batch = PacketBatch(16)
            try {
                batch.clear()
                assertTrue(c.poll(batch, p.now) > 0, "the ClientHello goes")
                c.initialToken = ByteArray(ConnectionCore.MAX_KEPT_TOKEN) { 7 }
                val ack = c.loss.space(SpaceId.Initial).ack
                // 64 ranges with gaps of two-byte varints: the whole frame takes more than the room beside the token
                for (i in 0 until 64) ack.onPacketReceived(i * 100L, ackEliciting = true, arrivedAt = p.now)
                val whole = ack.ackOverhead(p.now, c.config.ackDelayExponent)
                assertTrue(ack.ackDeadline(c.config.maxAckDelay) <= p.now, "Initial packets are acknowledged at once")
                batch.clear()
                assertEquals(1, c.poll(batch, p.now), "one Initial datagram with the ACK")
                assertEquals(1200, batch.length(0), "a client's Initial datagram (section 14.1)")
                assertTrue(1200 - 16 - ConnectionCore.MAX_KEPT_TOKEN - 30 < whole, "the whole frame ($whole bytes) could not fit")
                assertEquals(TimeMark.NEVER, ack.ackDeadline(c.config.maxAckDelay), "the ACK that went settles what was owed")
                batch.clear()
                assertEquals(0, c.poll(batch, p.now), "nothing more to send: no datagram of padding alone")
                assertTrue(c.nextTimeoutOrNever() > p.now)
            } finally {
                batch.close()
            }
        }
    }

    /** The rule's own control: a deadline nothing serves is found by [CorePair.step] (and reported, not thrown, when asked). */
    @Test fun negative_aDeadlineNothingServesIsFound() {
        confirmedPair().use { p ->
            p.checkDeadlines = false
            p.client.testStuckDeadline = true
            p.step()
            assertEquals(1, p.stuckDeadlines.size, "found once in the step: ${p.stuckDeadlines}")
            assertTrue("test hook" in p.stuckDeadlines.single(), p.stuckDeadlines.single())
            p.client.testStuckDeadline = false
            p.stuckDeadlines.clear()
            p.advance(5.milliseconds)
            p.step()
            assertTrue(p.stuckDeadlines.isEmpty(), "gone with its cause")
        }
    }
}
