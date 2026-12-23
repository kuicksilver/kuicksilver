// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.Dgram
import io.kuicksilver.quic.PREFERRED_SOCKET
import io.kuicksilver.quic.PathState
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.ksl
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.tls.TrustConfig
import io.kuicksilver.tls.VerifyReason
import io.kuicksilver.tls.VerifyResult
import kotlinx.coroutines.runBlocking
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * A verdict on the peer's certificate, or a server's choice of identity, may come long after the last datagram: the core takes the
 * time of the call, so what follows from it is counted from then. RFC 9000 section 10.2: the closing and draining states "SHOULD
 * persist for at least three times the current PTO interval".
 */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class LateVerdictTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val rejected = VerifyResult.Rejected(VerifyReason.Custom("test: not this one"))

    /** A pair whose client waits for its verdict, both sides quiet, and [wait] gone by since without a call into the client. */
    private fun waiting(
        serverQuic: QuicConfig = QuicConfig.Default,
        before: (CorePair) -> Unit = {},
    ): CorePair {
        val trust = TrustConfig.Custom { chain, _, _ -> VerifyResult.Accepted(chain) }
        val p = CorePair(clientTls = CoreFixtures.client(trust = trust), serverQuic = serverQuic, crypto = ksl)
        p.autoVerify = false
        assertTrue(p.runUntil(limit = 500.milliseconds) { p.clientEvents.any { it is ConnectionEvent.VerifyRequested } })
        before(p)
        p.runUntil(limit = 100.milliseconds) { false }
        p.advance(wait)
        return p
    }

    /** [core] closed at [CorePair.now]: a whole closing period lies ahead, and the CONNECTION_CLOSE answers the peer within it. */
    private fun assertWholeClosingPeriod(
        p: CorePair,
        core: ConnectionCore,
        fromPeer: ByteArray,
        peer: InetSocketAddress,
    ) {
        assertEquals(ConnectionState.Closing, core.state)
        val pto = assertNotNull(core.timers.closePto)
        assertEquals(p.now + pto * 3, core.nextTimeout())
        core.onTimeout(p.now)
        assertEquals(ConnectionState.Closing, core.state, "no timer is due yet")

        fun poll(): Int {
            p.batch.clear()
            return core.poll(p.batch, p.now)
        }
        assertEquals(1, poll(), "the CONNECTION_CLOSE")
        assertEquals(0, poll())
        p.advance(pto)
        p.deliver(core, ArrayDeque(listOf(Dgram(fromPeer, peer))))
        assertEquals(1, poll(), "and once more for a packet of the peer, as if the first was lost")
        p.advance(pto * 2)
        core.onTimeout(p.now)
        assertEquals(ConnectionState.Closed, core.state)
    }

    @Test fun aLateRejectionOpensAWholeClosingPeriod() {
        var last = ByteArray(0)
        val p =
            waiting { p ->
                p.filterToClient = { _, b ->
                    last = b
                    true
                }
                p.server!!.openStream(false, StreamPriority.Default).let { p.server!!.writeStream(it, ByteArray(10), 0, 10, false) }
            }
        p.use { _ ->
            assertTrue(last.isNotEmpty(), "the server sent something while the client waited")
            p.client.resumeVerify(rejected, p.now)
            assertWholeClosingPeriod(p, p.client, last, CoreFixtures.serverAddr)
        }
    }

    /** The positive control: a late acceptance completes the handshake, and what was held for its keys is processed at that time. */
    @Test fun aLateAcceptanceCompletesTheHandshakeAtThatTime() {
        val p =
            waiting { p ->
                p.server!!.openStream(false, StreamPriority.Default).let { p.server!!.writeStream(it, ByteArray(10), 0, 10, false) }
            }
        p.use { _ ->
            val held = p.client.receiver.bufferedCount
            val req = p.clientEvents.filterIsInstance<ConnectionEvent.VerifyRequested>().single()
            p.client.resumeVerify(runBlocking { req.session.verifyPeer(req.chain) }, p.now)
            assertTrue(held > 0, "the server's 1-RTT packet waited for its keys")
            assertEquals(0, p.client.receiver.bufferedCount)
            assertEquals(p.now, p.client.timers.lastActivity, "the idle timer restarts when the held packet is processed")
            p.autoVerify = true
            assertTrue(p.handshake(), "client ${p.closedReason(p.clientEvents)}, server ${p.closedReason(p.serverEvents)}")
        }
    }

    /**
     * RFC 9000 section 13.2.5: "endpoints SHOULD include buffering delays caused by unavailability of decryption keys" in the ACK
     * Delay. The server's 1-RTT packet waited for the verdict, and the client's acknowledgement of it says so.
     */
    @Test fun theAckOfAPacketHeldForTheVerdictReportsTheWait() {
        val delays = AckDelays()
        val p =
            waiting(quicConfig { qlog = delays }) { p ->
                p.server!!.openStream(false, StreamPriority.Default).let { p.server!!.writeStream(it, ByteArray(10), 0, 10, false) }
            }
        p.use { _ ->
            assertTrue(p.client.receiver.bufferedCount > 0, "the server's 1-RTT packet waited for its keys")
            val req = p.clientEvents.filterIsInstance<ConnectionEvent.VerifyRequested>().single()
            p.client.resumeVerify(runBlocking { req.session.verifyPeer(req.chain) }, p.now)
            assertTrue(p.runUntil(1.seconds) { delays.seen.isNotEmpty() }, "the client acknowledged it")
            assertTrue(delays.seen.first() >= wait, "ACK Delay ${delays.seen.first()}")
            // nothing waits any more
            p.autoVerify = true
            delays.seen.clear()
            val s = p.server!!
            s.openStream(false, StreamPriority.Default).let { s.writeStream(it, ByteArray(10), 0, 10, false) }
            assertTrue(p.runUntil(1.seconds) { delays.seen.isNotEmpty() })
            assertTrue(delays.seen.first() <= 30.milliseconds, "ACK Delay ${delays.seen.first()} of a packet that was not held")
        }
    }

    /** A verdict on a connection that is closing already leaves its period as it was. */
    @Test fun negative_aVerdictWhileClosingDoesNotExtendThePeriod() {
        val p = waiting()
        p.use { _ ->
            p.client.close(7, "bye", p.now)
            val end = assertNotNull(p.client.timers.closeDeadline)
            p.advance(1.milliseconds)
            p.client.resumeVerify(rejected, p.now)
            assertEquals(ConnectionState.Closing, p.client.state)
            assertEquals(end, p.client.timers.closeDeadline)
            assertEquals(7L, p.client.closeFrame?.code, "the application's close stands")
        }
    }

    @Test fun aLateRefusalOfTheServerNameOpensAWholeClosingPeriod() {
        val p =
            CorePair(
                serverTls = CoreFixtures.server { sniSelector = { throw IllegalStateException("test: no identity") } },
                crypto = ksl,
            )
        p.autoSni = false
        p.use { _ ->
            assertTrue(p.runUntil(limit = 500.milliseconds) { p.serverEvents.any { it is ConnectionEvent.SniRequested } })
            val e = p.serverEvents.filterIsInstance<ConnectionEvent.SniRequested>().single()
            val selection = runBlocking { e.session.selectSni(e.clientHello) }
            p.advance(wait)
            val s = p.server!!
            s.resumeSni(selection, p.now)
            assertIs<QuicException.ConnectionLost.TransportClosed>(s.closedReason)
            assertWholeClosingPeriod(p, s, p.lastClientInitial!!, CoreFixtures.clientAddr)
        }
    }

    /** The preferred-address socket fails while the connection on it is quiet: its closing period runs from then too. */
    @Test fun aQuietConnectionOnAFailedPreferredSocketGetsAWholeClosingPeriod() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            assertTrue(p.runUntil { p.server!!.state == ConnectionState.Confirmed })
            val s = p.server!!
            val q = s.paths.add(PREFERRED_SOCKET, CoreFixtures.clientAddr, s.config.congestionController(), 100.milliseconds)!!
            q.state = PathState.Validated
            s.paths.active = q
            p.advance(wait)
            assertTrue(s.preferredSocketDown(p.now))
            assertEquals(ConnectionState.Closing, s.state)
            assertEquals(p.now + assertNotNull(s.timers.closePto) * 3, s.timers.closeDeadline)
        }
    }

    private companion object {
        /** Longer than any closing period of these connections (3 x PTO, about 3 s without an RTT sample). */
        val wait = 5.seconds
    }
}
