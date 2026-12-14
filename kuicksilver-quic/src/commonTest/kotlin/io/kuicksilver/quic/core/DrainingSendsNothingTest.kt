// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.ksl
import io.kuicksilver.tls.QuicCrypto
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * RFC 9000 section 10.2.2: "While otherwise identical to the closing state, an endpoint in the draining state MUST NOT send any
 * packets." A client gets the server's 0.5-RTT packet with a CONNECTION_CLOSE before it has the 1-RTT keys: the packet is held,
 * and replayed when TLS installs the keys. That TLS step can run inside [ConnectionCore.poll] (CRYPTO data that a held Handshake
 * packet delivered while TLS was already being driven for the datagram), and the poll used to go on building the client's
 * Handshake flight after the replayed CONNECTION_CLOSE had moved it to draining. The other ways into draining (the peer's
 * CONNECTION_CLOSE while closing, at either level of the handshake, towards either role) send nothing either.
 */
@OptIn(ExperimentalKuicksilverApi::class)
class DrainingSendsNothingTest {
    /** CONNECTION_CLOSE of type 0x1d (application), error code 136, no reason (RFC 9000 section 19.19). */
    private val appClose = byteArrayOf(0x1d, 0x40, 0x88.toByte(), 0x00)

    /** CONNECTION_CLOSE of type 0x1c (transport), NO_ERROR, frame type 0, no reason. */
    private val transportClose = byteArrayOf(0x1c, 0x00, 0x00, 0x00)

    /** A pair that fails on any datagram either side hands out while it is draining (the state once its poll returned). */
    private fun watched(crypto: QuicCrypto): CorePair {
        val p = CorePair(crypto = crypto)
        p.filterToServer = { _, bytes ->
            assertTrue(p.client.state != ConnectionState.Draining, "client sent a ${bytes.size}-byte datagram while draining")
            true
        }
        p.filterToClient = { _, bytes ->
            assertTrue(p.server?.state != ConnectionState.Draining, "server sent a ${bytes.size}-byte datagram while draining")
            true
        }
        return p
    }

    /** [frame] goes into the server's first packet at [level] (2 Handshake, 3 1-RTT: the 0.5-RTT flight). */
    private fun serverClosesInItsFirstFlight(
        crypto: QuicCrypto,
        level: Int,
        frame: ByteArray,
    ): CorePair = watched(crypto).also { p -> p.onServerCreated = { it.testInjectFrames += level to frame } }

    /**
     * Steps until [c] drains ([atDraining] runs then), then through the rest of its period, timers included, to its end; the
     * end is reported once, by one [ConnectionEvent.Closed].
     */
    private fun drainToTheEnd(
        p: CorePair,
        atDraining: (ConnectionCore) -> Unit = {},
        c: () -> ConnectionCore?,
    ) {
        for (i in 0 until 40) {
            p.step()
            if (c()?.state == ConnectionState.Draining) break
            p.advance(5.milliseconds)
        }
        assertEquals(ConnectionState.Draining, c()?.state, "the peer's CONNECTION_CLOSE moved it to draining")
        atDraining(c()!!)
        for (i in 0 until 200) {
            if (c()?.state == ConnectionState.Closed) break
            p.advance(50.milliseconds)
            p.step()
        }
        assertEquals(ConnectionState.Closed, c()?.state, "the draining period ended")
        val events = if (c() === p.client) p.clientEvents else p.serverEvents
        assertEquals(1, events.count { it is ConnectionEvent.Closed }, "one Closed event: $events")
    }

    @Test fun negative_aCloseReplayedWithTheOneRttKeysInsidePollSendsNothingTls() {
        serverClosesInItsFirstFlight(ksl, 3, appClose).use { p ->
            val atDraining = { c: ConnectionCore ->
                // the poll that drained it kept the keys for the events it reported; the loop frees them right after it read
                // them (EndpointLoop's flush), not at a later poll the draining period may never bring
                assertTrue(!c.cryptoReleasedForTest, "the keys outlive the poll that drained it")
                c.releaseCryptoIfDraining()
                assertTrue(c.cryptoReleasedForTest, "draining: the keys are freed")
            }
            drainToTheEnd(p, atDraining) { p.client }
            val r = assertIs<QuicException.ConnectionLost.ApplicationClosed>(p.client.closedReason)
            assertEquals(136L, r.code)
        }
    }

    /**
     * Regression coverage over the Null provider, whose keys come at other steps than OpenSSL's: the CONNECTION_CLOSE in the
     * server's first 1-RTT packet does not reach the client inside a poll (this passes with the fix taken back), and the client
     * sends nothing after it either.
     */
    @Test fun negative_aOneRttCloseHeldForTheKeysSendsNothingNull() {
        serverClosesInItsFirstFlight(NullCryptoProvider, 3, appClose).use { p ->
            drainToTheEnd(p) { p.client }
            assertIs<QuicException.ConnectionLost.ApplicationClosed>(p.client.closedReason)
        }
    }

    @Test fun negative_aHandshakeLevelCloseSendsNothingTls() {
        serverClosesInItsFirstFlight(ksl, 2, transportClose).use { p ->
            drainToTheEnd(p) { p.client }
            assertIs<QuicException.ConnectionLost.TransportClosed>(p.client.closedReason)
        }
    }

    @Test fun negative_aHandshakeLevelCloseSendsNothingNull() {
        serverClosesInItsFirstFlight(NullCryptoProvider, 2, transportClose).use { p ->
            drainToTheEnd(p) { p.client }
            assertIs<QuicException.ConnectionLost.TransportClosed>(p.client.closedReason)
        }
    }

    /** The server's side: the client's CONNECTION_CLOSE rides with its Finished, in a 1-RTT packet held until the handshake ends. */
    @Test fun negative_aServerGivenTheCloseWithTheClientFinishedSendsNothing() {
        for (crypto in listOf(ksl, NullCryptoProvider)) {
            for ((level, frame) in listOf(3 to appClose, 2 to transportClose)) {
                watched(crypto).use { p ->
                    p.client.testInjectFrames += level to frame
                    drainToTheEnd(p) { p.server }
                    assertNotNull(p.server?.closedReason, "level $level")
                }
            }
        }
    }

    /**
     * Section 10.2.2: a closing endpoint that gets the peer's CONNECTION_CLOSE "MAY enter the draining state": it then stops
     * repeating its own (section 10.2.1 allows that only while closing) and the period ends when closing would have.
     */
    @Test fun negative_bothClosingAtOnceThenDrainingSendsNothing() {
        for (crypto in listOf(ksl, NullCryptoProvider)) {
            watched(crypto).use { p ->
                assertTrue(p.handshake())
                val s = assertNotNull(p.server)
                p.client.close(1, "c", p.now)
                s.close(2, "s", p.now)
                assertEquals(ConnectionState.Closing, p.client.state)
                val end = assertNotNull(p.client.timers.closeDeadline)
                drainToTheEnd(p) { p.client }
                assertTrue(p.now >= end, "draining ended no earlier than closing would have")
                assertEquals(1L, assertIs<QuicException.ConnectionLost.ApplicationClosed>(p.client.closedReason).code, "our reason")
                assertEquals(2L, assertIs<QuicException.ConnectionLost.ApplicationClosed>(s.closedReason).code)
            }
        }
    }

    /**
     * A held packet with the peer's CONNECTION_CLOSE ends the replay of the held ones, as it ends a datagram: the server's 0.5-RTT
     * packet held behind it (here a NEW_TOKEN that did not fit the first one) is not processed. It used to go through the frame
     * handlers of an open connection, the client draining already.
     */
    @Test fun negative_heldPacketsBehindAReplayedCloseAreNotProcessed() {
        for (crypto in listOf(ksl, NullCryptoProvider)) {
            watched(crypto).use { p ->
                // the CONNECTION_CLOSE padded to fill most of the first 1-RTT packet, then a NEW_TOKEN (RFC 9000 section 19.7) too
                // long for what is left of it
                val closeAndPadding = appClose + ByteArray(1000)
                val newToken = byteArrayOf(0x07, 0x41, 0x2c) + ByteArray(300) { 7 }
                p.onServerCreated = { s ->
                    s.testInjectFrames += 3 to closeAndPadding
                    s.testInjectFrames += 3 to newToken
                }
                // the server's 1-RTT datagrams overtake its Initial and Handshake ones: both are held for the keys
                for (i in 0 until 20) {
                    p.step()
                    if (p.toClient.any { it.bytes[0].toInt() and 0x80 == 0 }) break
                }
                assertTrue(p.server!!.testInjectFrames.isEmpty(), "both frames went out")
                val short = p.toClient.filter { it.bytes[0].toInt() and 0x80 == 0 }
                assertEquals(2, short.size, "the CONNECTION_CLOSE and the NEW_TOKEN in datagrams of their own")
                p.toClient.removeAll(short)
                p.toClient.addAll(0, short)
                drainToTheEnd(p) { p.client }
                assertIs<QuicException.ConnectionLost.ApplicationClosed>(p.client.closedReason)
                assertEquals(null, p.client.receivedTokens, "the NEW_TOKEN held behind the CONNECTION_CLOSE was taken")
                assertEquals(0, p.client.receiver.bufferedCount)
            }
        }
    }

    /** The idle timeout ends a connection silently (RFC 9000 section 10.1): no packet once the period passed, in either role. */
    @Test fun negative_idleTimeoutSendsNothingAfterwards() {
        watched(NullCryptoProvider).use { p ->
            assertTrue(p.handshake())
            p.filterToServer = { _, _ -> false }
            p.filterToClient = { _, _ -> false }
            for (i in 0 until 300) {
                if (p.client.state == ConnectionState.Closed && p.server?.state == ConnectionState.Closed) break
                p.advance(1.seconds)
                p.step()
            }
            assertEquals(ConnectionState.Closed, p.client.state)
            assertEquals(ConnectionState.Closed, p.server?.state)
            val after = p.sentToServer to p.sentToClient
            p.advance(10.seconds)
            p.step()
            assertEquals(after, p.sentToServer to p.sentToClient, "nothing after the idle close")
        }
    }
}
