// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.ksl
import io.kuicksilver.tls.TlsRole
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * A connection that fails for a reason of its own tells its peer: "Errors that result in the connection being unusable ... MUST be
 * signaled using a CONNECTION_CLOSE frame" (RFC 9000 section 11.1). The frame says INTERNAL_ERROR, the exception stays local.
 */
@OptIn(ExperimentalKuicksilverApi::class)
class InternalFailureTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val boom = IllegalStateException("the application's own text")

    private fun closes(events: List<ConnectionEvent>) = events.filterIsInstance<ConnectionEvent.Closed>().map { it.reason }

    private fun assertTold(events: List<ConnectionEvent>) {
        val r = assertIs<QuicException.ConnectionLost.TransportClosed>(closes(events).single())
        assertEquals(TransportError.INTERNAL_ERROR, r.code)
        assertEquals(Initiator.Peer, r.initiator)
        assertTrue("application" !in r.reason, "the exception's text stays local: ${r.reason}")
    }

    private fun assertEndsOnce(
        p: CorePair,
        core: () -> ConnectionCore,
        events: List<ConnectionEvent>,
    ) {
        assertSame(boom, assertIs<QuicException.ConnectionLost.Internal>(closes(events).single()).cause)
        // the closing period is over within 3 PTO (at most 3 s before an RTT sample); idle timeout: 30 s
        assertTrue(p.runUntil(limit = 5.seconds) { core().state == ConnectionState.Closed }, "${core().state}")
        assertEquals(1, closes(events).size)
    }

    /** Either side, once the handshake is confirmed. */
    @Test fun aFailureAfterTheHandshakeReachesThePeer() {
        for (role in TlsRole.entries) {
            val p = CorePair(crypto = ksl)
            p.use { _ ->
                assertTrue(p.runUntil { p.client.state == ConnectionState.Confirmed })
                val core = if (role == TlsRole.Client) p.client else p.server!!
                val (own, peer) = if (role == TlsRole.Client) p.clientEvents to p.serverEvents else p.serverEvents to p.clientEvents
                core.failInternal(boom, p.now)
                assertTrue(p.runUntil(limit = 1.seconds) { closes(peer).isNotEmpty() }, "$role: the peer was told")
                assertTold(peer)
                assertEndsOnce(p, { core }, own)
            }
        }
    }

    /** At any step of the handshake, whatever keys the failing side has by then: the peer learns of it, and long before its timers. */
    @Test fun aFailureDuringTheHandshakeReachesThePeer() {
        for (role in TlsRole.entries) {
            for (steps in 1..6) {
                val p = CorePair(crypto = ksl)
                p.use { _ ->
                    repeat(steps) {
                        p.step()
                        p.advance(5.milliseconds)
                    }
                    val core = if (role == TlsRole.Client) p.client else assertNotNull(p.server)
                    val (own, peer) = if (role == TlsRole.Client) p.clientEvents to p.serverEvents else p.serverEvents to p.clientEvents
                    core.failInternal(boom, p.now)
                    assertTrue(p.runUntil(limit = 2.seconds) { closes(peer).isNotEmpty() }, "$role after $steps steps: the peer was told")
                    val r = assertIs<QuicException.ConnectionLost.TransportClosed>(closes(peer).single())
                    assertEquals(TransportError.INTERNAL_ERROR, r.code)
                    assertEndsOnce(p, { core }, own)
                }
            }
        }
    }

    /** A second failure while the first one's close is under way (building the CONNECTION_CLOSE itself, say) ends the connection. */
    @Test fun negative_aFailureWhileClosingEndsTheConnectionAtOnce() {
        val p = CorePair(crypto = ksl)
        p.use { _ ->
            assertTrue(p.handshake())
            p.client.failInternal(boom, p.now)
            assertEquals(ConnectionState.Closing, p.client.state)
            p.client.failInternal(IllegalStateException("again"), p.now)
            assertEquals(ConnectionState.Closed, p.client.state)
            p.client.failInternal(IllegalStateException("and again"), p.now)
            assertEquals(ConnectionState.Closed, p.client.state)
            assertEquals(0, p.client.poll(p.batch, p.now), "nothing leaves a closed connection")
        }
    }

    /** A connection the peer closed says nothing more (RFC 9000 section 10.2.2), also when it fails then. */
    @Test fun negative_aFailureWhileDrainingSendsNothing() {
        val p = CorePair(crypto = ksl)
        p.use { _ ->
            assertTrue(p.handshake())
            p.server!!.close(0, "", p.now)
            assertTrue(p.runUntil(limit = 1.seconds) { p.client.state == ConnectionState.Draining })
            val sent = p.sentToServer
            p.client.failInternal(boom, p.now)
            assertEquals(ConnectionState.Closed, p.client.state)
            p.step()
            assertEquals(sent, p.sentToServer)
        }
    }
}
