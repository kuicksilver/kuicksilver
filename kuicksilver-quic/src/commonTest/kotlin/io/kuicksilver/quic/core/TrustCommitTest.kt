// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class)

package io.kuicksilver.quic.core

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TimeoutKind
import io.kuicksilver.tls.KslQuicCrypto
import io.kuicksilver.tls.SpkiSha256
import io.kuicksilver.tls.TlsException
import io.kuicksilver.tls.TofuStore
import io.kuicksilver.tls.TrustConfig
import io.kuicksilver.tls.refusalAlert
import kotlinx.coroutines.runBlocking
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * [ConnectionEvent.TrustCommitRequested]: a `TrustConfig.Tofu` client driven without `QuicEndpoint` cannot take a first contact
 * for a remembered one. The coroutine API's commit is in `TofuRuntimeTest`.
 */
class TrustCommitTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private class MapStore : TofuStore {
        val pins = HashMap<String, SpkiSha256>()
        var failWith: Throwable? = null

        override suspend fun get(name: String): SpkiSha256? = pins[name]

        override suspend fun put(
            name: String,
            pin: SpkiSha256,
        ) {
            failWith?.let { throw it }
            pins[name] = pin
        }
    }

    private val store = MapStore()

    private fun pair() = CorePair(clientTls = CoreFixtures.client(trust = TrustConfig.Tofu(store)), crypto = KslQuicCrypto)

    private fun CorePair.request() = clientEvents.filterIsInstance<ConnectionEvent.TrustCommitRequested>().singleOrNull()

    private fun CorePair.completed() = clientEvents.count { it is ConnectionEvent.HandshakeCompleted }

    private fun CorePair.untilRequested(): ConnectionEvent.TrustCommitRequested {
        assertTrue(runUntil { request() != null })
        return assertNotNull(request())
    }

    private fun commit(e: ConnectionEvent.TrustCommitRequested): Throwable? =
        runBlocking { runCatching { e.session.commitTrust() }.exceptionOrNull() }

    @Test fun aFirstContactCompletesOnceItsKeyIsStored() {
        pair().use { p ->
            val e = p.untilRequested()
            assertEquals(ConnectionState.Established, p.client.state)
            assertTrue(
                p.runUntil(limit = 1.seconds) { p.client.state == ConnectionState.Confirmed },
                "the wire does not wait for the store",
            )
            assertEquals(0, p.completed())
            assertEquals(0, store.pins.size)
            assertEquals(null, commit(e))
            assertEquals(1, store.pins.size)
            p.client.resumeTrustCommit(null, p.now)
            p.client.resumeTrustCommit(null, p.now)
            p.runUntil(limit = 20.seconds) { false } // past the handshake deadline
            assertEquals(1, p.completed())
            assertEquals(ConnectionState.Confirmed, p.client.state)
        }
        pair().use { p ->
            assertTrue(p.handshake(), "a server met before has nothing to store")
            assertEquals(null, p.request())
            p.client.resumeTrustCommit(IllegalStateException("nobody asked"), p.now)
            assertTrue(p.client.state == ConnectionState.Established || p.client.state == ConnectionState.Confirmed)
            assertEquals(1, p.completed())
        }
    }

    @Test fun negative_anAnswerWithoutACommitIsRefused() {
        pair().use { p ->
            p.untilRequested()
            val e = assertFailsWith<IllegalStateException> { p.client.resumeTrustCommit(null, p.now) }
            assertContains(e.message.orEmpty(), "commitTrust")
            p.step()
            assertEquals(0, p.completed())
        }
    }

    @Test fun negative_anUnansweredRequestEndsTheConnection() {
        pair().use { p ->
            p.untilRequested()
            assertTrue(p.runUntil(limit = 60.seconds) { p.closedReason(p.clientEvents) != null })
            val r = assertIs<QuicException.ConnectionLost.Timeout>(p.closedReason(p.clientEvents))
            assertEquals(TimeoutKind.Handshake, r.kind)
            assertContains(r.message.orEmpty(), "TrustCommitRequested")
            assertEquals(0, p.completed())
            assertTrue(p.runUntil(limit = 1.seconds) { p.closedReason(p.serverEvents) != null }, "the server is told")
            p.client.resumeTrustCommit(null, p.now) // too late: ignored
            p.step()
            assertEquals(0, p.completed())
            assertEquals(0, store.pins.size)
        }
    }

    @Test fun negative_anotherKeyStoredMeanwhileIsARefusedCertificate() {
        pair().use { p ->
            val e = p.untilRequested()
            store.pins["server.test"] = SpkiSha256(ByteArray(32) { 7 })
            val failure = assertIs<TlsException.Verify>(commit(e))
            p.client.resumeTrustCommit(failure, p.now)
            assertTrue(p.runUntil(limit = 1.seconds) { p.closedReason(p.serverEvents) != null })
            val r = assertIs<QuicException.ConnectionLost.TransportClosed>(p.closedReason(p.serverEvents))
            assertEquals(0x100L + p.client.tlsConfig.refusalAlert(failure.reason), r.code)
            assertEquals(0, p.completed())
        }
    }

    @Test fun negative_aStoreThatFailsEndsTheConnection() {
        pair().use { p ->
            val e = p.untilRequested()
            store.failWith = IllegalStateException("disk full")
            val failure = assertNotNull(commit(e))
            p.client.resumeTrustCommit(failure, p.now)
            p.step()
            assertSame(failure, assertIs<QuicException.ConnectionLost.Internal>(p.closedReason(p.clientEvents)).cause)
            assertTrue(p.runUntil(limit = 1.seconds) { p.closedReason(p.serverEvents) != null })
            assertEquals(1L, assertIs<QuicException.ConnectionLost.TransportClosed>(p.closedReason(p.serverEvents)).code)
            assertEquals(0, p.completed())
        }
    }
}
