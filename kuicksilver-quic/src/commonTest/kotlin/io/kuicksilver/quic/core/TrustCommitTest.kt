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
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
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
        var beforePut: suspend () -> Unit = {}

        override suspend fun get(name: String): SpkiSha256? = pins[name]

        override suspend fun put(
            name: String,
            pin: SpkiSha256,
        ) {
            beforePut()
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

    /** The caller logged the first failure or repeated the commit: only a commit that stored the key lets the connection complete. */
    @Test fun negative_aFailedCommitDoesNotCountAsOne() {
        pair().use { p ->
            val e = p.untilRequested()
            store.failWith = IllegalStateException("disk full")
            repeat(2) {
                assertNotNull(commit(e))
                assertFailsWith<IllegalStateException> { p.client.resumeTrustCommit(null, p.now) }
            }
            store.failWith = null
            assertEquals(null, commit(e))
            p.client.resumeTrustCommit(null, p.now)
            p.step()
            assertEquals(1, p.completed())
            assertEquals(1, store.pins.size)
        }
    }

    @Test fun negative_aRepeatedCommitDoesNotHideAMismatch() {
        pair().use { p ->
            val e = p.untilRequested()
            store.pins["server.test"] = SpkiSha256(ByteArray(32) { 7 })
            repeat(2) { assertIs<TlsException.Verify>(commit(e)) }
            assertFailsWith<IllegalStateException> { p.client.resumeTrustCommit(null, p.now) }
            p.step()
            assertEquals(0, p.completed())
        }
    }

    /** An answer while the store still writes: the commit is under way, not done. */
    @Test fun negative_anAnswerBeforeTheStoreReturnedIsRefused(): Unit =
        runBlocking {
            val writing = CompletableDeferred<Unit>()
            val gate = CompletableDeferred<Unit>()
            store.beforePut = {
                writing.complete(Unit)
                gate.await()
            }
            pair().use { p ->
                val e = p.untilRequested()
                val committing = launch { e.session.commitTrust() }
                withTimeout(10.seconds) { writing.await() }
                assertFailsWith<IllegalStateException> { p.client.resumeTrustCommit(null, p.now) }
                p.step()
                assertEquals(0, p.completed())
                gate.complete(Unit)
                withTimeout(10.seconds) { committing.join() }
                p.client.resumeTrustCommit(null, p.now)
                p.step()
                assertEquals(1, p.completed())
            }
        }

    /** The connection is not trusted yet: nothing of the application goes to the server. What the server sends can be read. */
    @Test fun negative_noStreamIsOpenedOrWrittenBeforeTheAnswer() {
        pair().use { p ->
            val e = p.untilRequested()
            val server = assertNotNull(p.server)
            val pushed = server.openStream(bidi = true)
            val data = "hello".encodeToByteArray()
            assertEquals(data.size, server.writeStream(pushed, data, 0, data.size, fin = false))
            assertTrue(p.runUntil(limit = 1.seconds) { p.clientEvents.any { it is ConnectionEvent.StreamReadable } })
            val calls =
                listOf(
                    { p.client.openStream(bidi = true) },
                    { p.client.openStream(bidi = false) },
                    { p.client.writeStream(pushed, data, 0, data.size, fin = true).toLong() },
                )
            for (call in calls) {
                assertContains(assertFailsWith<IllegalStateException> { call() }.message.orEmpty(), "TrustCommitRequested")
            }
            p.runUntil(limit = 1.seconds) { false }
            assertTrue(p.serverEvents.none { it is ConnectionEvent.StreamOpened || it is ConnectionEvent.StreamReadable })
            val into = ByteArray(16)
            assertEquals(data.size, p.client.readStream(pushed, into, 0, into.size))
            assertEquals(null, commit(e))
            p.client.resumeTrustCommit(null, p.now)
            assertEquals(0, p.client.openStream(bidi = true), "the first stream of the client: no refused call used up an ID")
            assertEquals(data.size, p.client.writeStream(pushed, data, 0, data.size, fin = true))
            assertTrue(p.runUntil(limit = 1.seconds) { p.serverEvents.any { it is ConnectionEvent.StreamReadable } })
        }
    }

    /** A connection that ended in the meantime answers as every ended one does. */
    @Test fun anEndedConnectionNamesNoRequest() {
        pair().use { p ->
            p.untilRequested()
            p.client.close(0, "changed my mind", p.now)
            assertEquals(-1, p.client.openStream(bidi = true))
            assertEquals(0, p.client.writeStream(0, ByteArray(1), 0, 1, fin = true))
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
