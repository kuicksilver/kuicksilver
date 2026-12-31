// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TestCerts
import io.kuicksilver.quic.ksl
import io.kuicksilver.testkit.beforeNextLook
import io.kuicksilver.testkit.virtualTest
import io.kuicksilver.tls.SpkiSha256
import io.kuicksilver.tls.TofuStore
import io.kuicksilver.tls.TrustConfig
import io.kuicksilver.tls.VerifyReason
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration.Companion.seconds

/**
 * `TrustConfig.Tofu` over QUIC through the connection runtime: the key of a first contact is stored before `connect` returns,
 * so a connection the application closes at once (and its endpoint with it) still leaves its pin, a later server with another
 * key under the same name fails with `PinMismatch`, and a store that fails fails the connection, as over TCP. The first runtime
 * committed in a coroutine of the endpoint's scope after `connect` had returned: closing the endpoint could cancel it.
 */
@OptIn(ExperimentalKuicksilverApi::class, kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
class TofuRuntimeTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** A store whose `put` waits for [gate] once [entered] says it was called. */
    private class GatedStore : TofuStore {
        // written by the commit's coroutine, read by the test's thread: an immutable map behind an atomic reference
        private val pins = io.kuicksilver.native.SharedMap<String, SpkiSha256>()
        val m: Map<String, SpkiSha256> get() = pins.load()
        val entered = CompletableDeferred<Unit>()
        val gate = CompletableDeferred<Unit>()
        var failWith: Throwable? = null
        var hang = false

        /** The store finishes only once its call was cancelled (the deadline fired), without a suspension point after. */
        var finishAtTheDeadline = false

        override suspend fun get(name: String): SpkiSha256? = m[name]

        override suspend fun put(
            name: String,
            pin: SpkiSha256,
        ) {
            entered.complete(Unit)
            if (hang) kotlinx.coroutines.awaitCancellation()
            if (finishAtTheDeadline) {
                // suspended once first: a block that never suspends runs undispatched, and withTimeoutOrNull keeps the
                // result of such a block whatever the timeout; the race is a block resumed by its dispatcher
                kotlinx.coroutines.yield()
                val job = kotlin.coroutines.coroutineContext[kotlinx.coroutines.Job]!!
                // a wait the cancellation cannot stop: the store returns after the deadline fired
                withContext(NonCancellable) { withTimeout(10.seconds) { while (job.isActive) beforeNextLook() } }
            } else {
                gate.await()
            }
            failWith?.let { throw it }
            while (true) {
                val old = pins.load()
                if (pins.compareAndSet(old, old + (name to pin))) break
            }
        }
    }

    private fun clientConfig(store: TofuStore) = QuicClientConfig.Builder(CoreFixtures.client(trust = TrustConfig.Tofu(store))).build()

    private fun Throwable.chain(): Sequence<Throwable> = generateSequence(this) { it.cause }

    /**
     * The runtime bounds the commit itself: the core's own deadline for an unanswered [io.kuicksilver.quic.ConnectionEvent.TrustCommitRequested]
     * must be off, or it would end a connection whose key was stored once the handshake timeout passed.
     */
    @Test fun aFirstContactThatWasStoredKeepsNoHandshakeDeadline(): Unit =
        runBlocking {
            val store = GatedStore().also { it.gate.complete(Unit) }
            val p = ApiPair.open(crypto = ksl)
            try {
                withTimeout(10.seconds) { p.client.connect(p.server.localAddress, clientConfig(store)) }
                assertEquals(1, store.m.size)
                val loop = p.client as io.kuicksilver.quic.runtime.EndpointLoop
                withContext(loop.dispatcher) {
                    val core =
                        loop.runtimes.values
                            .single()
                            .core
                    assertFalse(core.trustCommitAwaited)
                }
            } finally {
                p.close()
            }
        }

    @Test fun negative_aConnectionClosedAtOncePinsItsKeyAndAnotherKeyIsRefused(): Unit =
        runBlocking {
            val store = GatedStore()
            val first = ApiPair.open(crypto = ksl)
            try {
                coroutineScope {
                    val accepted = async { first.server.accept() }
                    val connect = async { first.client.connect(first.server.localAddress, clientConfig(store)) }
                    withTimeout(10.seconds) { store.entered.await() }
                    // the loop task that asked the store has ended (its handshake event is processed): with the key not stored
                    // yet, the handshake must not be complete, so that connect cannot return and the application cannot close
                    val loop = first.client as io.kuicksilver.quic.runtime.EndpointLoop
                    val handshaken =
                        withContext(loop.dispatcher) {
                            loop.runtimes.values
                                .single()
                                .isHandshakeComplete
                        }
                    assertFalse(handshaken, "the handshake completed while the store still held the key")
                    assertFalse(connect.isCompleted, "connect returned before the key was stored")
                    store.gate.complete(Unit)
                    val c = withTimeout(10.seconds) { connect.await() }
                    // the application closes at once, the endpoint with it: the pin is already there
                    c.close()
                    first.client.closeAndJoin()
                    accepted.cancel()
                }
            } finally {
                first.close()
            }
            assertEquals(setOf("server.test"), store.m.keys, "the first contact left its pin")
            // another server under the same name, with another key
            val second =
                ApiPair.open(
                    crypto = ksl,
                    serverTls = CoreFixtures.server(chain = listOf(TestCerts.serverOtherKey), key = TestCerts.serverOtherKeyKey),
                )
            try {
                val e =
                    runCatching { withTimeout(10.seconds) { second.client.connect(second.server.localAddress, clientConfig(store)) } }
                        .exceptionOrNull() ?: fail("a server with another key was accepted")
                assertTrue(
                    e.chain().any { (it as? io.kuicksilver.tls.TlsException.Verify)?.reason is VerifyReason.PinMismatch } ||
                        e.chain().any { it.message?.contains("PinMismatch") == true },
                    "refused with PinMismatch: $e",
                )
            } finally {
                second.close()
            }
        }

    @Test fun negative_aStoreThatFailsFailsTheConnection(): Unit =
        runBlocking {
            val store = GatedStore().also { it.gate.complete(Unit) }
            val boom = IllegalStateException("store unavailable")
            store.failWith = boom
            val p = ApiPair.open(crypto = ksl)
            try {
                val e =
                    runCatching { withTimeout(10.seconds) { p.client.connect(p.server.localAddress, clientConfig(store)) } }
                        .exceptionOrNull()
                assertNotNull(e, "the connection did not fail with its store")
                assertTrue(e is QuicException.ConnectionLost && e.chain().any { it === boom }, "failed with the store's error: $e")
                assertTrue(store.m.isEmpty())
            } finally {
                p.close()
            }
        }

    /** A store that never answers holds the handshake for its timeout at most: the call is cancelled and connect fails. */
    @Test fun negative_aStoreThatNeverAnswersEndsAtTheHandshakeTimeout(): Unit =
        virtualTest {
            val store = GatedStore().also { it.hang = true }
            val p = ApiPair.open(crypto = ksl)
            try {
                val config =
                    QuicClientConfig
                        .Builder(CoreFixtures.client(trust = TrustConfig.Tofu(store)))
                        .apply { quic = io.kuicksilver.quic.quicConfig { handshakeTimeout = 1.seconds } }
                        .build()
                val began = elapsed
                val e = runCatching { withTimeout(10.seconds) { p.client.connect(p.server.localAddress, config) } }.exceptionOrNull()
                assertTrue(store.entered.isCompleted, "the store was asked")
                val t = assertIs<QuicException.ConnectionLost.Timeout>(e, "failed at the handshake timeout: $e")
                assertEquals(io.kuicksilver.quic.TimeoutKind.Handshake, t.kind)
                assertEquals(1.seconds, elapsed - began)
                assertTrue(store.m.isEmpty())
            } finally {
                p.close()
            }
        }

    /**
     * The commit's deadline fires while the store is writing the key, and the store then returns: the key is stored, so the
     * outcome is "committed": connect succeeds. A `withTimeoutOrNull` there dropped the returned result and failed the
     * connection with a handshake timeout although its pin was written. Deterministic: the store returns only after its call
     * was cancelled (the deadline is the 1 s handshake timeout).
     */
    @Test fun negative_aStoreThatFinishesAsTheDeadlineFiresCommits(): Unit =
        virtualTest {
            val store = GatedStore().also { it.finishAtTheDeadline = true }
            val p = ApiPair.open(crypto = ksl)
            try {
                val config =
                    QuicClientConfig
                        .Builder(CoreFixtures.client(trust = TrustConfig.Tofu(store)))
                        .apply { quic = io.kuicksilver.quic.quicConfig { handshakeTimeout = 1.seconds } }
                        .build()
                val began = elapsed
                val c = withTimeout(20.seconds) { p.client.connect(p.server.localAddress, config) }
                try {
                    assertTrue(elapsed - began >= 1.seconds, "the deadline had fired: ${elapsed - began}")
                    assertTrue(store.entered.isCompleted, "the store was asked")
                    assertEquals(setOf("server.test"), store.m.keys, "the key was stored")
                    assertTrue(c.isHandshakeComplete, "the handshake completed")
                } finally {
                    c.close()
                }
            } finally {
                p.close()
            }
        }

    /**
     * Another connection stored its key between this one's verification and its completion: the first key seen for the name is
     * that one, so this connection is refused as one whose chain is refused, with the TLS alert (RFC 9001 section 4.8), and
     * the store keeps what it has.
     */
    @Test fun negative_aConnectionWithAnotherKeyThanTheOneStoredMeanwhileIsRefused(): Unit =
        runBlocking {
            val others = SpkiSha256.parse("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            for (generic in listOf(false, true)) {
                val looks = kotlin.concurrent.atomics.AtomicInt(0)
                val store =
                    object : TofuStore {
                        override suspend fun get(name: String): SpkiSha256? = if (looks.fetchAndAdd(1) == 0) null else others

                        override suspend fun put(
                            name: String,
                            pin: SpkiSha256,
                        ) = error("the stored key was replaced")
                    }
                val p = ApiPair.open(crypto = ksl)
                try {
                    val tls = CoreFixtures.client(trust = TrustConfig.Tofu(store)) { expert { genericAlerts = generic } }
                    val accepted = async { runCatching { p.server.accept() } }
                    val e =
                        runCatching {
                            withTimeout(10.seconds) { p.client.connect(p.server.localAddress, QuicClientConfig.Builder(tls).build()) }
                        }.exceptionOrNull()
                    val lost = assertIs<QuicException.ConnectionLost.TransportClosed>(e, "refused: $e")
                    assertEquals(
                        io.kuicksilver.quic.TransportError
                            .crypto(if (generic) 40 else 42),
                        lost.code,
                    )
                    val verify = assertIs<io.kuicksilver.tls.TlsException.Verify>(lost.cause)
                    assertIs<VerifyReason.PinMismatch>(verify.reason)
                    // the server learns it at once: its connection ends with the alert, not at the idle timeout
                    val served = withTimeout(10.seconds) { accepted.await() }.getOrThrow()
                    val end = withTimeout(10.seconds) { served.closed.await() }
                    assertEquals(lost.code, assertIs<QuicException.ConnectionLost.TransportClosed>(end, "$end").code)
                } finally {
                    p.close()
                }
            }
        }

    /**
     * RFC 9000 section 10.2: the closing state lasts at least three PTOs. A slow store names another key long after the
     * connection's last packet: the period counts from the refusal, not from that packet, or the CONNECTION_CLOSE would not be
     * repeated for a server that missed it.
     */
    @Test fun negative_theClosingPeriodStartsWhenTheStoreRefuses(): Unit =
        runBlocking {
            val others = SpkiSha256.parse("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            val p = ApiPair.open(crypto = ksl)
            try {
                val loop = p.client as io.kuicksilver.quic.runtime.EndpointLoop
                var core: io.kuicksilver.quic.ConnectionCore? = null
                var answered: io.kuicksilver.quic.TimeMark? = null
                val store =
                    object : TofuStore {
                        override suspend fun get(name: String): SpkiSha256? {
                            if (core == null) {
                                core =
                                    withContext(loop.dispatcher) {
                                        loop.runtimes.values
                                            .single()
                                            .core
                                    }
                                return null
                            }
                            answered = loop.now()
                            return others
                        }

                        override suspend fun put(
                            name: String,
                            pin: SpkiSha256,
                        ) = error("the stored key was replaced")
                    }
                val refused = runCatching { withTimeout(10.seconds) { p.client.connect(p.server.localAddress, clientConfig(store)) } }
                assertIs<QuicException.ConnectionLost.TransportClosed>(refused.exceptionOrNull())
                withContext(loop.dispatcher) {
                    val timers = assertNotNull(core).timers
                    val end = assertNotNull(timers.closeDeadline)
                    assertTrue(end >= assertNotNull(answered) + assertNotNull(timers.closePto) * 3, "the period began before the refusal")
                }
            } finally {
                p.close()
            }
        }

    /**
     * RFC 9000 section 11.1: "Errors that result in the connection being unusable ... MUST be signaled using a CONNECTION_CLOSE
     * frame". The server completed its handshake with the client's Finished, before the client's store answered: it learns that
     * the client gave the connection up from a CONNECTION_CLOSE, whose reason names nothing of the client's store.
     */
    private fun theServerLearns(
        store: GatedStore,
        timeout: kotlin.time.Duration? = null,
    ) = virtualTest {
        // no idle timeout: nothing but the CONNECTION_CLOSE ends the server's connection
        val p = ApiPair.open(crypto = ksl, serverQuic = io.kuicksilver.quic.quicConfig { maxIdleTimeout = null })
        try {
            withTimeout(20.seconds) {
                coroutineScope {
                    val accepted = async { p.server.accept() }
                    val config =
                        QuicClientConfig
                            .Builder(CoreFixtures.client(trust = TrustConfig.Tofu(store)))
                            .apply {
                                quic =
                                    io.kuicksilver.quic.quicConfig {
                                        maxIdleTimeout = null
                                        timeout?.let { handshakeTimeout = it }
                                    }
                            }.build()
                    val connect = async { runCatching { p.client.connect(p.server.localAddress, config) } }
                    val s = accepted.await()
                    store.gate.complete(Unit)
                    val e = connect.await().exceptionOrNull()
                    if (timeout == null) {
                        assertIs<QuicException.ConnectionLost.Internal>(e)
                        assertTrue(e.chain().any { it === store.failWith }, "the client keeps the store's error: $e")
                    } else {
                        assertEquals(io.kuicksilver.quic.TimeoutKind.Handshake, assertIs<QuicException.ConnectionLost.Timeout>(e).kind)
                    }
                    val r = assertIs<QuicException.ConnectionLost.TransportClosed>(s.closed.await())
                    assertEquals(io.kuicksilver.quic.TransportError.INTERNAL_ERROR, r.code)
                    assertEquals(io.kuicksilver.quic.Initiator.Peer, r.initiator)
                    assertFalse(r.reason.contains("store"), "nothing of the client's store on the wire: ${r.reason}")
                }
            }
        } finally {
            p.close()
        }
    }

    @Test fun negative_theServerLearnsOfAStoreThatFailed(): Unit =
        theServerLearns(GatedStore().also { it.failWith = IllegalStateException("store unavailable") })

    @Test fun negative_theServerLearnsOfAStoreThatNeverAnswered(): Unit =
        theServerLearns(GatedStore().also { it.hang = true }, timeout = 1.seconds)
}
