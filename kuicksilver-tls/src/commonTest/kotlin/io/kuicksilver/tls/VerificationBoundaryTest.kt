// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class, InternalKuicksilverApi::class)

package io.kuicksilver.tls

import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * The code that decides trust and is not the library's (the platform's verifier, an application's [CertificateVerifier],
 * [TofuStore] and `sniSelector`) sits behind one boundary: whatever it throws ends the handshake with an alert (RFC 9846
 * section 4.5.2.4, section 6.2) and a [TlsException], never with the foreign exception, and a [CancellationException] of
 * its own (a timeout inside it) is no cancellation of the caller. What it does before the first flight (the verification
 * of a cached session's chain) and after the last one (the store of a first contact) is under the handshake's deadline too.
 */
class VerificationBoundaryTest {
    private val caches = TestCaches()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    @BeforeTest fun load() {
        KslLoader.ensureLoaded()
        runBlocking { SessionCache.Default.clear() }
    }

    @AfterTest fun close() {
        scope.cancel()
        caches.close()
    }

    private class Down : RuntimeException("verifier down")

    private fun verifier(decide: suspend (List<Certificate>) -> VerifyResult) = TrustConfig.Custom { chain, _, _ -> decide(chain) }

    /** The client fails with the refusal and the server reads its certificate alert (certificate_unknown, 46). */
    private fun refusedWithAnAlert(trust: TrustConfig) =
        runBlocking {
            val (cd, sd) = connect(TcpFixtures.client { this.trust = trust }, TcpFixtures.server(), clientCache = caches.new())
            val e = assertFailsWith<TlsException.Verify> { withTimeout(10.seconds) { cd.await() } }
            assertIs<VerifyReason.Custom>(e.reason)
            val alert =
                assertFailsWith<TlsException.AlertReceived> {
                    withTimeout(10.seconds) {
                        val s = sd.await()
                        try {
                            s.input.readExactly(1) // TLS 1.3: the server finished first and reads the alert here
                        } finally {
                            s.close()
                        }
                    }
                }
            assertEquals(46, alert.code)
        }

    @Test fun negative_aVerifierThatThrowsIsARefusalWithItsAlert() = refusedWithAnAlert(verifier { throw Down() })

    @Test fun negative_aVerifiersOwnCancellationIsARefusalNotACancellation() =
        refusedWithAnAlert(verifier { throw CancellationException("the verifier's own") })

    @Test fun negative_aVerifiersInnerTimeoutIsARefusalNotACancellation() =
        refusedWithAnAlert(verifier { withTimeout(1.milliseconds) { awaitCancellation() } })

    @Test fun negative_anErrorFromAVerifierIsARefusal() = refusedWithAnAlert(verifier { throw NotImplementedError("not yet") })

    @Test fun negative_aStoreWhoseLookupThrowsIsARefusalWithItsAlert() =
        refusedWithAnAlert(
            TrustConfig.Tofu(
                object : TofuStore {
                    override suspend fun get(name: String): SpkiSha256? = throw Down()

                    override suspend fun put(
                        name: String,
                        pin: SpkiSha256,
                    ) = Unit
                },
            ),
        )

    /** The caller's own cancellation is still one: it is not turned into a refusal. */
    @Test fun aCallerCancelledInsideItsVerifierIsCancelled() =
        runBlocking {
            val entered = CompletableDeferred<Unit>()
            val pair = ChannelPair()
            val config =
                TcpFixtures.client {
                    trust =
                        verifier {
                            entered.complete(Unit)
                            awaitCancellation()
                        }
                }
            var seen: Throwable? = null
            val server = scope.launch { runCatching { TlsConnection.server(pair.serverIn, pair.serverOut, TcpFixtures.server()) } }
            val client =
                scope.launch {
                    try {
                        TlsConnection.client(pair.clientIn, pair.clientOut, config, EmptyCoroutineContext, caches.new())
                    } catch (t: Throwable) {
                        seen = t
                        throw t
                    }
                }
            withTimeout(10.seconds) { entered.await() }
            withTimeout(10.seconds) { client.cancelAndJoin() }
            assertIs<CancellationException>(seen)
            server.cancel()
        }

    /** A full handshake under [client], with its ticket in [cache] when this returns. */
    private suspend fun fullHandshake(
        client: TlsConfig,
        cache: SessionCache,
    ) = fullHandshake(client, cache, connect(client, TcpFixtures.server(), clientCache = cache))

    /** As above, over the handshakes a test has started. */
    private suspend fun fullHandshake(
        client: TlsConfig,
        cache: SessionCache,
        started: Pair<Deferred<TlsConnection>, Deferred<TlsConnection>>,
    ) {
        val (cd, sd) = started
        val c = withTimeout(10.seconds) { cd.await() }
        val s = withTimeout(10.seconds) { sd.await() }
        assertFalse(c.sessionReused)
        s.output.writeFully(byteArrayOf(1))
        s.output.flush()
        // the tickets travel before the byte, and the session stores each before it hands on what follows it
        withTimeout(10.seconds) { c.input.readExactly(1) }
        assertTrue(cache.peek(SessionCache.key(client.serverName, "server.test", client.trust, client.identity)), "a ticket is cached")
        c.close()
        s.close()
    }

    /** The alert the server's handshake with a refusing client ended with. */
    private suspend fun Deferred<TlsConnection>.alert(): Int =
        assertFailsWith<TlsException.AlertReceived> { withTimeout(10.seconds) { await() } }.code

    /**
     * A cached session is offered only once its server's chain passed the verifier again: before it, while the server can
     * still be told. A verifier that throws there leaves the session unused, and refuses the full handshake with its alert.
     */
    @Test fun negative_aVerifierThatThrowsOnAResumptionIsARefusalWithItsAlert(): Unit =
        runBlocking {
            var fail = false
            var asked = 0
            val client =
                TcpFixtures.client {
                    trust =
                        verifier {
                            asked++
                            if (fail) throw Down() else VerifyResult.Accepted(it)
                        }
                }
            val cache = caches.new()
            fullHandshake(client, cache)
            fail = true
            asked = 0
            val before = cache.size()
            val (cd, sd) = connect(client, TcpFixtures.server(), clientCache = cache)
            val e = assertFailsWith<TlsException.Verify> { withTimeout(10.seconds) { cd.await() } }
            assertIs<VerifyReason.Custom>(e.reason)
            assertEquals(46, sd.alert())
            assertEquals(2, asked, "the cached chain, then the server's own")
            assertEquals(before - 1, cache.size(), "the refused session is gone")
        }

    /** A chain the verifier no longer accepts is not resumed; the server's own certificate then decides. */
    @Test fun negative_aSessionWhoseChainIsNoLongerTrustedIsNotOffered(): Unit =
        runBlocking {
            var refuseNext = false
            val client =
                TcpFixtures.client {
                    trust =
                        verifier {
                            if (refuseNext) {
                                refuseNext = false
                                VerifyResult.Rejected(VerifyReason.Revoked)
                            } else {
                                VerifyResult.Accepted(it)
                            }
                        }
                }
            val cache = caches.new()
            fullHandshake(client, cache)
            refuseNext = true
            val (cd, sd) = connect(client, TcpFixtures.server(), clientCache = cache)
            val c = withTimeout(10.seconds) { cd.await() }
            val s = withTimeout(10.seconds) { sd.await() }
            assertFalse(c.sessionReused || s.sessionReused, "a full handshake")
            c.close()
            s.close()
        }

    /** One that is accepted is offered, and its chain is asked about once. */
    @Test fun aSessionWhoseChainIsStillTrustedIsResumed(): Unit =
        runBlocking {
            var asked = 0
            val client =
                TcpFixtures.client {
                    trust =
                        verifier {
                            asked++
                            VerifyResult.Accepted(it)
                        }
                }
            val cache = caches.new()
            fullHandshake(client, cache)
            asked = 0
            val (cd, sd) = connect(client, TcpFixtures.server(), clientCache = cache)
            val c = withTimeout(10.seconds) { cd.await() }
            val s = withTimeout(10.seconds) { sd.await() }
            assertTrue(c.sessionReused && s.sessionReused)
            assertEquals(1, asked)
            assertEquals(Certificate(TestCerts.server), c.peerCertificates[0])
            c.close()
            s.close()
        }

    /** One that waits (a responder that never answers) ends at the handshake's deadline. */
    @Test fun negative_aVerifierThatHangsOnAResumptionEndsAtTheHandshakeDeadline(): Unit =
        virtualTest {
            var hang = false
            val client =
                TcpFixtures.client {
                    handshakeTimeout = 2.seconds
                    trust = verifier { if (hang) awaitCancellation() else VerifyResult.Accepted(it) }
                }
            val cache = caches.new()
            fullHandshake(client, cache, connectInVirtualTime(client, TcpFixtures.server(), cache))
            hang = true
            val session = assertNotNull(cache.take(cache.keyOf(client)))
            cache.put(cache.keyOf(client), session)
            val from = elapsed
            val (cd, sd) = connectInVirtualTime(client, TcpFixtures.server(), cache)
            val e = assertFailsWith<TlsException.Protocol> { cd.await() }
            assertTrue(e.isHandshakeTimeout, "$e")
            assertEquals(2.seconds, elapsed - from, "the handshake ends as its deadline is over")
            assertTrue(e.isSilentPeerTimeout, "the server was asked nothing: nothing of it is on its way")
            assertTrue(session.closed, "the session that was not offered is released")
            assertIs<TlsException>(runCatching { sd.await() }.exceptionOrNull())
        }

    /** A caller cancelled while its verifier looks at a cached chain is cancelled, and the session is released. */
    @Test fun aCallerCancelledWhileACachedChainIsVerifiedIsCancelled(): Unit =
        runBlocking {
            val entered = CompletableDeferred<Unit>()
            var hang = false
            val client =
                TcpFixtures.client {
                    trust =
                        verifier {
                            if (hang) {
                                entered.complete(Unit)
                                awaitCancellation()
                            }
                            VerifyResult.Accepted(it)
                        }
                }
            val cache = caches.new()
            fullHandshake(client, cache)
            hang = true
            val session = assertNotNull(cache.take(cache.keyOf(client)))
            cache.put(cache.keyOf(client), session)
            val pair = ChannelPair()
            var seen: Throwable? = null
            val call =
                scope.launch {
                    try {
                        TlsConnection.client(pair.clientIn, pair.clientOut, client, EmptyCoroutineContext, cache)
                    } catch (t: Throwable) {
                        seen = t
                        throw t
                    }
                }
            withTimeout(10.seconds) { entered.await() }
            withTimeout(10.seconds) { call.cancelAndJoin() }
            assertIs<CancellationException>(seen)
            assertTrue(session.closed, "the session that was not offered is released")
            assertTrue(pair.clientOut.isClosedForWrite)
        }

    private fun SessionCache.keyOf(client: TlsConfig) = SessionCache.key(client.serverName, "server.test", client.trust, client.identity)

    /**
     * A Tofu key taken from a cached chain is not remembered once the server's own certificate was verified: that verdict
     * replaces the first one, whatever the store knew at either time.
     */
    @Test fun negative_aKeyOfAChainThatWasNotUsedIsNotRemembered(): Unit =
        runBlocking {
            val old = Certificate(TestCerts.server)
            val current = Certificate(TestCerts.serverOtherKey)
            var known: SpkiSha256? = null
            val config =
                TcpFixtures.client {
                    trust =
                        TrustConfig.Tofu(
                            object : TofuStore {
                                override suspend fun get(name: String): SpkiSha256? = known

                                override suspend fun put(
                                    name: String,
                                    pin: SpkiSha256,
                                ) = error("a key was stored")
                            },
                        )
                }
            val v = Verification(config)
            val host = HostName.normalize("server.test")
            assertIs<VerifyResult.Accepted>(v.verify(listOf(old), host))
            assertTrue(v.trustPending, "a first contact")
            known = current.spkiSha256 // another connection's
            assertIs<VerifyResult.Accepted>(v.verify(listOf(current), host))
            assertFalse(v.trustPending)
            v.commitTrust()
        }

    private class Store(
        val onPut: suspend () -> Unit,
    ) : TofuStore {
        override suspend fun get(name: String): SpkiSha256? = null

        override suspend fun put(
            name: String,
            pin: SpkiSha256,
        ) = onPut()
    }

    @Test fun negative_aStoreThatHangsEndsAtTheHandshakeDeadline() =
        virtualTest {
            val client =
                TcpFixtures.client {
                    handshakeTimeout = 2.seconds
                    trust = TrustConfig.Tofu(Store { awaitCancellation() })
                }
            val (cd, sd) = connectInVirtualTime(client, TcpFixtures.server(), caches.new())
            val e = assertFailsWith<TlsException.Protocol> { cd.await() }
            assertTrue(e.isHandshakeTimeout, "$e")
            assertEquals(2.seconds, elapsed, "the handshake ends as its deadline is over")
            sd.closeIfMade()
        }

    @Test fun negative_aStoresOwnCancellationFailsTheConnectionAsATlsFailure() =
        runBlocking {
            val own = CancellationException("the store's own")
            val (cd, sd) =
                connect(
                    TcpFixtures.client { trust = TrustConfig.Tofu(Store { throw own }) },
                    TcpFixtures.server(),
                    clientCache = caches.new(),
                )
            val e = assertFailsWith<TlsException.Protocol> { withTimeout(10.seconds) { cd.await() } }
            assertSame(own, e.cause)
            sd.closeIfMade()
        }

    /** The server reads `sniSelector failed` with the application's failure as the cause; the client, internal_error (80). */
    private fun selectorFailure(thrown: Throwable) =
        runBlocking {
            val server = TcpFixtures.server { sniSelector = { throw thrown } }
            val (cd, sd) = connect(TcpFixtures.client(), server, clientCache = caches.new())
            val e = assertFailsWith<TlsException.Protocol> { withTimeout(10.seconds) { sd.await() } }
            assertSame(thrown, e.cause)
            assertFalse(thrown.message!! in e.message!!, "the application's text stays in the cause")
            val alert = assertFailsWith<TlsException.AlertReceived> { withTimeout(10.seconds) { cd.await() } }
            assertEquals(80, alert.code)
        }

    @Test fun negative_aSelectorThatThrowsEndsWithInternalError() = selectorFailure(IllegalStateException("selector down"))

    @Test fun negative_aSelectorsOwnCancellationEndsWithInternalError() = selectorFailure(CancellationException("the selector's own"))

    @Test fun negative_aChainIsNotReusedWhenTheVerifierThrows(): Unit =
        runBlocking {
            val config = TcpFixtures.client { trust = verifier { throw Down() } }
            val r = config.verifyForReuse(listOf(Certificate(TestCerts.server)))
            assertIs<VerifyReason.Custom>(assertIs<VerifyResult.Rejected>(r).reason)
            val own = TcpFixtures.client { trust = verifier { throw CancellationException("the verifier's own") } }
            assertIs<VerifyResult.Rejected>(own.verifyForReuse(listOf(Certificate(TestCerts.server))))
        }

    @Test fun negative_aQuicTicketIsDroppedWhenTheVerifierThrows() =
        runBlocking {
            val cache = caches.new()
            val config = Fixtures.client(trust = verifier { throw Down() })
            val e = SessionCache.Entry(0L, listOf(Fixtures.testCa), emptyList())
            cache.putQuic(config, QuicSessionTicket(e))
            assertNull(cache.takeQuic(config), "a ticket whose chain cannot be verified again is not resumed")
            assertTrue(e.closed)
        }

    /** The platform's verifier is behind the same boundary, whatever an actual throws. */
    @Test fun negative_aPlatformVerifierThatThrowsIsARefusal(): Unit =
        runBlocking {
            val config = TcpFixtures.client { trust = TrustConfig.Platform }
            val v = Verification(config) { _, _, _, _ -> throw Down() }
            val r = v.verify(listOf(Certificate(TestCerts.server)), HostName.normalize("server.test"))
            assertIs<VerifyReason.Custom>(assertIs<VerifyResult.Rejected>(r).reason)
            // twice: a refusal leaves nothing behind
            assertIs<VerifyResult.Rejected>(v.verify(listOf(Certificate(TestCerts.server)), HostName.normalize("server.test")))
            assertFalse(v.trustPending)
            // and its own cancellation, under a caller that is not cancelled
            val own = Verification(config) { _, _, _, _ -> throw CancellationException("the platform's own") }
            assertIs<VerifyResult.Rejected>(
                withTimeoutOrNull(10.seconds) { own.verify(listOf(Certificate(TestCerts.server)), HostName.normalize("server.test")) },
            )
        }
}
