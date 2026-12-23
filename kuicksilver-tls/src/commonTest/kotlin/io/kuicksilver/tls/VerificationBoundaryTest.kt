// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class, InternalKuicksilverApi::class)

package io.kuicksilver.tls

import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.KslLoader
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
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * The code that decides trust and is not the library's (the platform's verifier, an application's [CertificateVerifier],
 * [TofuStore] and `sniSelector`) sits behind one boundary: whatever it throws ends the handshake with an alert (RFC 9846
 * section 4.5.2.4, section 6.2) and a [TlsException], never with the foreign exception, and a [CancellationException] of
 * its own (a timeout inside it) is no cancellation of the caller. What it does after the last flight (the re-verification
 * of a resumed session, the store of a first contact) is under the handshake's deadline like the rest.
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
    ) {
        val (cd, sd) = connect(client, TcpFixtures.server(), clientCache = cache)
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

    /** A resumed session is verified again after the last flight: a verifier that throws there is a refusal too. */
    @Test fun negative_aVerifierThatThrowsOnAResumptionIsARefusal() =
        runBlocking {
            var fail = false
            val client = TcpFixtures.client { trust = verifier { if (fail) throw Down() else VerifyResult.Accepted(it) } }
            val cache = caches.new()
            fullHandshake(client, cache)
            fail = true
            val (cd, sd) = connect(client, TcpFixtures.server(), clientCache = cache)
            val e = assertFailsWith<TlsException.Verify> { withTimeout(10.seconds) { cd.await() } }
            assertIs<VerifyReason.Custom>(e.reason)
            sd.endsWithCloseNotify()
        }

    /** The server's handshake completed, and the TLS 1.3 client that gave the connection up ended it with close_notify. */
    private suspend fun Deferred<TlsConnection>.endsWithCloseNotify() {
        val server = withTimeout(10.seconds) { await() }
        try {
            assertEquals(-1, withTimeout(10.seconds) { server.input.readAvailable(ByteArray(1), 0, 1) })
            assertNull(server.input.closedCause)
        } finally {
            server.close()
        }
    }

    /** And one that waits (a responder that never answers) ends at the handshake's deadline. */
    @Test fun negative_aVerifierThatHangsOnAResumptionEndsAtTheHandshakeDeadline() =
        runBlocking {
            var hang = false
            val client =
                TcpFixtures.client {
                    handshakeTimeout = 2.seconds
                    trust = verifier { if (hang) awaitCancellation() else VerifyResult.Accepted(it) }
                }
            val cache = caches.new()
            fullHandshake(client, cache)
            hang = true
            val (cd, sd) = connect(client, TcpFixtures.server(), clientCache = cache)
            val e = assertFailsWith<TlsException.Protocol> { withTimeout(20.seconds) { cd.await() } }
            assertTrue(e.isHandshakeTimeout, "$e")
            sd.endsWithCloseNotify()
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
        runBlocking {
            val client =
                TcpFixtures.client {
                    handshakeTimeout = 2.seconds
                    trust = TrustConfig.Tofu(Store { awaitCancellation() })
                }
            val (cd, sd) = connect(client, TcpFixtures.server(), clientCache = caches.new())
            val e = assertFailsWith<TlsException.Protocol> { withTimeout(20.seconds) { cd.await() } }
            assertTrue(e.isHandshakeTimeout, "$e")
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
