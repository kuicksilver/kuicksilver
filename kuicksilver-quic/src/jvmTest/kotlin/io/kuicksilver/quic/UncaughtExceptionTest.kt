// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.api.ApiPair
import io.kuicksilver.quic.runtime.ConnectionRuntime
import io.kuicksilver.quic.runtime.EndpointLoop
import io.kuicksilver.testkit.virtualTest
import io.kuicksilver.tls.CertificateVerifier
import io.kuicksilver.tls.KslQuicCrypto
import io.kuicksilver.tls.QuicCrypto
import io.kuicksilver.tls.QuicTlsSession
import io.kuicksilver.tls.TlsConfig
import io.kuicksilver.tls.TrustConfig
import io.kuicksilver.tls.VerifyResult
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** Nothing the runtime launches may end in the thread's uncaught-exception handler (on Android that kills the process). */
@OptIn(
    ExperimentalKuicksilverApi::class,
    DelicateKuicksilverApi::class,
    InternalKuicksilverApi::class,
    kotlin.concurrent.atomics.ExperimentalAtomicApi::class,
)
class UncaughtExceptionTest {
    private val uncaught = Collections.synchronizedList(ArrayList<Throwable>())
    private var previous: Thread.UncaughtExceptionHandler? = null

    @BeforeTest fun install() {
        KslLoader.ensureLoaded()
        previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { _, e ->
            uncaught +=
                e
        }
    }

    @AfterTest fun restore() {
        Thread.setDefaultUncaughtExceptionHandler(previous)
    }

    /** The TLS engine, with a count of the verdicts its sessions were given ([QuicTlsSession.resumeVerify]). */
    private class VerdictCounting : QuicCrypto by KslQuicCrypto {
        val taken = AtomicInteger()

        private fun counting(s: QuicTlsSession): QuicTlsSession =
            object : QuicTlsSession by s {
                override fun resumeVerify(result: VerifyResult) {
                    taken.incrementAndGet()
                    s.resumeVerify(result)
                }
            }

        override fun newSession(config: TlsConfig): QuicTlsSession = counting(KslQuicCrypto.newSession(config))

        override fun newSession(
            config: TlsConfig,
            earlyData: Boolean,
        ): QuicTlsSession = counting(KslQuicCrypto.newSession(config, earlyData))
    }

    /** Connects with [verifier], which makes the connect fail; returns why once the verifying coroutine is over, [ended] having run before. */
    private suspend fun connectWith(
        crypto: QuicCrypto,
        verifier: CertificateVerifier,
        ended: () -> Unit = {},
    ): QuicException.ConnectionLost =
        ApiPair.open(crypto = crypto).use { p ->
            val cfg =
                QuicClientConfig
                    .Builder(CoreFixtures.client(trust = TrustConfig.Custom(verifier)))
                    .apply {
                        quic =
                            quicConfig { handshakeTimeout = 3.seconds } // time for a cold JVM to reach the verifier
                    }.build()
            var connection: ConnectionRuntime? = null
            val lost =
                withContext(ConnectionCreated { connection = it.connection as ConnectionRuntime }) {
                    assertFailsWith<QuicException.ConnectionLost> {
                        withTimeout(10.seconds) { p.client.connect(p.server.localAddress, cfg) }
                    }
                }
            ended()
            val verifying = checkNotNull(checkNotNull(connection).verifyJobForTest) { "the verifier was never asked" }
            withTimeout(10.seconds) { verifying.join() }
            assertEquals(0L, (p.client as EndpointLoop).uncaughtFailures.load(), "the loop's last-resort handler saw nothing either")
            lost
        }

    @Test fun throwingVerifierFailsTheConnectionOnly() =
        virtualTest {
            val crypto = VerdictCounting()
            connectWith(crypto, { _, _, _ -> throw IllegalStateException("verifier bug") })
            assertEquals(1, crypto.taken.get(), "the failure is a verdict")
            assertTrue(uncaught.isEmpty(), "uncaught: $uncaught")
        }

    @Test fun aVerifierThrowingCancellationRejectsThePeerAtOnce() =
        runBlocking {
            // not the verifying coroutine's cancellation: the peer is rejected with a TLS alert, not left to the handshake timeout
            ApiPair.open(crypto = KslQuicCrypto).use { p ->
                val cfg =
                    QuicClientConfig
                        .Builder(
                            CoreFixtures.client(
                                trust =
                                    TrustConfig.Custom { _, _, _ ->
                                        throw kotlinx.coroutines.CancellationException("verifier bug")
                                    },
                            ),
                        ).apply { quic = quicConfig { handshakeTimeout = 5.seconds } }
                        .build()
                val lost =
                    assertFailsWith<QuicException.ConnectionLost> {
                        withTimeout(
                            10.seconds,
                        ) { p.client.connect(p.server.localAddress, cfg) }
                    }
                assertTrue(lost !is QuicException.ConnectionLost.Timeout, "rejected at once, not timed out: $lost")
            }
            assertTrue(uncaught.isEmpty(), "uncaught: $uncaught")
        }

    /**
     * A verifier that does not look at its cancellation and accepts the chain after the connection ended: its verdict goes to
     * nobody (the TLS session is freed by then), and the failure of the connection stays the timeout.
     */
    @Test fun lateVerifierAfterTheHandshakeTimeout() =
        virtualTest {
            val crypto = VerdictCounting()
            val gate = CompletableDeferred<Unit>()
            var answered = false
            val lost =
                connectWith(
                    crypto,
                    { chain, _, _ ->
                        withContext(NonCancellable) { gate.await() }
                        answered = true
                        VerifyResult.Accepted(chain)
                    },
                    ended = { gate.complete(Unit) },
                )
            assertEquals(TimeoutKind.Handshake, assertIs<QuicException.ConnectionLost.Timeout>(lost).kind)
            assertTrue(answered, "the verifier answered, late")
            assertEquals(0, crypto.taken.get(), "no session of an ended connection is given a verdict")
            assertTrue(uncaught.isEmpty(), "uncaught: $uncaught")
        }
}
