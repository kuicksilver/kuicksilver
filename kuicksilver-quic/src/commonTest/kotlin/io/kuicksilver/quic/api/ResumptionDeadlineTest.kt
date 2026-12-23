// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.Ksl
import io.kuicksilver.native.KslConst
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.TimeoutKind
import io.kuicksilver.quic.ksl
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.runtime.EndpointLoop
import io.kuicksilver.tls.EarlyDataState
import io.kuicksilver.tls.TrustConfig
import io.kuicksilver.tls.VerifyResult
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.concurrent.Volatile
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds

/**
 * A resumption verifies the cached chain against the current trust before the connection exists. "The handshake deadline still
 * applies" there (`CertificateVerifier.verify`): the verification and the handshake after it share `QuicConfig.handshakeTimeout`.
 */
@OptIn(ExperimentalKuicksilverApi::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)
class ResumptionDeadlineTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Accepts every chain; from the second call on (the resumption's) [onResumption] runs first. */
    private class Verifier {
        @Volatile var calls = 0

        @Volatile var onResumption: suspend () -> Unit = {}

        val trust =
            TrustConfig.Custom { chain, _, _ ->
                if (++calls > 1) onResumption()
                VerifyResult.Accepted(chain)
            }
    }

    private fun config(
        v: Verifier,
        mode: EarlyDataState = EarlyDataState.Allowed,
    ) = QuicClientConfig
        .Builder(CoreFixtures.client(trust = v.trust))
        .apply {
            earlyData = mode
            quic = quicConfig { handshakeTimeout = 7.seconds }
        }.build()

    /** A first connection, which leaves the client a ticket. */
    private suspend fun ticket(
        p: ApiPair,
        config: QuicClientConfig,
    ) = withContext(Dispatchers.Default) {
        withTimeout(20.seconds) {
            coroutineScope {
                val accepted = async { p.server.accept() }
                val c = p.client.connect(p.server.localAddress, config)
                accepted.await()
                while ((p.client as EndpointLoop).sessions.size() == 0) yield()
                c.close()
            }
        }
    }

    private suspend fun TestScope.endsAtTheHandshakeTimeout(
        mode: EarlyDataState,
        connect: suspend (ApiPair, QuicClientConfig) -> QuicConnection,
    ) {
        val v = Verifier()
        val p = ApiPair.open(crypto = ksl, serverEarlyData = true)
        try {
            val config = config(v, mode)
            ticket(p, config)
            v.onResumption = { awaitCancellation() }
            val from = currentTime
            // virtual time: the caller waits for nothing but the verifier
            val e = runCatching { withTimeout(1.hours) { connect(p, config) } }.exceptionOrNull()
            val t = assertIs<QuicException.ConnectionLost.Timeout>(e)
            assertEquals(TimeoutKind.Handshake, t.kind)
            assertEquals(7.seconds, t.duration)
            assertEquals(7_000L, currentTime - from)
            assertEquals(2, v.calls)
            assertEquals(0, (p.client as EndpointLoop).sessions.size(), "the ticket is not kept")
        } finally {
            p.close()
        }
    }

    @Test fun negative_aVerifierThatNeverAnswersOnResumptionEndsConnectAtTheHandshakeTimeout() =
        runTest {
            endsAtTheHandshakeTimeout(EarlyDataState.Allowed) { p, c -> p.client.connect(p.server.localAddress, c) }
        }

    @Test fun negative_aVerifierThatNeverAnswersOnResumptionEndsConnectEarlyAtTheHandshakeTimeout() =
        runTest {
            endsAtTheHandshakeTimeout(EarlyDataState.Required) { p, c -> p.client.connectEarly(p.server.localAddress, c) }
        }

    /** The time the verification took is the handshake's no more: one deadline for both. */
    @Test fun theHandshakeGetsWhatTheVerificationLeft(): Unit =
        runBlocking {
            val v = Verifier()
            val p = ApiPair.open(crypto = ksl, serverEarlyData = true)
            try {
                withTimeout(20.seconds) {
                    val config = config(v)
                    ticket(p, config)
                    val loop = p.client as EndpointLoop
                    var asked: TimeMark? = null
                    v.onResumption = {
                        asked = loop.now()
                        // the verdict comes from another thread some time later
                        withContext(Dispatchers.Default) { while (loop.now() == asked) yield() }
                    }
                    val c = p.client.connect(p.server.localAddress, config)
                    val deadline = assertNotNull(c.core.timers.handshakeDeadline)
                    assertTrue(deadline <= assertNotNull(asked) + 7.seconds, "counted from before the verifier was asked")
                    assertEquals(true, c.earlyDataAccepted ?: true, "resumed")
                    c.close()
                }
            } finally {
                p.close()
            }
        }

    /** A caller that gives up while the verifier runs sees its own cancellation, never a timeout, and leaves no ticket behind. */
    @Test fun negative_aCallerCancelledDuringTheVerificationIsCancelled(): Unit =
        runBlocking {
            val v = Verifier()
            val p = ApiPair.open(crypto = ksl, serverEarlyData = true)
            try {
                withTimeout(20.seconds) {
                    val config = config(v)
                    ticket(p, config)
                    val asked = CompletableDeferred<Unit>()
                    v.onResumption = {
                        asked.complete(Unit)
                        awaitCancellation()
                    }
                    var failure: Throwable? = null
                    val job =
                        launch(start = CoroutineStart.UNDISPATCHED) {
                            failure = runCatching { p.client.connect(p.server.localAddress, config) }.exceptionOrNull()
                        }
                    asked.await()
                    job.cancel()
                    job.join()
                    assertIs<kotlinx.coroutines.CancellationException>(failure)
                    assertEquals(0, (p.client as EndpointLoop).sessions.size())
                    // the next connection is a full handshake, whose own verification answers
                    v.onResumption = {}
                    p.client.connect(p.server.localAddress, config).close()
                }
            } finally {
                p.close()
            }
        }

    /** A caller cancelled as the verifier accepts the chain leaves nothing behind: the ticket is out of the cache already. */
    @OptIn(InternalKuicksilverApi::class)
    @Test
    fun negative_aCallerCancelledAsTheVerificationEndsReleasesTheTicket(): Unit =
        runBlocking {
            val v = Verifier()
            val p = ApiPair.open(crypto = ksl, serverEarlyData = true)
            try {
                withTimeout(20.seconds) {
                    val config = config(v)
                    ticket(p, config)
                    val withTicket = Ksl.liveObjects()[KslConst.LIVE_SESSION]
                    var failure: Throwable? = null
                    lateinit var job: Job
                    v.onResumption = { job.cancel() } // the verdict still comes: nothing here suspends
                    job = launch { failure = runCatching { p.client.connect(p.server.localAddress, config) }.exceptionOrNull() }
                    job.join()
                    assertEquals(2, v.calls)
                    assertIs<kotlinx.coroutines.CancellationException>(failure)
                    assertEquals(0, (p.client as EndpointLoop).sessions.size())
                    assertEquals(withTicket - 1, Ksl.liveObjects()[KslConst.LIVE_SESSION], "the ticket's native session")
                }
            } finally {
                p.close()
            }
        }
}
