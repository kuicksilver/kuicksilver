// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.runtime.EndpointLoop
import io.kuicksilver.tls.KslQuicCrypto
import io.kuicksilver.tls.TrustConfig
import io.kuicksilver.tls.VerifyReason
import io.kuicksilver.tls.VerifyResult
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The endpoint hands a verdict to the core with the loop's time ([ConnectionCore.resumeVerify], [ConnectionCore.resumeSni]): the
 * closing period of a refused handshake runs from the refusal (RFC 9000 section 10.2), however long the connection was quiet.
 */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class LateVerdictApiTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private class Asked(
        val core: ConnectionCore,
        val at: TimeMark,
    )

    /** The endpoint's only connection as it waits for its verdict, its last call into the core made to lie far back. */
    private suspend fun quietSinceLong(endpoint: QuicEndpoint): Asked {
        val loop = endpoint as EndpointLoop
        return withContext(loop.dispatcher) {
            val core =
                loop.runtimes.values
                    .single()
                    .core
            core.now = TimeMark(1)
            Asked(core, loop.now())
        }
    }

    private suspend fun assertPeriodRunsFromTheVerdict(
        endpoint: QuicEndpoint,
        asked: Asked,
    ) = withContext((endpoint as EndpointLoop).dispatcher) {
        val end = assertNotNull(asked.core.timers.closeDeadline)
        val pto = assertNotNull(asked.core.timers.closePto)
        assertTrue(end >= asked.at + pto * 3, "the period ends $end, the verdict came at ${asked.at}, PTO $pto")
    }

    @Test fun aRejectedChainsClosingPeriodRunsFromTheVerdict() =
        runBlocking<Unit> {
            ApiPair.open(crypto = KslQuicCrypto).use { p ->
                withTimeout(20.seconds) {
                    val asked = CompletableDeferred<Asked>()
                    val trust =
                        TrustConfig.Custom { _, _, _ ->
                            asked.complete(quietSinceLong(p.client))
                            VerifyResult.Rejected(VerifyReason.Custom("test"))
                        }
                    assertFailsWith<QuicException.ConnectionLost> {
                        p.client.connect(p.server.localAddress, QuicClientConfig.Builder(CoreFixtures.client(trust = trust)).build())
                    }
                    assertPeriodRunsFromTheVerdict(p.client, asked.await())
                }
            }
        }

    @Test fun aRefusedServerNamesClosingPeriodRunsFromTheVerdict() =
        runBlocking<Unit> {
            val asked = CompletableDeferred<Asked>()
            val endpoint = CompletableDeferred<QuicEndpoint>()
            val tls =
                CoreFixtures.server {
                    sniSelector = {
                        asked.complete(quietSinceLong(endpoint.await()))
                        throw IllegalStateException("test: no identity")
                    }
                }
            ApiPair.open(crypto = KslQuicCrypto, serverTls = tls).use { p ->
                withTimeout(20.seconds) {
                    endpoint.complete(p.server)
                    assertFailsWith<QuicException.ConnectionLost> {
                        p.client.connect(p.server.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build())
                    }
                    assertPeriodRunsFromTheVerdict(p.server, asked.await())
                }
            }
        }
}
