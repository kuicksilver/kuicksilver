// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import java.security.cert.X509Certificate
import java.util.concurrent.CountDownLatch
import javax.net.ssl.X509TrustManager
import kotlin.test.Test
import kotlin.test.assertNotNull
import kotlin.time.Duration.Companion.seconds

/** [fromTrustManager] runs a blocking manager as the platform's verifier is run ([DetachedVerifierTest]). */
class BlockingTrustManagerJvmTest {
    @Test fun negative_aCancelledCallerDoesNotWaitForTheTrustManager() {
        val entered = CompletableDeferred<Unit>()
        val gate = CountDownLatch(1)
        val blocking =
            object : X509TrustManager {
                override fun checkClientTrusted(
                    chain: Array<X509Certificate>,
                    authType: String,
                ) = Unit

                override fun checkServerTrusted(
                    chain: Array<X509Certificate>,
                    authType: String,
                ) {
                    entered.complete(Unit)
                    gate.await()
                }

                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }
        val config = TcpFixtures.client { trust = TrustConfig.fromTrustManager(blocking) }
        runBlocking {
            val caller =
                launch(Dispatchers.Default) {
                    Verification(config).verify(listOf(Certificate(TestCerts.server)), HostName.normalize("server.test"))
                }
            withTimeout(10.seconds) { entered.await() }
            val ended = withTimeoutOrNull(10.seconds) { caller.cancelAndJoin() }
            gate.countDown()
            assertNotNull(ended, "the cancelled caller waited for the trust manager")
        }
    }
}
