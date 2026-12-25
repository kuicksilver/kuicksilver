// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import android.net.DnsResolver
import android.os.Build
import io.kuicksilver.ktor.client.dns.DnsMessage
import io.kuicksilver.ktor.client.dns.httpsRecordsOf
import io.kuicksilver.tls.KslDnsAnswer
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Assume.assumeTrue
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** `HttpsRecordSource.System` on a device: `DnsResolver.rawQuery` from API 29, no lookups below it. */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)
class HttpsRecordAndroidTest {
    @Test fun rawQueryOnApi29(): Unit =
        runBlocking {
            assumeTrue(Build.VERSION.SDK_INT >= 29)
            // what the device's resolver says when asked directly: without an answer (no network) or with a refusal (an RCODE
            // but NOERROR and NXDOMAIN) nothing tells a lookup that failed from one that never asked
            val direct = withTimeoutOrNull(30.seconds) { askTheResolver("localhost") }
            val rcode = direct?.takeIf { it.size >= 12 }?.let { it[3].toInt() and 0x0f }
            if (direct == null || (rcode != 0 && rcode != 3)) {
                return@runBlocking skipTest("the device's resolver gives no answer for localhost (RCODE $rcode)")
            }
            assertNotNull(httpsRecordsOf(KslDnsAnswer.Message(direct), "localhost"), "the resolver's answer was not understood")
            // localhost has no HTTPS records: the same answer, with none
            val answer = platformHttpsQuery("localhost", 30.seconds)
            assertNotNull(answer, "the resolver answered the test, and the engine's lookup got nothing")
            assertTrue(answer.records.isEmpty(), "localhost answered ${answer.records}")
        }

    /** The message `DnsResolver` answers an HTTPS query of [name] with; null when it reports an error. */
    private suspend fun askTheResolver(name: String): ByteArray? {
        val answered = CompletableDeferred<ByteArray?>()
        DnsResolver.getInstance().rawQuery(
            null,
            name,
            DnsResolver.CLASS_IN,
            DnsMessage.TYPE_HTTPS,
            DnsResolver.FLAG_EMPTY,
            { it.run() },
            null,
            object : DnsResolver.Callback<ByteArray> {
                override fun onAnswer(
                    answer: ByteArray,
                    rcode: Int,
                ) {
                    answered.complete(answer)
                }

                override fun onError(error: DnsResolver.DnsException) {
                    answered.complete(null)
                }
            },
        )
        return answered.await()
    }

    @Test fun nullBelowApi29(): Unit =
        runBlocking {
            assumeTrue(Build.VERSION.SDK_INT < 29)
            assertNull(platformHttpsQuery("example.com", 5.seconds))
        }

    /** The system's sources have lookups exactly where `DnsResolver` is there, whatever the protection check says. */
    @Test fun systemLookupsFromApi29() {
        val asks = Build.VERSION.SDK_INT >= 29
        assertEquals(asks, HttpsRecordSource.System.lookup(5.seconds) != null)
        assertEquals(asks, HttpsRecordSource.ProtectedSystem { true }.lookup(5.seconds) != null)
    }
}
