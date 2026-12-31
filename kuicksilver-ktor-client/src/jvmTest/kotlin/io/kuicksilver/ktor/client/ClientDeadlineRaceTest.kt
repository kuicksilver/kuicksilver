// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.request.HttpRequestBuilder
import io.ktor.http.Url
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.writeByte
import io.kuicksilver.ktor.client.dns.DnsAnswer
import io.kuicksilver.ktor.client.dns.HttpsRecords
import io.kuicksilver.testkit.steppedTest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * Work done as its deadline fires is kept: the timeout lands on another thread after the bounded wait returned, before the
 * timeout's scope completed, and withTimeoutOrNull (or withTimeout) dropped what the wait returned. Each test's hook (per
 * instance) runs once the wait returned and holds its thread until the deadline cancelled the wait ([asDeadlineFires]).
 */
class ClientDeadlineRaceTest {
    /** [attempt]'s outcome, its wait held by the hook it is given as the deadline fires. */
    private fun <T> race(
        attempt: suspend (deadline: Duration, hold: suspend () -> Unit) -> T,
        check: (Result<T>) -> Unit,
    ) = steppedTest { check(asDeadlineFires(DEADLINE) { hold -> attempt(DEADLINE, hold) }) }

    /** The socket timeout of a response body: data that arrived as it fires is read, not a SocketTimeoutException. */
    @Test fun negative_responseDataThatArrivedAsTheSocketTimeoutFiresIsRead() =
        race({ deadline, hold ->
            val socket = ByteChannel()
            val body = SocketTimeoutChannel(socket, deadline.inWholeMilliseconds, HttpRequestBuilder().build(), contentForTest = hold)
            coroutineScope {
                val read = async(start = CoroutineStart.UNDISPATCHED) { body.awaitContent(1) }
                socket.writeByte(1)
                socket.flush()
                read.await()
            }
        }) { assertTrue(it.getOrThrow(), "the byte that arrived is read") }

    /** A proxy answer that came as the connect timeout fires is the answer, not a ProxyException. */
    @Test fun negative_aProxyAnswerThatCameAsTheTimeoutFiresIsTheAnswer() =
        race({ deadline, hold ->
            val config =
                KuicksilverEngineConfig().apply {
                    proxies { resolver = ProxyResolver { null } } // DIRECT
                    connectTimeout = deadline
                }
            ProxyRouting(config, io.kuicksilver.quic.KuicksilverLogger.None, answeredForTest = hold)
                .lookup(Url("https://a.test/"))
        }) { assertNull(it.getOrThrow(), "the resolver's answer, DIRECT") }

    /** A Windows PAC answer that came as the bound fires is the answer, not Failed. */
    @Test fun negative_aWindowsPacAnswerThatCameAsTheBoundFiresIsTheAnswer() =
        race({ deadline, hold -> BoundedPac(deadline.inWholeMilliseconds, answeredForTest = hold).run { WinPacAnswer.Direct } }) {
            assertEquals(WinPacAnswer.Direct, it.getOrThrow())
        }

    /** An HTTPS record answer that came as the query timeout fires is given out and stored, not a failed lookup. */
    @Test fun negative_anHttpsRecordAnswerThatCameAsTheTimeoutFiresIsTheAnswer() =
        race({ deadline, hold ->
            val scope = CoroutineScope(currentCoroutineContext().minusKey(Job) + SupervisorJob())
            try {
                val records = HttpsRecords({ DnsAnswer(emptyList()) }, scope, deadline, ExpiryClock())
                records.answeredForTest = hold
                records.records("a.test")
            } finally {
                scope.cancel()
            }
        }) { assertNotNull(it.getOrThrow(), "the answer, without records") }

    private companion object {
        val DEADLINE = 10.seconds
    }
}
