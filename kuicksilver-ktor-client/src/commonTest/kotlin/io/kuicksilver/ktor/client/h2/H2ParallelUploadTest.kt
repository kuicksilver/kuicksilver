// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    InternalKuicksilverApi::class,
    ExperimentalKuicksilverApi::class,
    kotlinx.coroutines.ExperimentalCoroutinesApi::class,
)

package io.kuicksilver.ktor.client.h2

import io.ktor.client.network.sockets.SocketTimeoutException
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.HttpResponseData
import io.ktor.client.request.setBody
import io.ktor.client.request.url
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.ByteArrayContent
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.discard
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.http2Settings
import io.kuicksilver.http2.runtime.H2ClientConnection
import io.kuicksilver.http2.runtime.H2ServerConnection
import io.kuicksilver.ktor.client.EngineEvents
import io.kuicksilver.ktor.client.KuicksilverEngineConfig
import io.kuicksilver.quic.KuicksilverLogger
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds

/**
 * Two uploads on one HTTP/2 connection over a slow uplink, under virtual time: the second waits for its turn behind the
 * first (RFC 9218 section 10: stream order within an urgency), which is no inactivity for its socket timeout.
 */
class H2ParallelUploadTest {
    private val timeout = 1_000L

    /** Carries [from] to [to], [PIECE] bytes in every [every] ms, until [stopped]. */
    private fun TestScope.carry(
        from: ByteChannel,
        to: ByteChannel,
        every: Long,
        stopped: () -> Boolean = { false },
    ) = backgroundScope.launch {
        val buf = ByteArray(PIECE)
        while (!stopped()) {
            val n = from.readAvailable(buf, 0, buf.size)
            if (n < 0) break
            to.writeFully(buf, 0, n)
            to.flush()
            delay(every)
        }
    }

    private suspend fun TestScope.connection(stopped: () -> Boolean = { false }): H2Conn {
        val clock = { testScheduler.currentTime * 1_000_000 }
        val fromClient = ByteChannel()
        val toServer = ByteChannel()
        val toClient = ByteChannel()
        val close = {
            fromClient.close()
            toServer.close()
            toClient.close()
        }
        carry(fromClient, toServer, every = 2, stopped) // what the channel holds at most (2 MiB) is carried within the timeout
        val settings =
            http2Settings {
                initialStreamWindow = 1L shl 28
                maxStreamWindow = 1L shl 28
                initialConnectionWindow = 1L shl 28
                maxConnectionWindow = 1L shl 28
            }
        val server = H2ServerConnection.start(toServer, toClient, settings, backgroundScope, close, clock)
        backgroundScope.launch {
            for (r in server.requests) {
                launch {
                    r.body.discard()
                    r.respond(200, endStream = true)
                    r.release()
                }
            }
        }
        val client =
            H2ClientConnection.start(
                toClient,
                fromClient,
                Http2Settings.Default,
                backgroundScope,
                Duration.INFINITE,
                close,
                clock = clock,
            )
        delay(100) // the server's SETTINGS and window
        return H2Conn(client, "https://example.com:443", 0)
    }

    private fun TestScope.upload(
        conn: H2Conn,
        size: Int,
    ): Deferred<Pair<Long, Result<HttpResponseData>>> {
        assertTrue(conn.client.tryReserve())
        val request =
            HttpRequestBuilder()
                .apply {
                    url("https://example.com/")
                    method = HttpMethod.Post
                    setBody(ByteArrayContent(ByteArray(size)))
                }.build()
        val config = KuicksilverEngineConfig().apply { socketTimeout = timeout.milliseconds }
        val context = Job() + StandardTestDispatcher(testScheduler)
        return backgroundScope
            .async {
                val r = runCatching { h2Exchange(conn, request, context, EngineEvents(null, KuicksilverLogger.None), config) {} }
                currentTime to r
            }.also { runCurrent() }
    }

    @Test fun negative_anUploadWaitingForItsTurnDoesNotTimeOut() {
        for (size in listOf(100, 200_000)) { // handed over whole at once, and in many frames
            runTest {
                val conn = connection()
                val long = upload(conn, LONG)
                val short = upload(conn, size)
                assertEquals(
                    HttpStatusCode.OK,
                    long
                        .await()
                        .second
                        .getOrThrow()
                        .statusCode,
                )
                val (at, answer) = short.await()
                assertEquals(HttpStatusCode.OK, answer.getOrThrow().statusCode, "$size bytes")
                assertTrue(at > 2 * timeout, "it waited longer than the timeout: $at ms")
            }
        }
    }

    /** An uplink that stops moves neither: both fail at the timeout. */
    @Test fun negative_uploadsOnAConnectionThatStopsTimeOut() =
        runTest {
            var stopped = false
            val conn = connection { stopped }
            val long = upload(conn, LONG)
            val short = upload(conn, 100)
            delay(1_500)
            assertTrue(!long.isCompleted && !short.isCompleted)
            stopped = true
            val stoppedAt = currentTime
            for (sent in listOf(short, long)) {
                val (at, result) = sent.await()
                assertIs<SocketTimeoutException>(result.exceptionOrNull())
                assertTrue(at <= stoppedAt + timeout, "stopped at $stoppedAt ms, failed at $at ms")
            }
        }

    private companion object {
        const val PIECE = 16_384
        const val LONG = 12 shl 20 // over 3 s
    }
}
