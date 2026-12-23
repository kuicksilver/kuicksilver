// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.network.sockets.SocketTimeoutException
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.content.OutgoingContent
import io.ktor.server.request.receiveChannel
import io.ktor.server.response.respondText
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.discard
import io.ktor.utils.io.readByte
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.CongestionController
import io.kuicksilver.quic.Cubic
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * Two uploads on one HTTP/3 connection over a slow uplink: the second waits for its turn behind the first (RFC 9218
 * section 10: stream order within an urgency), which is no inactivity for its socket timeout. The first lasts as long as
 * the test needs: until the second's timeout ran out a few times (the pool asks its stream's progress each time).
 */
@OptIn(ExperimentalKuicksilverApi::class, ExperimentalAtomicApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)
class ClientH3ParallelUploadTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Sends no faster than [RATE], far below the loopback's. */
    private class SlowUplink(
        private val cc: CongestionController = Cubic(),
    ) : CongestionController by cc {
        override fun pacingRate(smoothedRtt: Duration): Long = minOf(RATE, cc.pacingRate(smoothedRtt))
    }

    /** A body that goes on until [done]. */
    private class Endless(
        private val done: () -> Boolean,
    ) : OutgoingContent.WriteChannelContent() {
        override suspend fun writeTo(channel: ByteWriteChannel) {
            val piece = ByteArray(16_384)
            while (!done()) channel.writeFully(piece)
        }
    }

    private class Uploads(
        scope: CoroutineScope,
        val client: HttpClient,
        val url: String,
        val ios: FaultyIos,
        /** The first body's first byte reached the server. */
        val firstArrived: CompletableDeferred<Unit>,
        /** How often a timeout asked for its stream's progress: once per request at its start, then as each period ends. */
        val asked: AtomicInt,
        /** The second's timeout ran out twice. */
        val waited: CompletableDeferred<Unit>,
    ) : CoroutineScope by scope {
        fun first(done: () -> Boolean) = async { runCatching { client.post("$url/first") { setBody(Endless(done)) } } }

        fun second(size: Int) = async { runCatching { client.post("$url/second") { setBody(ByteArray(size)) } } }
    }

    private suspend fun uploads(test: suspend Uploads.() -> Unit) {
        val firstArrived = CompletableDeferred<Unit>()
        val (server, port) =
            testServer(configure = {
                http3 {
                    quic {
                        flowControl {
                            // the first upload never waits for credit, which would let the second pass it
                            initialStreamWindow = WINDOW
                            maxStreamWindow = WINDOW
                            initialConnectionWindow = 2 * WINDOW
                            maxConnectionWindow = 2 * WINDOW
                        }
                    }
                }
            }) {
                routing {
                    post("/first") {
                        val body = call.receiveChannel()
                        body.readByte()
                        firstArrived.complete(Unit)
                        body.discard()
                        call.respondText("first")
                    }
                    post("/second") {
                        call.receiveChannel().discard()
                        call.respondText("second")
                    }
                }
            }
        try {
            val ios = FaultyIos()
            testClient(Http3Discovery.H3Only, engine = {
                socketTimeout = 1.seconds
                http3 { quic { congestionController = { SlowUplink() } } }
                endpointIoForTest = { local -> ios.open(local) }
            }).use { c ->
                val asked = AtomicInt(0)
                val waited = CompletableDeferred<Unit>()
                (c.engine as KuicksilverEngine).h3.progressAskedForTest = { if (asked.incrementAndFetch() == 4) waited.complete(Unit) }
                coroutineScope { Uploads(this, c, "https://127.0.0.1:$port", ios, firstArrived, asked, waited).test() }
            }
        } finally {
            server.stop(100, 500)
        }
    }

    private fun assertAnswered(r: Result<HttpResponse>) {
        assertEquals(HttpProtocolVersion.HTTP_3_0, r.getOrThrow().version)
        assertEquals(200, r.getOrThrow().status.value)
    }

    @Test fun negative_anUploadWaitingForItsTurnDoesNotTimeOut() =
        h3Test {
            for (size in listOf(100, 200_000)) { // handed over whole at once, and in many frames
                uploads {
                    val second = CompletableDeferred<Unit>()
                    val long = first { waited.isCompleted || second.isCompleted }
                    withTimeout(20.seconds) { firstArrived.await() }
                    val short = second(size)
                    short.invokeOnCompletion { second.complete(Unit) }
                    assertAnswered(withTimeout(60.seconds) { short.await() })
                    assertTrue(waited.isCompleted, "$size bytes waited longer than the timeout: asked ${asked.load()} times")
                    assertAnswered(withTimeout(60.seconds) { long.await() })
                }
            }
        }

    /** An uplink that stops moves neither: both fail with their socket timeouts. */
    @Test fun negative_uploadsOnAConnectionThatStopsTimeOut() =
        h3Test {
            uploads {
                val long = first { false }
                withTimeout(20.seconds) { firstArrived.await() }
                val short = second(100)
                withTimeout(20.seconds) { waited.await() }
                ios.cut()
                for (r in listOf(short, long)) {
                    assertIs<SocketTimeoutException>(withTimeout(30.seconds) { r.await() }.exceptionOrNull())
                }
            }
        }

    private companion object {
        const val RATE = 2_000_000L
        const val WINDOW = 1L shl 28
    }
}
