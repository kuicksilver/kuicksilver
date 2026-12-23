// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, ExperimentalAtomicApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.network.sockets.ConnectTimeoutException
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.timeout
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.statement.bodyAsText
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.http2.runtime.H2ServerStream
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The engine's TCP connections when the pool is full and when the server closed pooled ones: which connection a request
 * gets, against servers on loopback.
 */
class ClientTcpPoolTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun h1(c: HttpClient) = (c.engine as KuicksilverEngine).h1

    private suspend fun ok(
        r: H2ServerStream,
        text: String = "h2",
    ) {
        r.respond(200, listOf("content-type" to "text/plain"))
        r.sendBody(ByteReadChannel(text.encodeToByteArray()))
    }

    /** Answers every request of an HTTP/1.1 connection with [text]. */
    private suspend fun answerAll(
        input: ByteReadChannel,
        output: ByteWriteChannel,
        text: String,
    ) {
        while (readRequest(input).isNotEmpty()) {
            output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: ${text.length}\r\n\r\n$text")
        }
    }

    // ---- a full pool ----

    /** `pool { maxConnections }` is reached by idle HTTP/2 connections: the oldest is closed for a request to a new origin. */
    @Test fun negative_idleHttp2ConnectionsMakeRoomForANewOrigin() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r -> ok(r, "a") }) { a, logA ->
                tlsH2WithSilentUdp(onRequest = { _, r -> ok(r, "b") }) { b, logB ->
                    tlsH1WithSilentUdp(silentUdp = false, handler = { _, input, output -> answerAll(input, output, "c") }) { other ->
                        testClient(engine = {
                            pool { maxConnections = 2 }
                            connectTimeout = 10.seconds
                        }).use { c ->
                            assertEquals("a", c.get("https://127.0.0.1:$a/").bodyAsText())
                            assertEquals("b", c.get("https://127.0.0.1:$b/").bodyAsText())
                            assertEquals("c", c.get("https://127.0.0.1:$other/").bodyAsText())
                            assertEquals(0, withTimeout(10.seconds) { logA.ended.receive() }, "a's was idle for longest")
                            assertEquals(2, h1(c).pool.liveCount)
                            assertEquals("b", c.get("https://127.0.0.1:$b/").bodyAsText())
                            assertEquals(1, logB.acceptCount, "b's connection was kept")
                            // now the HTTP/1.1 connection is the oldest idle one
                            assertEquals("a", c.get("https://127.0.0.1:$a/").bodyAsText())
                            assertEquals(0, h1(c).pool.idleCount)
                            assertEquals(2, h1(c).h2.connectionCount)
                        }
                    }
                }
            }
        }

    /** Connections with open streams make no room: the request waits, and gets the slot of the first that goes idle. */
    @Test fun aRequestWaitsForTheHttp2ConnectionThatGoesIdle() =
        clientTest {
            val arrived = kotlinx.coroutines.channels.Channel<Unit>(kotlinx.coroutines.channels.Channel.UNLIMITED)
            val gates = listOf(CompletableDeferred<Unit>(), CompletableDeferred())
            tlsH2WithSilentUdp(onRequest = { _, r ->
                arrived.send(Unit)
                gates[0].await()
                ok(r, "a")
            }) { a, logA ->
                tlsH2WithSilentUdp(onRequest = { _, r ->
                    arrived.send(Unit)
                    gates[1].await()
                    ok(r, "b")
                }) { b, _ ->
                    tlsH2WithSilentUdp(onRequest = { _, r -> ok(r, "c") }) { other, _ ->
                        testClient(engine = {
                            pool { maxConnections = 2 }
                            connectTimeout = 30.seconds
                        }).use { c ->
                            coroutineScope {
                                val onA = async { c.get("https://127.0.0.1:$a/").bodyAsText() }
                                val onB = async { c.get("https://127.0.0.1:$b/").bodyAsText() }
                                repeat(2) { arrived.receive() }
                                val waiting = async { c.get("https://127.0.0.1:$other/").bodyAsText() }
                                h1(c).pool.queuedForTest.first { it > 0 }
                                assertTrue(waiting.isActive)
                                assertEquals(2, h1(c).h2.connectionCount)
                                gates[0].complete(Unit)
                                assertEquals("a", onA.await())
                                assertEquals("c", waiting.await())
                                assertEquals(0, withTimeout(10.seconds) { logA.ended.receive() })
                                assertTrue(onB.isActive, "b's stream was not touched")
                                gates[1].complete(Unit)
                                assertEquals("b", onB.await())
                            }
                        }
                    }
                }
            }
        }

    /** With a stream open on every connection nothing makes room: the call fails with its connect timeout. */
    @Test fun negative_connectionsInUseMakeNoRoom() =
        clientTest {
            val arrived = CompletableDeferred<Unit>()
            val gate = CompletableDeferred<Unit>()
            tlsH2WithSilentUdp(onRequest = { _, r ->
                arrived.complete(Unit)
                gate.await()
                ok(r, "a")
            }) { a, _ ->
                tlsH2WithSilentUdp(onRequest = { _, r -> ok(r, "b") }) { b, logB ->
                    testClient(engine = { pool { maxConnections = 1 } }) { install(HttpTimeout) }.use { c ->
                        coroutineScope {
                            val onA = async { c.get("https://127.0.0.1:$a/").bodyAsText() }
                            arrived.await()
                            assertFailsWith<ConnectTimeoutException> {
                                c.get("https://127.0.0.1:$b/") { timeout { connectTimeoutMillis = 200 } }
                            }
                            assertEquals(0, logB.acceptCount)
                            gate.complete(Unit)
                            assertEquals("a", onA.await(), "the running request is not cut")
                        }
                    }
                }
            }
        }

    // ---- connections the server closed ----

    /** The one repeat after a pooled connection the server closed meets no other pooled connection as old. */
    @Test fun negative_theRepeatOfAStaleConnectionGoesOnANewOne() =
        clientTest {
            val arrived = kotlinx.coroutines.channels.Channel<Unit>(kotlinx.coroutines.channels.Channel.UNLIMITED)
            val gate = CompletableDeferred<Unit>()
            tlsH1WithSilentUdp(silentUdp = false, handler = { i, input, output ->
                readRequest(input)
                arrived.send(Unit)
                if (i < 2) gate.await()
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nc$i")
                // the first two connections end as the next request arrives on them, as a keep-alive timeout that crosses it
                if (readRequest(input).isNotEmpty() && i >= 2) {
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nc$i")
                    readRequest(input)
                }
            }) { port ->
                val retries = AtomicInt(0)
                testClient(engine = {
                    observability {
                        eventListener =
                            object : KuicksilverEventListener() {
                                override fun retry(
                                    request: io.ktor.client.request.HttpRequestData,
                                    attempt: Int,
                                    cause: Throwable,
                                ) {
                                    retries.incrementAndFetch()
                                }
                            }
                    }
                }).use { c ->
                    val url = "https://127.0.0.1:$port/"
                    coroutineScope {
                        val two = List(2) { async { c.get(url).bodyAsText() } }
                        repeat(2) { arrived.receive() }
                        gate.complete(Unit)
                        assertEquals(setOf("c0", "c1"), two.awaitAll().toSet())
                    }
                    assertEquals(2, h1(c).pool.idleCount)
                    assertEquals("c2", c.get(url).bodyAsText())
                    assertEquals(1, retries.load())
                    assertEquals("c2", c.post(url).bodyAsText(), "nothing stale is left for a request that is never repeated")
                    assertEquals(1, h1(c).pool.liveCount)
                }
            }
        }
}
