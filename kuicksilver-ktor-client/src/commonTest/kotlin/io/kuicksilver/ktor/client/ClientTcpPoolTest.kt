// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, ExperimentalAtomicApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.network.sockets.ConnectTimeoutException
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.timeout
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.preparePost
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.content.OutgoingContent
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.toByteArray
import io.ktor.utils.io.writeByteArray
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.http2.runtime.H2ServerStream
import io.kuicksilver.ktor.client.dns.SvcbRecord
import io.kuicksilver.ktor.client.h1.SURPLUS_GRACE_MILLIS
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.RuntimeSeams
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.fetchAndIncrement
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TestTimeSource

/**
 * The engine's TCP connections when the network changes, when the pool is full, and when the server closed pooled ones:
 * which connection a request gets, against servers on loopback.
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

    // ---- a network change ----

    /** An idle HTTP/1.1 connection of the old network is closed, not reused; the same network again keeps it. */
    @Test fun negative_aNetworkChangeEndsTheIdleHttp11Connections() =
        clientTest {
            tlsH1WithSilentUdp(silentUdp = false, handler = { i, input, output -> answerAll(input, output, "c$i") }) { port ->
                val network = AtomicReference("wifi")
                testClient(engine = { network { networkId = { network.load() } } }).use { c ->
                    val url = "https://127.0.0.1:$port/"
                    assertEquals(listOf("c0", "c0"), List(2) { c.get(url).bodyAsText() })
                    network.store("cellular")
                    assertEquals(listOf("c1", "c1"), List(2) { c.get(url).bodyAsText() })
                    network.store("wifi") // back again is another change
                    assertEquals("c2", c.get(url).bodyAsText())
                    assertEquals(1, h1(c).pool.liveCount)
                }
            }
        }

    /** A connection in use when the network changes finishes its exchange and is not kept. */
    @Test fun negative_aConnectionInUseAcrossANetworkChangeIsNotKept() =
        clientTest {
            val arrived = CompletableDeferred<Unit>()
            val gate = CompletableDeferred<Unit>()
            tlsH1WithSilentUdp(silentUdp = false, handler = { i, input, output ->
                while (readRequest(input).isNotEmpty()) {
                    if (i == 0 && !gate.isCompleted) {
                        arrived.complete(Unit)
                        gate.await()
                    }
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nc$i")
                }
            }) { port ->
                val network = AtomicReference("wifi")
                testClient(engine = { network { networkId = { network.load() } } }).use { c ->
                    val url = "https://127.0.0.1:$port/"
                    coroutineScope {
                        val running = async { c.get(url).bodyAsText() }
                        arrived.await()
                        network.store("cellular")
                        assertEquals("c1", c.get(url).bodyAsText())
                        gate.complete(Unit)
                        assertEquals("c0", running.await(), "the running exchange is not cut")
                    }
                    assertEquals("c1", c.get(url).bodyAsText())
                    assertEquals(1, h1(c).pool.liveCount, "the old network's connection was not kept")
                }
            }
        }

    /** An HTTP/2 connection of the old network finishes its streams, takes no new one and closes with the last. */
    @Test fun negative_aNetworkChangeMovesNewRequestsToANewHttp2Connection() =
        clientTest {
            val arrived = CompletableDeferred<Unit>()
            val gate = CompletableDeferred<Unit>()
            tlsH2WithSilentUdp(onRequest = { i, r ->
                if (r.path == "/slow") {
                    arrived.complete(Unit)
                    gate.await()
                }
                ok(r, "c$i")
            }) { port, log ->
                val network = AtomicReference("wifi")
                testClient(engine = { network { networkId = { network.load() } } }).use { c ->
                    val url = "https://127.0.0.1:$port/"
                    assertEquals("c0", c.get(url).bodyAsText())
                    coroutineScope {
                        val running = async { c.get(url + "slow").bodyAsText() }
                        arrived.await()
                        network.store("cellular")
                        assertEquals(listOf("c1", "c1"), List(2) { c.get(url).bodyAsText() })
                        assertTrue(log.ended.tryReceive().isFailure, "the running stream keeps the old connection open")
                        gate.complete(Unit)
                        assertEquals("c0", running.await())
                    }
                    assertEquals(0, withTimeout(10.seconds) { log.ended.receive() }, "it closed with its last stream")
                    assertEquals(1, h1(c).h2.connectionCount)
                    assertEquals("c1", c.get(url).bodyAsText())
                }
            }
        }

    /**
     * A request of the new network does not wait for a dial that began before the change: it dials at once, and the old
     * dial's request, when that comes late, takes the new network's connection.
     */
    @Test fun negative_aRequestOfTheNewNetworkDoesNotWaitForAnOldDial() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { i, r -> ok(r, "c$i") }) { port, log ->
                val network = AtomicReference("wifi")
                testClient(engine = { network { networkId = { network.load() } } }).use { c ->
                    val url = "https://127.0.0.1:$port/"
                    val dialling = CompletableDeferred<Unit>()
                    val gate = CompletableDeferred<Unit>()
                    val dials = AtomicInt(0)
                    h1(c).afterH2StartForTest = { _, _ ->
                        if (dials.fetchAndIncrement() == 0) {
                            dialling.complete(Unit)
                            gate.await()
                        }
                    }
                    val waiting = CompletableDeferred<Unit>()
                    h1(c).afterDialRefusedForTest = { waiting.complete(Unit) }
                    coroutineScope {
                        val old = async { c.get(url).bodyAsText() }
                        dialling.await()
                        val joined = async { c.get(url).bodyAsText() }
                        waiting.await() // it waits for the old network's dial
                        network.store("cellular")
                        assertEquals("c1", c.get(url).bodyAsText(), "a request of the new network")
                        assertEquals("c1", joined.await(), "the one that waited looks again")
                        gate.complete(Unit)
                        assertEquals("c1", old.await())
                    }
                    assertEquals(0, withTimeout(10.seconds) { log.ended.receive() }, "the old dial's connection is closed")
                    assertEquals("c1", c.get(url).bodyAsText())
                    assertEquals(1, h1(c).h2.connectionCount)
                    assertEquals(2, log.acceptCount)
                }
            }
        }

    /** A connection whose dial began before the change serves the request that began it, and nothing after it. */
    @Test fun negative_aConnectionDialledBeforeANetworkChangeServesOneRequest() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { i, r -> ok(r, "c$i") }) { port, log ->
                tlsH1WithSilentUdp(silentUdp = false, handler = { _, input, output -> answerAll(input, output, "other") }) { other ->
                    val network = AtomicReference("wifi")
                    testClient(engine = { network { networkId = { network.load() } } }).use { c ->
                        val url = "https://127.0.0.1:$port/"
                        val dialling = CompletableDeferred<Unit>()
                        val gate = CompletableDeferred<Unit>()
                        val dials = AtomicInt(0)
                        h1(c).afterH2StartForTest = { _, _ ->
                            if (dials.fetchAndIncrement() == 0) {
                                dialling.complete(Unit)
                                gate.await()
                            }
                        }
                        coroutineScope {
                            val old = async { c.get(url).bodyAsText() }
                            dialling.await()
                            network.store("cellular")
                            assertEquals("other", c.get("https://127.0.0.1:$other/").bodyAsText()) // the engine sees the change
                            gate.complete(Unit)
                            assertEquals("c0", old.await(), "the old dial still serves its request")
                        }
                        assertEquals(0, withTimeout(10.seconds) { log.ended.receive() }, "and its connection ends with it")
                        assertEquals(listOf("c1", "c1"), List(2) { c.get(url).bodyAsText() })
                    }
                }
            }
        }

    /** The old dial fails after the change: only its own request fails, and the newer dial of the route stays the one to wait for. */
    @Test fun negative_anOldDialThatFailsAfterANetworkChangeFailsOnlyItsRequest() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { i, r -> ok(r, "c$i") }) { port, log ->
                val network = AtomicReference("wifi")
                testClient(engine = { network { networkId = { network.load() } } }).use { c ->
                    val url = "https://127.0.0.1:$port/"
                    val dialling = List(2) { CompletableDeferred<Unit>() }
                    val gates = List(2) { CompletableDeferred<Unit>() }
                    val dials = AtomicInt(0)
                    h1(c).afterH2StartForTest = { _, _ ->
                        val n = dials.fetchAndIncrement()
                        if (n < 2) {
                            dialling[n].complete(Unit)
                            gates[n].await()
                        }
                        if (n == 0) throw kotlinx.io.IOException("the old path is gone")
                    }
                    val waiting = CompletableDeferred<Unit>()
                    coroutineScope {
                        val old = async { runCatching { c.get(url).bodyAsText() } }
                        dialling[0].await()
                        network.store("cellular")
                        val new = async { c.get(url).bodyAsText() }
                        dialling[1].await()
                        gates[0].complete(Unit)
                        assertEquals("the old path is gone", old.await().exceptionOrNull()?.message)
                        h1(c).afterDialRefusedForTest = { waiting.complete(Unit) }
                        val joined = async { c.get(url).bodyAsText() }
                        waiting.await() // not a third dial: the new network's is still in flight
                        gates[1].complete(Unit)
                        assertEquals(listOf("c1", "c1"), listOf(new, joined).awaitAll())
                    }
                    assertEquals(2, log.acceptCount)
                }
            }
        }

    // ---- requests in parallel ----

    /**
     * 20 rounds of 32 requests at once, with the default limits: the server accepts 32 connections, not a new one for nearly
     * every request. The surplus over `maxIdleConnectionsPerRoute` is closed a few seconds after the last round.
     */
    @Test fun parallelRequestsReuseTheirConnections() =
        clientTest {
            val rounds = List(20) { CompletableDeferred<Unit>() }
            val arrived = AtomicInt(0)
            val accepted = AtomicInt(0)
            tlsH1WithSilentUdp(silentUdp = false, handler = { _, input, output ->
                accepted.incrementAndFetch()
                while (readRequest(input).isNotEmpty()) {
                    // answered once the whole round is here, so that each round needs its 32 connections at once
                    val n = arrived.fetchAndIncrement()
                    if (n % 32 == 31) rounds[n / 32].complete(Unit) else rounds[n / 32].await()
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                }
            }) { port ->
                val time = TestTimeSource() // stands still: no slow round lets a grace pass
                testClient(engine = {
                    seamsForTest = RuntimeSeams(Dispatchers.Default, time)
                    connectTimeout = 30.seconds
                }).use { c ->
                    repeat(rounds.size) {
                        coroutineScope { repeat(32) { launch { assertEquals("ok", c.get("https://127.0.0.1:$port/").bodyAsText()) } } }
                    }
                    assertEquals(32, accepted.load())
                    assertEquals(32, h1(c).pool.idleCount)
                    time += SURPLUS_GRACE_MILLIS.milliseconds
                    h1(c).evictExpired()
                    assertEquals(8, h1(c).pool.liveCount)
                }
            }
        }

    // ---- no idle connections kept ----

    /**
     * `maxIdleConnectionsPerRoute = 0`: every connection closes after its exchange, also when a request waits for one, and
     * the request says so (RFC 9112 section 9.6), here to a server that would keep the connection.
     */
    @Test fun negative_aLimitOfZeroClosesEachConnectionAfterItsExchange() =
        clientTest {
            val heads = Channel<Pair<Int, List<String>?>>(Channel.UNLIMITED)
            val gate = CompletableDeferred<Unit>()
            tlsH1WithSilentUdp(silentUdp = false, handler = { i, input, output ->
                while (true) {
                    val fields = input.readRequestHead()
                    if (fields.isEmpty()) break
                    heads.trySend(i to fields["connection"])
                    gate.await()
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nc$i")
                }
            }) { port ->
                testClient(engine = {
                    pool {
                        maxConnectionsPerRoute = 1
                        maxIdleConnectionsPerRoute = 0
                    }
                    connectTimeout = 30.seconds
                }).use { c ->
                    coroutineScope {
                        val answers = List(2) { async { c.get("https://127.0.0.1:$port/").bodyAsText() } }
                        h1(c).pool.queuedForTest.first { it == 1 }
                        gate.complete(Unit)
                        assertEquals(setOf("c0", "c1"), answers.awaitAll().toSet())
                    }
                    assertEquals(listOf(0 to listOf("close"), 1 to listOf("close")), List(2) { heads.receive() })
                    assertEquals(0, h1(c).pool.liveCount)
                }
            }
        }

    /** The same limit leaves an upload that outlives its response whole, and a WebSocket handshake without `close`. */
    @Test fun negative_aLimitOfZeroCutsNoUploadAndNoUpgrade() =
        clientTest {
            val heads = Channel<List<String>?>(Channel.UNLIMITED)
            val answered = CompletableDeferred<Unit>()
            val uploaded = CompletableDeferred<String>()
            tlsH1WithSilentUdp(silentUdp = false, handler = { i, input, output ->
                if (i == 0) {
                    heads.trySend(input.readRequestHead()["connection"])
                    output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    uploaded.complete(input.toByteArray().decodeToString()) // up to the client's close
                } else {
                    val fields = input.readRequestHead()
                    heads.trySend(fields["connection"])
                    output.writeStringUtf8(switchingProtocols(fields["sec-websocket-key"]?.single()))
                    output.writeByteArray(byteArrayOf(0x88.toByte(), 0)) // Close
                    input.toByteArray()
                }
            }) { port ->
                testClient(engine = {
                    pool { maxIdleConnectionsPerRoute = 0 }
                    http1 { knownServers = KnownServers.All }
                }, block = { install(WebSockets) }).use { c ->
                    val body =
                        object : OutgoingContent.WriteChannelContent() {
                            override suspend fun writeTo(channel: ByteWriteChannel) {
                                channel.writeStringUtf8("first")
                                channel.flush()
                                answered.await()
                                channel.writeStringUtf8("second")
                            }
                        }
                    c.preparePost("https://127.0.0.1:$port/") { setBody(body) }.execute { r ->
                        assertEquals("ok", r.bodyAsText())
                        answered.complete(Unit)
                        val chunks = uploaded.await().split("\r\n") // size, data, ..., 0, two empty ones
                        assertEquals("firstsecond", chunks.filterIndexed { n, _ -> n % 2 == 1 }.joinToString(""))
                        assertEquals(listOf("0", "", ""), chunks.takeLast(3))
                    }
                    c.webSocket("wss://127.0.0.1:$port/") { closeReason.await() }
                    assertEquals(listOf(null, listOf("Upgrade")), List(2) { heads.receive() })
                }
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

    /** A pooled connection that stays silent until the socket timeout takes the route's other idle ones with it. */
    @Test fun negative_aSilentPooledConnectionTakesTheIdleOnesWithIt() =
        clientTest {
            val arrived = kotlinx.coroutines.channels.Channel<Unit>(kotlinx.coroutines.channels.Channel.UNLIMITED)
            val gate = CompletableDeferred<Unit>()
            tlsH1WithSilentUdp(silentUdp = false, handler = { i, input, output ->
                readRequest(input)
                arrived.send(Unit)
                if (i < 2) gate.await()
                output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nc$i")
                while (readRequest(input).isNotEmpty()) arrived.send(Unit) // never answers again
            }) { port ->
                testClient { install(HttpTimeout) }.use { c ->
                    val url = "https://127.0.0.1:$port/"
                    coroutineScope {
                        val two = List(2) { async { c.get(url).bodyAsText() } }
                        repeat(2) { arrived.receive() }
                        gate.complete(Unit)
                        two.awaitAll()
                    }
                    assertEquals(2, h1(c).pool.idleCount)
                    assertFailsWith<io.ktor.client.network.sockets.SocketTimeoutException> {
                        c.get(url) { timeout { socketTimeoutMillis = 200 } }
                    }
                    assertEquals("c2", c.get(url).bodyAsText())
                }
            }
        }

    // ---- dials to the endpoints of the HTTPS records ----

    /**
     * A request whose HTTPS records send it to one endpoint does not wait for another request's dial to another endpoint of
     * the origin (RFC 9113 section 9.1 counts connections by host and port); to the same endpoint it does.
     */
    @Test fun negative_aDialToOneEndpointDoesNotHoldUpAnother() =
        clientTest {
            tlsH2WithSilentUdp(onRequest = { _, r -> ok(r, "slow") }) { slow, slowLog ->
                tlsH2WithSilentUdp(onRequest = { _, r -> ok(r, "fast") }) { fast, fastLog ->
                    val endpoint = AtomicReference(slow)
                    testClient(Http3Discovery.Auto, engine = {
                        resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                        connectTimeout = 30.seconds
                        network {
                            httpsRecords =
                                HttpsRecordsForTest { name ->
                                    listOf(
                                        SvcbRecord(
                                            1,
                                            "svc.server.test",
                                            listOf("h2"),
                                            false,
                                            endpoint.load(),
                                            emptyList(),
                                            emptyList(),
                                            60,
                                            name,
                                        ),
                                    )
                                }
                        }
                    }).use { c ->
                        val dialling = CompletableDeferred<Unit>()
                        val gate = CompletableDeferred<Unit>()
                        val dials = AtomicInt(0)
                        h1(c).afterH2StartForTest = { _, _ ->
                            if (dials.fetchAndIncrement() == 0) {
                                dialling.complete(Unit)
                                gate.await()
                            }
                        }
                        val waiting = CompletableDeferred<Unit>()
                        h1(c).afterDialRefusedForTest = { waiting.complete(Unit) }
                        coroutineScope {
                            val first = async { c.get("https://server.test/").bodyAsText() }
                            dialling.await()
                            val same = async { c.get("https://server.test/").bodyAsText() }
                            waiting.await() // the same endpoint: it waits for the dial in flight
                            endpoint.store(fast)
                            assertEquals("fast", c.get("https://server.test/").bodyAsText())
                            gate.complete(Unit)
                            // the first finds the route's connection made meanwhile and closes its own
                            assertEquals(listOf("fast", "fast"), listOf(first, same).awaitAll())
                        }
                        assertEquals(1, slowLog.acceptCount)
                        assertEquals(1, fastLog.acceptCount)
                        assertEquals(1, h1(c).h2.connectionCount)
                    }
                }
            }
        }
}
