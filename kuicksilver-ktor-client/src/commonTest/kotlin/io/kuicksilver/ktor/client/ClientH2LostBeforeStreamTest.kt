// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, kotlin.concurrent.atomics.ExperimentalAtomicApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.network.sockets.ConnectTimeoutException
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.server.request.httpVersion
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readByteArray
import io.kuicksilver.http2.runtime.H2ClientConnection
import io.kuicksilver.http2.runtime.Http2Exception
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicReference
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * A new HTTP/2 connection whose transport is lost before the request got its stream, by something other than the
 * server's refusal of this client's credentials (here a transport failure, as a reset or a truncation ends it: the
 * connection is aborted with an IOException): the TCP setup failed, so the request, never sent, goes again (RFC 9113
 * section 8.7, as after its stream), and in a race HTTP/3 may still win. [io.kuicksilver.ktor.client.h1.H1Pool.afterH2StartForTest] ends the first connection
 * before the pool hands it out; the refusal itself is ClientMissingCertificateTest's.
 */
class ClientH2LostBeforeStreamTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private suspend fun withServer(block: suspend (port: Int) -> Unit) {
        val (server, port) =
            testServer(configure = { http2 { enabled = true } }) {
                routing { get("/") { call.respondText("ok ${call.request.httpVersion}") } }
            }
        try {
            block(port)
        } finally {
            server.stopSuspend(100, 1000)
        }
    }

    /** Over TCP alone: the call is repeated on a new connection, once, and served there over HTTP/2. */
    @Test fun aLossBeforeTheFirstStreamIsRepeated() =
        clientTest {
            withServer { port ->
                val retries = AtomicReference(emptyList<Throwable>())
                testClient(engine = {
                    observability {
                        eventListener =
                            object : KuicksilverEventListener() {
                                override fun retry(
                                    request: HttpRequestData,
                                    attempt: Int,
                                    cause: Throwable,
                                ) {
                                    while (true) {
                                        val l = retries.load()
                                        if (retries.compareAndSet(l, l + cause)) break
                                    }
                                }
                            }
                    }
                }).use { c ->
                    val started = AtomicInt(0)
                    (c.engine as KuicksilverEngine).h1.afterH2StartForTest = { client, _ ->
                        if (started.fetchAndAdd(1) == 0) {
                            client.abort(kotlinx.io.IOException("connection reset (the test)"))
                            client.awaitClosed()
                        }
                    }
                    val r = c.get("https://127.0.0.1:$port/")
                    assertEquals(HttpProtocolVersion.HTTP_2_0, r.version)
                    assertEquals("ok HTTP/2", r.bodyAsText())
                    assertEquals(2, started.load(), "a second connection served the repeat")
                    val cause = retries.load().singleOrNull()
                    assertIs<Http2Exception.ConnectionClosed>(cause, "one retry, for the lost connection: ${retries.load()}")
                }
            }
        }

    /**
     * In a race (Preferred): the TCP side's connection is lost before the request got its stream, and only then may the
     * HTTP/3 setup start ([io.kuicksilver.ktor.client.h3.H3Pool.beforeSetupForTest]): the TCP setup failed, HTTP/3 wins the
     * race and serves the call.
     */
    @Test fun aLossBeforeTheFirstStreamLetsHttp3WinTheRace() =
        h3Test {
            withServer { port ->
                testClient(Http3Discovery.Preferred).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val tcpLost = CompletableDeferred<Unit>()
                    engine.h3.beforeSetupForTest = { tcpLost.await() }
                    engine.h1.afterH2StartForTest = { client, _ ->
                        client.abort(kotlinx.io.IOException("connection reset (the test)"))
                        client.awaitClosed()
                        tcpLost.complete(Unit)
                    }
                    val r = c.get("https://127.0.0.1:$port/")
                    assertEquals(HttpProtocolVersion.HTTP_3_0, r.version)
                    assertEquals("ok HTTP/3", r.bodyAsText())
                    assertTrue(tcpLost.isCompleted, "the TCP side was lost first")
                    assertNotNull(r.kuicksilverDiagnostics)
                }
            }
        }

    /** Counts the `retry` events. */
    private class Repeats : KuicksilverEventListener() {
        val count = AtomicInt(0)

        override fun retry(
            request: HttpRequestData,
            attempt: Int,
            cause: Throwable,
        ) {
            count.fetchAndAdd(1)
        }
    }

    /**
     * The server's preface wait ended before the request got its stream, as when TCP and TLS spent the connect timeout (RFC
     * 9113 section 3.4): the call's connect timeout, on its one connection, not the loss of a connection to be repeated
     * with another connect timeout each. [beforeHandOut]: before the pool reserved the stream, else right after it.
     */
    private fun missedBeforeTheStream(beforeHandOut: Boolean) =
        clientTest {
            tlsWithSilentUdp(listOf("h2"), silentUdp = false, handler = { _, _, input, _ ->
                runCatching { input.readBuffer() }
            }) { port ->
                val repeats = Repeats()
                testClient(engine = {
                    connectTimeout = 20.seconds
                    observability { eventListener = repeats }
                }).use { c ->
                    val h1 = (c.engine as KuicksilverEngine).h1
                    val started = AtomicReference(emptyList<H2ClientConnection>())
                    val miss: suspend () -> Unit = {
                        started.load().last().let {
                            it.endPrefaceWaitForTest()
                            it.awaitClosed()
                        }
                    }
                    h1.prefaceTimeoutForTest = { 1.minutes }
                    h1.afterH2StartForTest = { client, _ ->
                        started.store(started.load() + client)
                        if (beforeHandOut) miss()
                    }
                    if (!beforeHandOut) h1.obtainedForTest = miss
                    val e = assertFailsWith<ConnectTimeoutException> { c.post("https://127.0.0.1:$port/") { setBody("x") } }
                    assertTrue("connect_timeout=20000 ms" in e.message.orEmpty(), "${e.message}")
                    assertTrue(started.load().single().serverPrefaceMissed, "one connection, its preface missed")
                    assertEquals(0, repeats.count.load(), "no repeat")
                }
            }
        }

    @Test fun negative_prefaceMissedBeforeTheStreamWasReservedIsAConnectTimeout() = missedBeforeTheStream(beforeHandOut = true)

    @Test fun negative_prefaceMissedBeforeTheReservedStreamOpenedIsAConnectTimeout() = missedBeforeTheStream(beforeHandOut = false)

    /**
     * The wait that ends under a pooled connection's reserved stream was the call's that opened the connection: the next
     * call spent nothing of its own connect timeout on it, so its request, never sent, goes again on a new connection (RFC
     * 9113 section 8.7).
     */
    @Test fun aPooledConnectionWhosePrefaceIsMissedUnderAReservedStreamIsRepeated() =
        clientTest {
            val firstSeen = CompletableDeferred<Unit>()
            tlsWithSilentUdp(listOf("h2"), silentUdp = false, handler = { index, _, input, output ->
                if (index == 0) {
                    runCatching {
                        input.readByteArray(24 + 9) // the preface and a frame's head: the connection carries something
                        firstSeen.complete(Unit)
                        input.readBuffer()
                    }
                } else {
                    rawH2Server(input, output)
                }
            }) { port ->
                val repeats = Repeats()
                testClient(engine = {
                    connectTimeout = 20.seconds
                    observability { eventListener = repeats }
                }).use { c ->
                    val h1 = (c.engine as KuicksilverEngine).h1
                    h1.prefaceTimeoutForTest = { 1.minutes }
                    val firstObtained = CompletableDeferred<Unit>()
                    h1.obtainedForTest = { firstObtained.complete(Unit) }
                    coroutineScope {
                        val first = launch { runCatching { c.get("https://127.0.0.1:$port/1") } }
                        firstObtained.await()
                        firstSeen.await()
                        first.cancelAndJoin()
                    }
                    val pooled = h1.h2.connectionsForTest().single()
                    val once = AtomicInt(0)
                    val reservedOnIt = AtomicInt(0)
                    h1.obtainedForTest = {
                        if (once.fetchAndAdd(1) == 0) {
                            reservedOnIt.store(pooled.client.reservedStreams)
                            pooled.client.endPrefaceWaitForTest()
                            pooled.client.awaitClosed()
                        }
                    }
                    assertEquals(200, c.get("https://127.0.0.1:$port/2").status.value)
                    assertTrue(pooled.client.serverPrefaceMissed, "the pooled connection's preface was missed")
                    assertEquals(1, reservedOnIt.load(), "the second call had its stream reserved on the pooled connection")
                    assertEquals(1, repeats.count.load(), "one repeat, on a new connection")
                }
            }
        }
}
