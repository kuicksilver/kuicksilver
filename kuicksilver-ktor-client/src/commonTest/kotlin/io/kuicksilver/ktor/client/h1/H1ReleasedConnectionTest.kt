// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.h1

import io.ktor.client.plugins.timeout
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.ResponseAdapter
import io.ktor.client.request.ResponseAdapterAttributeKey
import io.ktor.client.request.setBody
import io.ktor.client.request.url
import io.ktor.http.Headers
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.readLineStrict
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.client.KuicksilverEngineConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.io.IOException
import kotlinx.io.readString
import kotlin.coroutines.CoroutineContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * A connection an exchange gave back to the pool is the pool's: whatever happens to that exchange's call from then on (a
 * cancellation, a timeout, a failure while its response is handed over) leaves the connection to the next request, and
 * the release is reported once.
 */
@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class, InternalAPI::class)
class H1ReleasedConnectionTest {
    private fun request(
        method: HttpMethod = HttpMethod.Get,
        path: String = "/",
        block: HttpRequestBuilder.() -> Unit = {},
    ): HttpRequestData =
        HttpRequestBuilder()
            .apply {
                url("http://127.0.0.1:8080$path")
                this.method = method
                block()
            }.build()

    private val route = routeKeyOf(request().url, null)

    /** The responses after which a connection is given back as the head, or a body already here, is read. */
    private val responses =
        listOf(
            HttpMethod.Head to "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
            HttpMethod.Get to "HTTP/1.1 204 No Content\r\n\r\n",
            HttpMethod.Get to "HTTP/1.1 304 Not Modified\r\n\r\n",
            HttpMethod.Get to "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            HttpMethod.Get to "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
        )

    /** The server: reads a request head, answers [answers] in order, then the request lines it saw are [lines]. */
    private fun TestScope.server(
        wire: Wire,
        vararg answers: String,
        lines: MutableList<String> = mutableListOf(),
    ): MutableList<String> {
        backgroundScope.launch {
            for (answer in answers) {
                lines += wire.toServer.readLineStrict() ?: return@launch
                var length = 0
                while (true) {
                    val line = wire.toServer.readLineStrict() ?: return@launch
                    if (line.isEmpty()) break
                    if (line.startsWith("Content-Length:")) length = line.substringAfter(':').trim().toInt()
                }
                if (length > 0) wire.toServer.readByteArray(length)
                wire.fromServer.writeStringUtf8(answer)
                wire.fromServer.flush()
            }
        }
        return lines
    }

    /** A call cancelled right after its connection went idle leaves it idle and open. */
    @Test fun negative_aCallCancelledAfterItsReleaseLeavesTheIdleConnection() =
        runTest {
            for ((method, answer) in responses) {
                pooled(route) {
                    server(wire, answer)
                    onReleased = { call.cancel() }
                    runCatching { execute(request(method), coroutineContext) }
                    assertEquals(true, firstRelease.await(), answer)
                    call.join()
                    testScheduler.runCurrent()
                    assertFalse(conn.closed, "the pool's connection was closed: $answer")
                    assertEquals(listOf(true), released, answer)
                    assertSame(conn, h1.pool.acquire(route), answer)
                }.join()
            }
        }

    /**
     * The same with a request waiting for that connection (one per route): it gets the connection from the release and
     * completes on it, though it is a POST, which a connection cut under it would fail.
     */
    @Test fun negative_aCallCancelledAfterItsReleaseLeavesTheNextRequestAlone() =
        runTest {
            for ((method, answer) in responses) {
                val config = KuicksilverEngineConfig().apply { pool { maxConnectionsPerRoute = 1 } }
                pooled(route, config) {
                    adopt()
                    val lines = server(wire, answer, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnext")
                    val nextCall = Job()
                    val next =
                        async {
                            val r = h1.execute(request(HttpMethod.Post, "/next") { setBody(bytes("abc")) }, coroutineContext + nextCall)
                            (r.body as ByteReadChannel).readBuffer().readString()
                        }
                    testScheduler.runCurrent()
                    assertEquals(1, h1.pool.waiterCount, "the next request waits for the connection")
                    onReleased = {
                        onReleased = {}
                        call.cancel()
                    }
                    runCatching { execute(request(method), coroutineContext) }
                    assertEquals("next", next.await(), answer)
                    nextCall.cancel()
                    assertEquals(listOf(true, true), released, answer)
                    assertEquals(2, lines.size, "$lines")
                    assertFalse(conn.closed)
                }.join()
            }
        }

    /** The socket timeout that runs out after the release cuts nothing. */
    @Test fun negative_aSocketTimeoutAfterTheReleaseLeavesTheConnection() =
        runTest {
            for ((method, answer) in responses) {
                pooled(route) {
                    server(wire, answer)
                    var cut = 0
                    h1.inputCutForTest = { cut++ }
                    onReleased = { testScheduler.advanceTimeBy(SOCKET_TIMEOUT * 2) }
                    runCatching {
                        execute(request(method) { timeout { socketTimeoutMillis = SOCKET_TIMEOUT } }, coroutineContext)
                    }
                    testScheduler.runCurrent()
                    assertEquals(0, cut, "the timeout cut the connection's input: $answer")
                    assertFalse(conn.closed, answer)
                    assertEquals(listOf(true), released, answer)
                    assertSame(conn, h1.pool.acquire(route), answer)
                }.join()
            }
        }

    /**
     * A response that came and could not be handed over (Ktor's response adapter failed) is no stale connection: the call
     * fails with that failure, the request is not sent again, and the connection stays the pool's.
     */
    @Test fun negative_aFailureAfterTheReleaseIsTheCallsAlone() =
        runTest {
            pooled(route) {
                val lines = server(wire, "HTTP/1.1 204 No Content\r\n\r\n", "HTTP/1.1 204 No Content\r\n\r\n")
                val adapter =
                    object : ResponseAdapter {
                        override fun adapt(
                            data: HttpRequestData,
                            status: HttpStatusCode,
                            headers: Headers,
                            responseBody: ByteReadChannel,
                            outgoingContent: OutgoingContent,
                            callContext: CoroutineContext,
                        ): Any = throw IOException("the adapter failed")
                    }
                val e =
                    assertFailsWith<IOException> {
                        execute(request { attributes.put(ResponseAdapterAttributeKey, adapter) }, coroutineContext, reused = true)
                    }
                assertEquals("the adapter failed", e.message)
                assertEquals(emptyList(), retries, "the request was repeated")
                assertEquals(1, lines.size)
                assertFalse(conn.closed)
                assertEquals(listOf(true), released)
            }
        }

    /** Before the release the connection is the exchange's: a call cancelled while it waits for the head closes it, once. */
    @Test fun negative_aCallCancelledBeforeItsReleaseClosesTheConnection() =
        runTest {
            pooled(route) {
                val sent = CompletableDeferred<Unit>()
                backgroundScope.launch {
                    while (wire.toServer.readLineStrict()?.isNotEmpty() == true) continue
                    sent.complete(Unit)
                }
                val exchange = async { runCatching { execute(request(), kotlin.coroutines.coroutineContext) } }
                sent.await()
                call.cancel()
                assertTrue(exchange.await().isFailure)
                assertTrue(conn.closed)
                assertEquals(listOf(false), released)
                assertEquals(0, h1.pool.liveCount)
            }
        }

    /**
     * A call that ends while its connection waits for the upload to end, with its response's hand-over failing too: the
     * connection closes, and its release is reported once.
     */
    @Test fun negative_aFailureDuringTheUploadIsReleasedOnce() =
        runTest {
            pooled(route) {
                backgroundScope.launch {
                    while (wire.toServer.readLineStrict()?.isNotEmpty() == true) continue
                    wire.fromServer.writeStringUtf8("HTTP/1.1 204 No Content\r\n\r\n")
                    wire.fromServer.flush()
                }
                val adapter =
                    object : ResponseAdapter {
                        override fun adapt(
                            data: HttpRequestData,
                            status: HttpStatusCode,
                            headers: Headers,
                            responseBody: ByteReadChannel,
                            outgoingContent: OutgoingContent,
                            callContext: CoroutineContext,
                        ): Any = throw IOException("the adapter failed")
                    }
                val never =
                    object : OutgoingContent.ReadChannelContent() {
                        override val contentLength: Long = 3

                        override fun readFrom() =
                            io.ktor.utils.io
                                .ByteChannel()
                    }
                val r =
                    request(HttpMethod.Post) {
                        setBody(never)
                        attributes.put(ResponseAdapterAttributeKey, adapter)
                    }
                assertFailsWith<IOException> { execute(r, coroutineContext) }
                call.cancel()
                testScheduler.runCurrent()
                assertTrue(conn.closed)
                assertEquals(listOf(false), released)
                assertEquals(0, h1.pool.liveCount)
            }
        }

    /** The one of the release and the exchange's own end that comes first decides; either way one release is reported. */
    @Test fun negative_theReleaseAndTheEndOfAnExchangeExcludeEachOther() {
        val reports = mutableListOf<Boolean>()
        val given = ConnectionHold { reports += it }
        assertTrue(given.give())
        assertFalse(given.end(), "ended after it was given back")
        assertFalse(given.give())
        given.released(true)
        given.released(false)
        assertEquals(listOf(true), reports)
        val ended = ConnectionHold { reports += it }
        assertTrue(ended.end())
        assertFalse(ended.give(), "given back while it is ended")
        assertFalse(ended.given)
        assertTrue(ended.end(), "its end goes on (a timeout, then the failure it caused)")
        ended.released(false)
        ended.released(false)
        assertEquals(listOf(true, false), reports)
    }

    private fun bytes(text: String) =
        object : OutgoingContent.ByteArrayContent() {
            override val contentLength: Long = text.length.toLong()

            override fun bytes() = text.encodeToByteArray()
        }

    private companion object {
        const val SOCKET_TIMEOUT = 1_000L
    }
}
