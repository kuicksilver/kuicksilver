// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.h1

import io.ktor.client.plugins.timeout
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.header
import io.ktor.client.request.setBody
import io.ktor.client.request.url
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.content.ByteArrayContent
import io.ktor.http.content.OutgoingContent
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.readLineStrict
import io.ktor.utils.io.writeStringUtf8
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.io.IOException
import kotlinx.io.readString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * A request body held in memory (bytes, text) that is larger than the connection takes at once: the response is read while
 * it goes out, as for a streamed one. RFC 9112 section 9.5: "A client sending a message body SHOULD monitor the network
 * connection for an error response while it is transmitting the request."
 */
@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
class H1ByteBodyTest {
    private fun request(
        size: Int = BIG,
        method: HttpMethod = HttpMethod.Put,
        block: HttpRequestBuilder.() -> Unit = {},
    ): HttpRequestData =
        HttpRequestBuilder()
            .apply {
                url("http://127.0.0.1:1/upload") // nothing listens there: a repeat cannot connect
                this.method = method
                setBody(ByteArrayContent(ByteArray(size)))
                block()
            }.build()

    private val route = routeKeyOf(request(0).url, null)

    private suspend fun Wire.readHead() {
        while (toServer.readLineStrict()?.isNotEmpty() == true) continue
    }

    private suspend fun Wire.answer(text: String) {
        fromServer.writeStringUtf8(text)
        fromServer.flush()
    }

    private suspend fun body(r: io.ktor.client.request.HttpResponseData) = (r.body as ByteReadChannel).readBuffer().readString()

    /** A server that answers from the head and stops reading: the call has its answer, and the connection is not reused. */
    @Test fun anEarlyAnswerFromAServerThatStoppedReadingIsTheCalls() =
        runTest {
            pooled(route, takes = TAKEN) {
                backgroundScope.launch {
                    wire.readHead()
                    wire.answer("HTTP/1.1 413 Content Too Large\r\nContent-Length: 4\r\n\r\nfull")
                }
                val response = execute(request(), coroutineContext)
                assertEquals(413, response.statusCode.value)
                assertEquals("full", body(response))
                assertEquals(0, h1.pool.idleCount)
                call.cancel()
                assertEquals(false, firstRelease.await())
                assertTrue(conn.closed)
                assertEquals(listOf(false), released)
            }
        }

    /** With `Connection: close` the upload stops and the connection closes with the answer (section 9.5). */
    @Test fun anEarlyAnswerWithConnectionCloseStopsTheUpload() =
        runTest {
            for (method in listOf(HttpMethod.Put, HttpMethod.Post)) {
                pooled(route, takes = TAKEN) {
                    backgroundScope.launch {
                        wire.readHead()
                        wire.answer("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                    }
                    val response = execute(request(method = method), coroutineContext, reused = true)
                    assertEquals(401, response.statusCode.value)
                    assertEquals("", body(response))
                    assertTrue(conn.closed)
                    assertEquals(listOf(false), released)
                    assertEquals(emptyList(), retries)
                }.join()
            }
        }

    /** The same after a 100 Continue, when the body goes out once the response is being read. */
    @Test fun anAnswerAfterContinueIsReadWhileTheBodyGoesOut() =
        runTest {
            pooled(route, takes = TAKEN) {
                backgroundScope.launch {
                    wire.readHead()
                    wire.answer("HTTP/1.1 100 Continue\r\n\r\n")
                    wire.answer("HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                }
                val response = execute(request { header(HttpHeaders.Expect, "100-continue") }, coroutineContext)
                assertEquals(413, response.statusCode.value)
            }
        }

    /** A body a server takes whole leaves the connection reusable, whatever its size. */
    @Test fun aBodyTakenWholeKeepsTheConnection() =
        runTest {
            for (size in listOf(0, 1, SMALL, SMALL + 1, BIG)) {
                pooled(route) {
                    backgroundScope.launch {
                        wire.readHead()
                        wire.toServer.readByteArray(size)
                        wire.answer("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    }
                    assertEquals("ok", body(execute(request(size), coroutineContext)), "$size bytes")
                    assertEquals(listOf(true), released, "$size bytes")
                    assertSame(conn, h1.pool.acquire(route))
                }.join()
            }
        }

    /**
     * A pooled connection the server had closed is still replaced once for an idempotent request with such a body (the
     * bytes are there to send again), and never for a POST.
     */
    @Test fun negative_aStaleConnectionIsReplacedForBytesOfAnySize() =
        runTest {
            for ((method, repeats) in listOf(HttpMethod.Put to 1, HttpMethod.Post to 0)) {
                for (size in listOf(SMALL, BIG)) {
                    pooled(route) {
                        backgroundScope.launch {
                            wire.readHead()
                            wire.toServer.cancel(IOException("Broken pipe"))
                            wire.fromServer.flushAndClose()
                        }
                        assertTrue(runCatching { execute(request(size, method), coroutineContext, reused = true) }.isFailure)
                        assertEquals(repeats, retries.size, "${method.value}, $size bytes: $retries")
                        assertEquals(false, released.first())
                        assertTrue(conn.closed)
                    }.join()
                }
            }
        }

    /** The socket timeout measures inactivity: a body the server takes slowly, but takes, does not run into it. */
    @Test fun aBodyThatKeepsMovingRestartsTheSocketTimeout() =
        runTest {
            for (method in listOf(HttpMethod.Put, HttpMethod.Post)) {
                pooled(route) {
                    backgroundScope.launch {
                        wire.readHead()
                        repeat(PIECES) {
                            delay(700)
                            wire.toServer.readByteArray(BIG / PIECES)
                        }
                        wire.answer("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    }
                    val r = execute(request(method = method) { timeout { socketTimeoutMillis = 1_000 } }, coroutineContext)
                    assertEquals("ok", body(r))
                    assertEquals(listOf(true), released)
                }.join()
            }
        }

    /** A body of another length than it declares fails as such: it is the application's error, not a stale connection's. */
    @Test fun negative_aBodyOfAnotherLengthIsNotRepeated() =
        runTest {
            pooled(route) {
                backgroundScope.launch { wire.readHead() }
                val wrong =
                    object : OutgoingContent.ByteArrayContent() {
                        override val contentLength: Long = BIG + 1L

                        override fun bytes() = ByteArray(BIG)
                    }
                val e =
                    assertFailsWith<IllegalStateException> {
                        execute(request { setBody(wrong) }, coroutineContext, reused = true)
                    }
                assertTrue(e.message!!.contains("fewer bytes than its Content-Length"), "$e")
                assertEquals(emptyList(), retries)
                assertTrue(conn.closed)
            }
        }

    /** A call cancelled in the middle of such an upload closes the connection, once. */
    @Test fun negative_aCallCancelledDuringTheUploadClosesTheConnection() =
        runTest {
            pooled(route, takes = TAKEN) {
                val exchange = launch { runCatching { execute(request(), kotlin.coroutines.coroutineContext) } }
                testScheduler.runCurrent()
                assertFalse(conn.closed)
                call.cancel()
                exchange.join()
                assertTrue(conn.closed)
                assertEquals(listOf(false), released)
                assertEquals(0, h1.pool.liveCount)
            }
        }

    private companion object {
        /** A body written before the response is looked at, and one the in-memory connection does not take at once. */
        const val SMALL = 64 * 1024
        const val BIG = 4 * 1024 * 1024

        /** The pieces a slow server takes such a body in: each what the in-memory connection holds (1 MiB). */
        const val PIECES = 4

        /** What a server that stops reading takes: the head, and none of the body that follows it. */
        const val TAKEN = 1_000L
    }
}
