// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalCoroutinesApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.setBody
import io.ktor.client.request.url
import io.ktor.http.HttpMethod
import io.ktor.http.content.OutgoingContent
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.readLineStrict
import io.ktor.utils.io.toByteArray
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.client.h1.pooled
import io.kuicksilver.ktor.client.h1.routeKeyOf
import io.kuicksilver.ktor.client.h3.TouchedBody
import io.kuicksilver.testkit.WakesWithNothing
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A request body from a channel of the application's whose wait comes back with nothing while it is open
 * ([WakesWithNothing]), through what the client reads it with: neither a byte of the body nor its end.
 */
class WakesWithNothingTest {
    private val content = ByteArray(20_005) { (it * 31 + it / 251).toByte() }

    /** [n] bytes of [content] with such waits before, between and after them. */
    private fun source(n: Int): WakesWithNothing {
        val cuts = listOf(0, 3, 5, n).filter { it <= n }.distinct()
        return WakesWithNothing(cuts.zipWithNext().flatMap { (from, to) -> listOf(null, null, content.copyOfRange(from, to)) } + null)
    }

    private val wrappers: Map<String, (ByteReadChannel) -> ByteReadChannel> =
        mapOf(
            "declared length" to { DeclaredLengthBody(it, 5) },
            "socket timeout" to { ConsumedBody(it, Activity()) },
            "kept for a repeat" to { TouchedBody(it, TouchedBody.Mark()) },
        )

    /** The bytes of a body that has its declared length go through, and it ends cleanly. */
    @Test fun aBodyOfItsDeclaredLengthIsWhole() =
        runTest {
            for (n in listOf(5, content.size)) {
                val body = DeclaredLengthBody(source(n), n.toLong())
                assertContentEquals(content.copyOf(n), body.toByteArray(), "$n bytes")
                assertNull(body.closedCause, "$n bytes")
            }
        }

    /** No byte past the declared length is handed on, and a body short of it does not end cleanly. */
    @Test fun negative_aBodyOfAnotherLengthFails() =
        runTest {
            val longer = assertFailsWith<IllegalStateException> { DeclaredLengthBody(source(6), 5).toByteArray() }
            assertTrue("more bytes" in longer.message.orEmpty(), "$longer")
            val shorter = assertFailsWith<IllegalStateException> { DeclaredLengthBody(source(4), 5).toByteArray() }
            assertTrue("fewer bytes" in shorter.message.orEmpty(), "$shorter")
        }

    /** The HTTP/1.1 copy looks for a byte past the declared length. */
    @Test fun theHttp1LengthCheck() =
        runTest {
            fun request(n: Int) =
                HttpRequestBuilder()
                    .apply {
                        url("http://127.0.0.1:1/upload")
                        method = HttpMethod.Post
                        setBody(
                            object : OutgoingContent.ReadChannelContent() {
                                override val contentLength = 5L

                                override fun readFrom() = source(n)
                            },
                        )
                    }.build()
            pooled(routeKeyOf(request(5).url, null)) {
                backgroundScope.launch {
                    while (wire.toServer.readLineStrict()?.isNotEmpty() == true) continue
                    assertContentEquals(content.copyOf(5), wire.toServer.readByteArray(5))
                    wire.fromServer.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    wire.fromServer.flush()
                }
                assertEquals(200, execute(request(5), coroutineContext).statusCode.value)
            }.join()
            pooled(routeKeyOf(request(6).url, null)) {
                val e = assertFailsWith<IllegalStateException> { execute(request(6), coroutineContext) }
                assertTrue("more bytes" in e.message.orEmpty(), "$e")
            }.join()
        }

    /** A wait that brought nothing takes nothing of the body: it can still go to the repeat after a 421. */
    @Test fun aBodyThatGaveNothingIsKeptForARepeat() =
        runTest {
            val gate = ByteChannel()
            var woken = false
            val source =
                object : ByteReadChannel by gate {
                    override suspend fun awaitContent(min: Int): Boolean {
                        if (woken) return gate.awaitContent(min)
                        woken = true
                        return true
                    }
                }
            val mark = TouchedBody.Mark()
            val reading = launch { TouchedBody(source, mark).awaitContent(1) }
            runCurrent()
            assertTrue(woken)
            assertFalse(mark.touched)
            assertTrue(mark.keep())
            reading.cancel()
        }

    /** A body closed in a wait that still returns true: its end, its failure or its missing bytes, never another wait. */
    @Test fun negative_aBodyClosedInAWaitEnds() =
        runTest {
            for ((name, wrapper) in wrappers) {
                assertFalse(wrapper(ClosedInAWait(content.copyOf(5), null)).awaitContent(6), name)
                val failed = assertFailsWith<IOException>(name) { wrapper(ClosedInAWait(content.copyOf(5), "no more")).awaitContent(6) }
                assertEquals("no more", failed.message, name)
            }
            val shorter =
                assertFailsWith<IllegalStateException> { DeclaredLengthBody(ClosedInAWait(content.copyOf(4), null), 5).awaitContent(5) }
            assertTrue("fewer bytes" in shorter.message.orEmpty(), "$shorter")
        }

    /** Has [bytes], and closes in the wait for more, which returns true: cleanly, or with [failure]. */
    private class ClosedInAWait(
        bytes: ByteArray,
        private val failure: String?,
    ) : ByteReadChannel {
        private var waits = 0

        @InternalAPI
        override val readBuffer: Buffer = Buffer().apply { write(bytes) }
        override val closedCause: Throwable? get() = failure?.takeIf { waits > 0 }?.let(::IOException)

        @OptIn(InternalAPI::class)
        override val isClosedForRead: Boolean get() = waits > 0 && readBuffer.exhausted()

        override suspend fun awaitContent(min: Int): Boolean {
            check(++waits < 1_000) { "waited for more of a closed body" }
            return true
        }

        override fun cancel(cause: Throwable?) = Unit
    }

    /** The socket timeout runs on while waits bring nothing, whatever they return: the application gives no content. */
    @Test fun negative_waitsForNothingAreNoProgress() =
        runTest {
            for (returned in listOf(true, false)) waitsAreNoProgress(returned)
        }

    private suspend fun TestScope.waitsAreNoProgress(returned: Boolean) =
        coroutineScope {
            val start = currentTime
            val activity = Activity()
            val open = ByteChannel()
            val wakes = Channel<Unit>()
            val source =
                object : ByteReadChannel by open {
                    override suspend fun awaitContent(min: Int): Boolean {
                        wakes.receive()
                        return returned
                    }
                }
            val reading =
                launch {
                    val body = ConsumedBody(source, activity)
                    assertFailsWith<Timeout> { activity.within(1_000, { Timeout() }) { while (!body.awaitContent(1)) continue } }
                    assertEquals(1_000L, currentTime - start, "waits that return $returned")
                }
            repeat(9) {
                advanceTimeBy(100)
                wakes.send(Unit)
            }
            reading.join()
        }

    private class Timeout : Exception()

    /** A channel whose waits all come back at once leaves the thread to the one that gives its content. */
    @Test fun aReaderThatIsWokenForNothingLeavesItsThread() =
        runTest {
            for ((name, wrapper) in wrappers) {
                val open = ByteChannel()
                var waits = 0
                val source =
                    object : ByteReadChannel by open {
                        override suspend fun awaitContent(min: Int): Boolean {
                            check(++waits < 1_000) { "$name: the reader kept the thread" }
                            return !open.isClosedForRead
                        }
                    }
                launch {
                    open.writeFully(content, 0, 5)
                    open.flushAndClose()
                }
                assertContentEquals(content.copyOf(5), wrapper(source).toByteArray(), name)
            }
        }
}
