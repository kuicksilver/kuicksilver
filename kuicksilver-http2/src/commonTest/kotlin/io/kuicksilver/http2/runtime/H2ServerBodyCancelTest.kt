// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalCoroutinesApi::class, InternalAPI::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.readBuffer
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.H2
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.io.IOException
import kotlinx.io.readByteArray
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * A handler that wants no more of its request (it cancels the request body, as Ktor's `receiveStream().use { }` does when
 * the block returns) still answers: RFC 9113 section 8.1 lets a server send a complete response before the request ended and
 * only then stop the client, with RST_STREAM NO_ERROR. What the client sends meanwhile is read and dropped.
 */
class H2ServerBodyCancelTest {
    private val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "example.com", ":path" to "/")

    private suspend fun ByteReadChannel.readAll(): ByteArray = readBuffer().readByteArray()

    private suspend fun TestScope.serverOfHandWrittenPeer(): Pair<HandWrittenPeer, H2ServerConnection> {
        val w = MemoryWire()
        val server = H2ServerConnection.start(w.toServer, w.toClient, Http2Settings.Default, backgroundScope, { w.close() }, nanos())
        val peer = HandWrittenPeer(w.toClient, w.toServer, clientPreface = false, nanos())
        peer.readIn(this)
        peer.write(H2.PREFACE, FrameEncoder.settings(IntArray(0), LongArray(0)))
        return peer to server
    }

    /** The response of a handler that cancelled its request's body arrives whole, then NO_ERROR stops the client. */
    @Test fun negative_theResponseGoesOutAfterTheRequestBodyWasCancelled() =
        runTest {
            val (peer, server) = serverOfHandWrittenPeer()
            peer.write(peer.head(1, post), peer.data(1, "0123456789"))
            val r = server.requests.receive()
            assertTrue(r.body.awaitContent(10))
            r.body.cancel(null)
            assertFalse(r.failed, "the handler gave up the request's content, not the exchange")
            r.respond(413)
            r.sendBody(ByteReadChannel("too large".encodeToByteArray()))
            runCurrent()
            assertEquals(emptyList(), peer.resets(1))
            r.release()
            runCurrent()
            assertEquals(9, peer.content(1))
            assertTrue(peer.ended(1), "the response is complete")
            assertEquals(listOf<Http2ErrorCode?>(Http2ErrorCode.NO_ERROR), peer.resets(1), "RFC 9113 section 8.1")
        }

    /** The body's reads fail with the first cancel's cause, a waiting one at once; later cancels change nothing. */
    @Test fun aCancelledRequestBodyFailsItsReaderOnly() =
        runTest {
            val (client, server) = h2Pair()
            val s = client.request(endStream = false)
            val r = server.requests.receive()
            val read = backgroundScope.async { runCatching { r.body.awaitContent(1) } }
            runCurrent()
            val why = IOException("enough")
            r.body.cancel(why)
            r.body.cancel(IOException("again"))
            assertSame(why, read.await().exceptionOrNull())
            assertSame(why, assertFailsWith<IOException> { r.body.awaitContent(1) })
            assertFalse(r.failed)
            r.respond(200, endStream = true)
            r.release()
            r.body.cancel(IOException("after the release"))
            assertEquals(200, s.response().status)
            s.release()
        }

    /**
     * The client may send its whole request to a handler that wants none of it: the dropped content gives its window back,
     * what the stream held at the cancel included, and a request that ends in order ends the stream without a reset.
     */
    @Test fun droppedRequestContentKeepsTheWindowsOpen() =
        runTest {
            val (client, server) = h2Pair()
            val s = client.request(endStream = false)
            val size = 8 shl 20 // far above the stream's and the connection's windows
            val sending =
                backgroundScope.async {
                    runCatching {
                        s.sendBody(
                            ByteReadChannel(ByteArray(size)),
                            stallMillis = null,
                        ) { error("") }
                    }
                }
            val r = server.requests.receive()
            runCurrent()
            assertFalse(sending.isCompleted, "the client is held by the window: nobody reads")
            r.body.cancel(null)
            runCurrent()
            assertTrue(sending.await().isSuccess, "${sending.await()}")
            assertTrue(r.awaitClientEnd())
            r.respond(200)
            r.sendBody(ByteReadChannel("done".encodeToByteArray()))
            r.release()
            assertEquals("done", s.body.readAll().decodeToString())
            assertFalse(r.failed)
            s.release()
        }

    /** Cancelled with all of the request there but unread: what was held gives its window back, the response goes. */
    @Test fun cancellingARequestThatArrivedWholeGivesItsWindowBack() =
        runTest {
            val (client, server) = h2Pair()
            val s = client.request(endStream = false)
            s.sendBody(ByteReadChannel(ByteArray(300_000)), stallMillis = null) { error("") }
            val r = server.requests.receive()
            runCurrent()
            assertTrue(r.awaitClientEnd())
            r.body.cancel(null)
            runCurrent()
            assertEquals(
                0L,
                server.rt.lock.withLock {
                    server.rt.core.streams
                        .getValue(r.id)
                        .unconsumed
                },
            )
            assertFailsWith<IOException> { r.body.awaitContent(1) }
            r.respond(204, endStream = true)
            r.release()
            assertEquals(204, s.response().status)
            s.release()
        }

    /** Dropped content is still held to the request's content-length (RFC 9113 section 8.1.1). */
    @Test fun negative_aMalformedRequestIsResetAlsoAfterItsBodyWasCancelled() =
        runTest {
            val (peer, server) = serverOfHandWrittenPeer()
            peer.write(peer.head(1, post + ("content-length" to "5")), peer.data(1, "hel"))
            val r = server.requests.receive()
            r.body.cancel(null)
            peer.write(peer.data(1, "lo!"))
            runCurrent()
            assertTrue(r.failed)
            assertEquals(listOf<Http2ErrorCode?>(Http2ErrorCode.PROTOCOL_ERROR), peer.resets(1))
            r.release()
        }

    /** A handler that cancelled the body and never answered: its release resets the stream, as without the cancel. */
    @Test fun aCancelledBodyWithoutAResponseIsResetAtTheRelease() =
        runTest {
            val (peer, server) = serverOfHandWrittenPeer()
            peer.write(peer.head(1, post), peer.data(1, "hel"))
            val r = server.requests.receive()
            r.body.cancel(null)
            r.release()
            runCurrent()
            assertEquals(listOf<Http2ErrorCode?>(Http2ErrorCode.CANCEL), peer.resets(1))
        }

    /** The client's reset after the cancel still fails the stream, which is what cancels the handler. */
    @Test fun aClientResetAfterTheCancelStillFailsTheStream() =
        runTest {
            val (peer, server) = serverOfHandWrittenPeer()
            peer.write(peer.head(1, post))
            val r = server.requests.receive()
            r.body.cancel(null)
            var seen: Throwable? = null
            r.invokeOnFailure { seen = it }
            peer.write(FrameEncoder.rstStream(1, Http2ErrorCode.CANCEL.code))
            runCurrent()
            assertTrue(seen is Http2Exception.StreamReset, "$seen")
            assertFailsWith<Http2Exception> { r.respond(200, endStream = true) }
            r.release()
        }
}
