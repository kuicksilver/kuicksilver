// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalCoroutinesApi::class, InternalAPI::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.readAvailable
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
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * Only a message whose content was all delivered ends its body in order (RFC 9113 section 8.1.1: "Clients MUST NOT accept
 * a malformed response"). A stream that failed stays failed, whatever of the peer's is still to be dispatched behind the
 * failure, and a body whose content was dropped with the stream says so instead of ending.
 */
class H2FailedMessageEndTest {
    private suspend fun ByteReadChannel.readAll(): ByteArray = readBuffer().readByteArray()

    /** More content than its content-length, with the trailers in the same read: the body fails as malformed. */
    @Test fun negative_contentPastItsLengthFailsTheBodyWithTrailersBehindIt() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer()
            val s = client.request()
            runCurrent()
            peer.write(
                peer.head(s.id, listOf(":status" to "200", "content-length" to "5")),
                peer.data(s.id, "hello"),
                peer.data(s.id, "X"),
                peer.head(s.id, listOf("grpc-status" to "0"), endStream = true),
            )
            assertEquals(200, s.response().status)
            runCurrent()
            assertFailsWith<Http2Exception.MalformedMessage> { s.body.readAll() }
            assertFalse(s.body.isClosedForRead, "failed, never at its end")
            assertFalse(s.awaitServerEnd())
            assertNull(s.trailers, "the fields of a failed message are not delivered")
            s.release()
        }

    /** The same with the content already taken: the bytes read stay read, the end is the failure. */
    @Test fun negative_aReaderThatTookTheContentStillFindsTheFailure() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer()
            val s = client.request()
            runCurrent()
            peer.write(peer.head(s.id, listOf(":status" to "200", "content-length" to "5")), peer.data(s.id, "hello"))
            assertEquals(5, s.body.readAvailable(ByteArray(16), 0, 16))
            val rest = backgroundScope.async { runCatching { s.body.awaitContent(1) } }
            runCurrent()
            peer.write(peer.data(s.id, "X"), peer.head(s.id, listOf("a" to "b"), endStream = true))
            assertFailsWith<Http2Exception.MalformedMessage> { rest.await().getOrThrow() }
            s.release()
        }

    /** A request's content past its content-length, with its trailers behind it: the handler's read fails too. */
    @Test fun negative_aRequestPastItsLengthFailsTheHandlersReadWithTrailersBehindIt() =
        runTest {
            val (peer, server) = serverOfHandWrittenPeer()
            peer.write(
                peer.head(1, post(length = 5)),
                peer.data(1, "hello"),
                peer.data(1, "X"),
                peer.head(1, listOf("a" to "b"), endStream = true),
            )
            val r = server.requests.receive()
            runCurrent()
            assertTrue(r.failed)
            assertFailsWith<Http2Exception.MalformedMessage> { r.body.readAll() }
            assertFalse(r.awaitClientEnd())
            r.release()
            runCurrent()
            assertEquals(listOf<Http2ErrorCode?>(Http2ErrorCode.PROTOCOL_ERROR), peer.resets(1))
        }

    /**
     * The request's sender fails between the server's trailers being read and being dispatched: the stream's unread content
     * went with it, so the trailers do not make the response complete.
     */
    @Test fun negative_trailersDispatchedAfterTheSenderFailedDoNotEndTheBody() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer()
            val s = client.request(endStream = false)
            val source = ByteChannel()
            val sending = backgroundScope.async { runCatching { s.sendBody(source, stallMillis = null) { error("no stall") } } }
            runCurrent()
            peer.write(peer.head(s.id, listOf(":status" to "200")), peer.data(s.id, "abc"))
            s.response()
            runCurrent()
            client.rt.receiveWithoutDispatchForTest(peer.head(s.id, listOf("a" to "b"), endStream = true))
            client.rt.holdDispatchForTest() // the reader's thread is between the lock and the dispatch
            val why = IOException("the source failed")
            source.cancel(why)
            assertTrue(sending.await().isFailure)
            client.rt.releaseDispatchForTest()
            runCurrent()
            val e = assertFailsWith<Throwable> { s.body.readAll() }
            assertSame(s.failure, e)
            assertNull(s.trailers)
            s.release()
        }

    /**
     * Content shorter than its content-length, ended by trailers: the message is malformed (RFC 9113 section 8.1.1), so
     * its trailers are not delivered either.
     */
    @Test fun negative_theTrailersOfAMessageShorterThanItsLengthAreNotDelivered() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer()
            val s = client.request()
            runCurrent()
            peer.write(
                peer.head(s.id, listOf(":status" to "200", "content-length" to "5")),
                peer.data(s.id, "hell"),
                peer.head(s.id, listOf("grpc-status" to "0"), endStream = true),
            )
            assertEquals(200, s.response().status)
            runCurrent()
            assertNull(s.trailers, "the fields of a failed message are not delivered")
            assertFailsWith<Http2Exception.MalformedMessage> { s.body.readAll() }
            assertFalse(s.awaitServerEnd())
            s.release()
        }

    /** The stream fails while the event that ends its message is being dispatched: it has failed, it does not end as well. */
    @Test fun negative_aStreamCancelledAsItsHeadArrivesDoesNotEndInOrder() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer()
            val s = client.request()
            s.onAnsweredForTest { s.cancel() } // between the head's delivery and the end of the message
            runCurrent()
            peer.write(peer.head(s.id, listOf(":status" to "200"), endStream = true))
            assertEquals(200, s.response().status)
            runCurrent()
            assertFailsWith<Http2Exception> { s.body.readAll() }
            assertFalse(s.body.isClosedForRead)
            assertFalse(s.awaitServerEnd())
            s.release()
        }

    /** A request shorter than its content-length, ended by trailers: it fails, and its handler's read with it. */
    @Test fun negative_aRequestShorterThanItsLengthEndedByTrailersFailsTheHandlersRead() =
        runTest {
            val (peer, server) = serverOfHandWrittenPeer()
            peer.write(peer.head(1, post(length = 5)), peer.data(1, "hell"), peer.head(1, listOf("a" to "b"), endStream = true))
            val r = server.requests.receive()
            runCurrent()
            assertTrue(r.failed)
            assertFailsWith<Http2Exception.MalformedMessage> { r.body.readAll() }
            assertFalse(r.awaitClientEnd())
            r.release()
            runCurrent()
            assertEquals(listOf<Http2ErrorCode?>(Http2ErrorCode.PROTOCOL_ERROR), peer.resets(1))
        }

    /** The server's side of a failure between the trailers' reading and their dispatch: the request stays failed. */
    @Test fun negative_requestTrailersDispatchedAfterTheStreamFailedDoNotEndTheRequest() =
        runTest {
            val (peer, server) = serverOfHandWrittenPeer()
            peer.write(peer.head(1, post(length = 3)), peer.data(1, "abc"))
            val r = server.requests.receive()
            runCurrent()
            server.rt.receiveWithoutDispatchForTest(peer.head(1, listOf("a" to "b"), endStream = true))
            server.rt.holdDispatchForTest() // the reader's thread is between the lock and the dispatch
            r.reset(Http2ErrorCode.CANCEL)
            server.rt.releaseDispatchForTest()
            runCurrent()
            assertFailsWith<Http2Exception> { r.body.readAll() }
            assertFalse(r.awaitClientEnd())
            r.release()
        }

    private fun post(length: Int): List<Pair<String, String>> =
        listOf(":method" to "POST", ":scheme" to "https", ":authority" to "example.com", ":path" to "/", "content-length" to "$length")

    private suspend fun TestScope.serverOfHandWrittenPeer(): Pair<HandWrittenPeer, H2ServerConnection> {
        val w = MemoryWire()
        val server = H2ServerConnection.start(w.toServer, w.toClient, Http2Settings.Default, backgroundScope, { w.close() }, nanos())
        val peer = HandWrittenPeer(w.toClient, w.toServer, clientPreface = false, nanos())
        peer.readIn(this)
        peer.write(H2.PREFACE, FrameEncoder.settings(IntArray(0), LongArray(0)))
        return peer to server
    }

    /** The other order: a message that ended first stays complete, whatever its sender does after. */
    @Test fun aMessageCompleteBeforeTheSenderFailedStaysComplete() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer()
            val s = client.request(endStream = false)
            val source = ByteChannel()
            val sending = backgroundScope.async { runCatching { s.sendBody(source, stallMillis = null) { error("no stall") } } }
            runCurrent()
            peer.write(
                peer.head(s.id, listOf(":status" to "200")),
                peer.data(s.id, "abc"),
                peer.head(s.id, listOf("a" to "b"), endStream = true),
            )
            s.response()
            runCurrent()
            source.cancel(IOException("the source failed"))
            assertTrue(sending.await().isFailure)
            assertEquals("abc", s.body.readAll().decodeToString())
            assertEquals(listOf("a" to "b"), s.trailers)
            s.release()
        }

    /** The stream was given back with content nobody had read: a read after that fails, it does not find an end. */
    @Test fun negative_aBodyReadAfterItsStreamWasReleasedIsNotComplete() =
        runTest {
            val (client, server) = h2Pair()
            val body = ByteArray(40_000)
            val up = client.request(endStream = false)
            up.sendBody(ByteReadChannel(body), stallMillis = null) { error("no stall") }
            val r = server.requests.receive()
            runCurrent()
            assertTrue(r.body.awaitContent(1))
            r.respond(200)
            r.sendBody(ByteReadChannel(body))
            r.release()
            assertFailsWith<IOException> { r.body.readAll() }
            assertEquals(200, up.response().status)
            runCurrent()
            assertTrue(up.body.awaitContent(1))
            up.release()
            assertFailsWith<IOException> { up.body.readAll() }
        }

    /** A handler that answered and left while the client still sends: a read still waiting for content fails at once. */
    @Test fun negative_aReadWaitingWhenItsStreamIsReleasedFails() =
        runTest {
            val (client, server) = h2Pair()
            client.request(endStream = false)
            val r = server.requests.receive()
            val read = backgroundScope.async { runCatching { r.body.awaitContent(1) } }
            runCurrent()
            r.respond(200, endStream = true)
            r.release()
            runCurrent()
            assertTrue(read.isCompleted, "the read does not wait for content that is dropped")
            assertFailsWith<IOException> { read.await().getOrThrow() }
        }

    /** A body read to its last byte before the release has its end after it, though nobody asked for the end yet. */
    @Test fun aBodyReadWholeHasItsEndAfterTheRelease() =
        runTest {
            val (client, server) = h2Pair()
            val s = client.request()
            val r = server.requests.receive()
            r.respond(200)
            r.sendBody(ByteReadChannel("hello".encodeToByteArray()))
            r.release()
            runCurrent()
            assertEquals(5, s.body.readAvailable(ByteArray(16), 0, 16))
            s.release()
            assertFalse(s.body.awaitContent(1))
            assertTrue(s.body.isClosedForRead)
        }
}
