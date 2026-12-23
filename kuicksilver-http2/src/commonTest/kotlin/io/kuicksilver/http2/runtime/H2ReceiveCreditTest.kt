// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, ExperimentalKuicksilverApi::class, ExperimentalCoroutinesApi::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readByte
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.core.ContentQueue
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.H2
import io.kuicksilver.http2.hpack.HpackEncoder
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.io.readByteArray
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration

/**
 * The receive side's ledger (RFC 9113 section 5.2): content is credited to the peer as the application reads it, not as
 * this side buffers it, so what a connection holds stays within its windows plus a read-ahead per body; and content of a
 * stream that failed, whose window the core gave back at the reset, is not held on.
 */
class H2ReceiveCreditTest {
    /** Frames of these sizes: more than one read-ahead in all, with boundaries that do not fall on it. */
    private val sizes = listOf(10_000, 16_384, 1, 9_000, 16_384)
    private val total = sizes.sum()

    private fun content(stream: Int) = ByteArray(total) { (it * 31 + stream).toByte() }

    private class Raw {
        val toServer = ByteChannel()
        val toClient = ByteChannel()
        val hpack = HpackEncoder()

        suspend fun write(vararg frames: ByteArray) {
            for (f in frames) toClient.writeFully(f)
            toClient.flush()
        }

        fun close() {
            toServer.close()
            toClient.close()
        }
    }

    private suspend fun TestScope.client(raw: Raw): H2ClientConnection {
        val c =
            H2ClientConnection.start(
                raw.toClient,
                raw.toServer,
                Http2Settings.Default,
                backgroundScope,
                Duration.INFINITE,
                { raw.close() },
                clock = { testScheduler.currentTime * 1_000_000 },
            )
        raw.write(FrameEncoder.settings(IntArray(0), LongArray(0)), FrameEncoder.settingsAck())
        runCurrent()
        return c
    }

    private fun H2ClientConnection.get(): H2ClientStream {
        assertTrue(tryReserve())
        return open("GET", "https", "example.com", "/", emptyList(), endStream = true)
    }

    /** The response of [s]: its head and [content] in frames of [sizes], the last with END_STREAM when [end]. */
    private suspend fun Raw.respond(
        s: H2ClientStream,
        content: ByteArray,
        end: Boolean,
        sizes: List<Int>,
    ) {
        write(FrameEncoder.headers(s.id, hpack.encode(listOf(":status" to "200")), false, true, -1))
        var at = 0
        for ((i, n) in sizes.withIndex()) {
            write(FrameEncoder.data(s.id, content, at, n, end && i == sizes.lastIndex))
            at += n
        }
    }

    private fun H2ClientConnection.notCredited(s: H2ClientStream): Long =
        rt.lock.withLock {
            rt.core.streams
                .getValue(s.id)
                .unconsumed
        }

    /**
     * Several responses arrive whole and each reader takes one byte: only what each body took off its stream (the
     * read-ahead) is credited to the server; the rest still counts against the windows, whatever was delivered.
     */
    @Test fun negative_contentIsCreditedAsItIsReadNotAsItArrives() =
        runTest {
            val raw = Raw()
            val client = client(raw)
            val streams = List(8) { client.get() }
            runCurrent()
            for (s in streams) raw.respond(s, content(s.id), end = true, sizes)
            runCurrent()
            assertEquals(8L * total, client.rt.contentHeld, "everything arrived")
            for (s in streams) {
                s.response()
                assertTrue(s.body.awaitContent(1))
                assertEquals(content(s.id)[0], s.body.readByte())
            }
            runCurrent()
            for (s in streams) {
                assertEquals(total - READ_AHEAD, client.notCredited(s), "stream ${s.id}: credited beyond the read-ahead")
            }
            assertEquals(8 * (total - READ_AHEAD), client.rt.contentHeld)
            // and the content is all there, in order, across the pieces the bodies took it in
            for (s in streams) {
                val rest = s.body.readBuffer().readByteArray()
                assertContentEquals(content(s.id).copyOfRange(1, total), rest, "stream ${s.id}")
                assertEquals(0, client.notCredited(s), "stream ${s.id}: read to its end")
                s.release()
            }
            assertEquals(0, client.rt.contentHeld)
        }

    /** A reader that waits for more than the read-ahead gets it: what the application asks for is what it reads. */
    @Test fun aReadOfMoreThanTheReadAheadIsServed() =
        runTest {
            val raw = Raw()
            val client = client(raw)
            val s = client.get()
            runCurrent()
            raw.respond(s, content(s.id), end = false, sizes)
            runCurrent()
            s.response()
            assertTrue(s.body.awaitContent(40_000))
            assertContentEquals(content(s.id).copyOfRange(0, 40_000), s.body.readByteArray(40_000))
            assertEquals(total - 40_000L, client.notCredited(s))
            s.release()
        }

    /** A body read in small steps credits everything by its end, with no byte lost or repeated at a piece's edge. */
    @Test fun contentReadInSmallStepsIsCompleteAndCredited() =
        runTest {
            val raw = Raw()
            val client = client(raw)
            val s = client.get()
            runCurrent()
            raw.respond(s, content(s.id), end = true, List(total / 7) { 7 } + listOf(total % 7))
            runCurrent()
            s.response()
            val read = ArrayList<Byte>(total)
            while (s.body.awaitContent(1)) {
                read += s.body.readByte()
                if (read.size % 1_000 == 0) repeat(3) { if (s.body.awaitContent(1)) read += s.body.readByte() }
            }
            assertContentEquals(content(s.id), read.toByteArray())
            assertEquals(0, client.notCredited(s))
            s.release()
        }

    /** Two large responses the application has not read yet: a third on the same connection is served whole. */
    @Test fun negative_unreadResponsesDoNotStopTheConnectionsOthers() =
        runTest {
            val (client, server) = h2Pair()
            client.awaitServerSettings()
            val content = ByteArray(1 shl 20) { (it * 7).toByte() }
            backgroundScope.launch {
                for (r in server.requests) {
                    launch {
                        r.respond(200)
                        r.sendBody(ByteReadChannel(content))
                        r.release()
                    }
                }
            }
            val unread = List(2) { client.request().also { s -> assertEquals(200, s.response().status) } }
            runCurrent() // each has sent what its stream's window takes
            val third = client.request()
            assertEquals(200, third.response().status)
            val got = async { third.body.readBuffer().readByteArray() }
            runCurrent()
            assertTrue(got.isCompleted, "the third response is complete")
            assertContentEquals(content, got.await())
            // and those are whole when they are read
            for (s in unread) assertContentEquals(content, s.body.readBuffer().readByteArray())
            (unread + third).forEach { it.release() }
        }

    /** Content nobody reads takes memory by its bytes, whatever the size of the DATA frames it came in. */
    @Test fun negative_unreadContentOfSmallFramesTakesMemoryByItsBytes() =
        runTest {
            val raw = Raw()
            val client = client(raw)
            val s = client.get()
            runCurrent()
            raw.respond(s, content(s.id), end = true, List(total) { 1 })
            runCurrent()
            s.response()
            assertEquals(total.toLong(), client.rt.contentHeld)
            val arrays = client.rt.contentArrays
            assertTrue(arrays <= 2 * (total / ContentQueue.SEGMENT + 1), "$arrays arrays for $total bytes")
            assertContentEquals(content(s.id), s.body.readBuffer().readByteArray())
            assertEquals(0, client.notCredited(s))
            s.release()
        }

    /**
     * The server resets a response under way: the content that arrived for it is dropped with the reset (the core gave
     * its window back to the connection then), not held until the application lets go of the stream.
     */
    @Test fun negative_contentOfAResetResponseIsNotHeld() =
        runTest {
            val raw = Raw()
            val client = client(raw)
            val s = client.get()
            runCurrent()
            raw.respond(s, content(s.id), end = false, sizes)
            runCurrent()
            s.response()
            assertEquals(total.toLong(), client.rt.contentHeld)
            raw.write(FrameEncoder.rstStream(s.id, Http2ErrorCode.CANCEL.code))
            runCurrent()
            assertEquals(0, client.rt.contentHeld, "content of a reset stream is still held")
            assertFailsWith<Http2Exception.StreamReset> { s.body.awaitContent(1) }
            s.release()
        }

    /** As above for this side's own reset (the application cancelled the call). */
    @Test fun negative_contentOfACancelledResponseIsNotHeld() =
        runTest {
            val raw = Raw()
            val client = client(raw)
            val s = client.get()
            runCurrent()
            raw.respond(s, content(s.id), end = false, sizes)
            runCurrent()
            s.response()
            s.cancel()
            assertEquals(0, client.rt.contentHeld, "content of a cancelled stream is still held")
            s.release()
        }

    /** A request whose handler has not read its content yet is reset by the client: the server drops what arrived. */
    @Test fun negative_contentOfAResetRequestIsNotHeld() =
        runTest {
            val toServer = ByteChannel()
            val toClient = ByteChannel()
            val server =
                H2ServerConnection.start(toServer, toClient, Http2Settings.Default, backgroundScope, {
                    toServer.close()
                    toClient.close()
                }, clock = { testScheduler.currentTime * 1_000_000 })
            val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "example.com", ":path" to "/")
            toServer.writeFully(H2.PREFACE)
            toServer.writeFully(FrameEncoder.settings(IntArray(0), LongArray(0)))
            toServer.writeFully(FrameEncoder.headers(1, HpackEncoder().encode(post), false, true, -1))
            repeat(3) { toServer.writeFully(FrameEncoder.data(1, ByteArray(16_384), 0, 16_384, false)) }
            toServer.flush()
            runCurrent()
            val r = server.requests.receive()
            assertEquals(3 * 16_384L, server.rt.contentHeld)
            toServer.writeFully(FrameEncoder.rstStream(1, Http2ErrorCode.CANCEL.code))
            toServer.flush()
            runCurrent()
            assertTrue(r.failed)
            assertEquals(0, server.rt.contentHeld, "content of a reset request is still held")
            r.release()
        }

    /** A response that arrived to its end stays readable whatever comes after: a complete message is not dropped. */
    @Test fun aCompleteResponseIsReadToItsEndAfterTheConnectionsLoss() =
        runTest {
            val raw = Raw()
            val client = client(raw)
            val s = client.get()
            runCurrent()
            raw.respond(s, content(s.id), end = true, sizes)
            runCurrent()
            s.response()
            client.abort(kotlinx.io.IOException("the connection was reset (the test)"))
            runCurrent()
            assertContentEquals(content(s.id), s.body.readBuffer().readByteArray())
            s.release()
        }
}
