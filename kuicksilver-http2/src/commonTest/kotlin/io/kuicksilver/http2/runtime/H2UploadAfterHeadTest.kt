// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalCoroutinesApi::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.writeFully
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.SettingId
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * A client's send-stall bound holds until the final response head: from then on the exchange is judged by its response,
 * whose reader has a timeout of its own, and a server that answers before it takes the rest of the request (RFC 9113
 * section 8.1) may take its time for it. Virtual time.
 */
class H2UploadAfterHeadTest {
    private class Stalled : Exception()

    /** Sends [source] on [s] under a bound of [BOUND]; the time (ms) it ended and how. */
    private fun TestScope.send(
        s: H2ClientStream,
        source: ByteReadChannel,
        end: Boolean = true,
    ): Deferred<Pair<Long, Result<Unit>>> =
        backgroundScope.async {
            val r = runCatching { s.sendBody(source, end = end, stallMillis = BOUND) { Stalled() } }
            currentTime to r
        }

    /** The head comes before the body starts, at once with its wait, or just before the bound would end. */
    @Test fun negative_anUploadHeldBackAfterTheResponseHeadIsNotStalled() {
        for (headAt in listOf(0L, 1L, BOUND - 1)) {
            runTest {
                val (peer, client) = clientOfHandWrittenPeer(window = WINDOW)
                val s = client.request(endStream = false)
                runCurrent()
                if (headAt == 0L) {
                    peer.write(peer.head(s.id, OK))
                    runCurrent()
                }
                val sent = send(s, ByteReadChannel(ByteArray(3 * WINDOW.toInt())))
                runCurrent()
                if (headAt > 0) {
                    advanceTimeBy(headAt)
                    peer.write(peer.head(s.id, OK))
                }
                advanceTimeBy(10 * BOUND)
                assertFalse(sent.isCompleted, "head at $headAt ms")
                assertEquals(200, s.response().status)
                peer.write(FrameEncoder.windowUpdate(s.id, WINDOW.toInt()))
                advanceTimeBy(10 * BOUND)
                assertFalse(sent.isCompleted, "head at $headAt ms, more window and none again")
                peer.write(FrameEncoder.windowUpdate(s.id, WINDOW.toInt()))
                runCurrent()
                sent.await().second.getOrThrow()
                runCurrent()
                assertEquals(3 * WINDOW.toInt(), peer.content(s.id))
                assertTrue(peer.ended(s.id))
                assertEquals(emptyList<Http2ErrorCode?>(), peer.resets(s.id))
            }
        }
    }

    /** The end of the body waits behind a frame the connection does not take: the same. */
    @Test fun negative_theEndOfAnUploadHeldBackAfterTheResponseHeadIsNotStalled() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer(window = WINDOW)
            val s = client.request(endStream = false)
            runCurrent()
            val hold = CompletableDeferred<Unit>()
            client.rt.writerPassForTest = { hold.await() }
            val source = ByteChannel()
            val sent = send(s, source)
            source.writeFully(ByteArray(1000))
            source.flush()
            runCurrent()
            source.close()
            peer.write(peer.head(s.id, OK))
            advanceTimeBy(10 * BOUND)
            assertFalse(sent.isCompleted)
            hold.complete(Unit)
            advanceTimeBy(BOUND)
            sent.await().second.getOrThrow()
            assertEquals(1000, peer.content(s.id))
            assertTrue(peer.ended(s.id))
        }

    /** An interim response is no answer: the bound holds. */
    @Test fun negative_anInterimResponseDoesNotLiftTheBound() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer(window = WINDOW)
            val s = client.request(endStream = false)
            runCurrent()
            peer.write(peer.head(s.id, listOf(":status" to "100")))
            runCurrent()
            val from = currentTime
            val (at, result) = send(s, ByteReadChannel(ByteArray(2 * WINDOW.toInt()))).await()
            assertFailsWith<Stalled> { result.getOrThrow() }
            assertEquals(from + BOUND, at)
        }

    /** A tunnel (RFC 8441) has no response its reader could judge: its bound stays after the 2xx. */
    @Test fun negative_aTunnelIsBoundedAfterItsHead() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer(window = WINDOW)
            peer.write(FrameEncoder.settings(intArrayOf(SettingId.ENABLE_CONNECT_PROTOCOL), longArrayOf(1)))
            runCurrent()
            assertTrue(client.tryReserve())
            val s = client.open("CONNECT", "https", "example.com", "/", emptyList(), endStream = false, protocol = "websocket")
            runCurrent()
            peer.write(peer.head(s.id, OK))
            runCurrent()
            assertEquals(200, s.response().status)
            val from = currentTime
            val (at, result) = send(s, ByteReadChannel(ByteArray(2 * WINDOW.toInt()))).await()
            assertFailsWith<Stalled> { result.getOrThrow() }
            assertEquals(from + BOUND, at)
        }

    /** What ends the wait then: the call that gives the stream up, a reset by the server, its complete answer. */
    @Test fun negative_anUnboundedWaitEndsWithTheStream() {
        for (how in listOf("cancelled", "reset", "answered")) {
            runTest {
                val (peer, client) = clientOfHandWrittenPeer(window = WINDOW)
                val s = client.request(endStream = false)
                runCurrent()
                peer.write(peer.head(s.id, OK))
                val sent = send(s, ByteReadChannel(ByteArray(3 * WINDOW.toInt())))
                advanceTimeBy(5 * BOUND)
                assertFalse(sent.isCompleted, how)
                when (how) {
                    "cancelled" -> {
                        s.cancel()
                    }

                    "reset" -> {
                        peer.write(FrameEncoder.rstStream(s.id, Http2ErrorCode.CANCEL.code))
                    }

                    else -> {
                        peer.write(
                            peer.data(s.id, "done", endStream = true),
                            FrameEncoder.rstStream(s.id, Http2ErrorCode.NO_ERROR.code),
                        )
                    }
                }
                runCurrent()
                assertTrue(sent.isCompleted, how)
                val result = sent.await().second
                if (how == "answered") result.getOrThrow() else assertFalse(result.isSuccess || result.exceptionOrNull() is Stalled, how)
            }
        }
    }

    private companion object {
        const val BOUND = 1_000L
        const val WINDOW = 16_384L
        val OK = listOf(":status" to "200")
    }
}
