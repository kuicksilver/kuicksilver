// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalCoroutinesApi::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteReadChannel
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.frame.Frame
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.SettingId
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** A lower SETTINGS_MAX_CONCURRENT_STREAMS while the transport is full and requests wait behind an upload. */
class H2LoweredStreamLimitTest {
    private fun settings(vararg kv: Pair<Int, Long>) =
        FrameEncoder.settings(kv.map { it.first }.toIntArray(), kv.map { it.second }.toLongArray())

    /** The writer is stopped by the transport itself: the peer reads nothing until its SETTINGS are in. */
    @Test fun negative_requestsBehindAFullTransportKeepToTheNewLimit() =
        runTest {
            for (limit in 0L..2L) {
                val w = MemoryWire()
                val peer = HandWrittenPeer(w.toServer, w.toClient, clientPreface = true, nanos())
                var changes = 0
                val client = h2Client(w) { changes++ }
                peer.write(
                    settings(SettingId.INITIAL_WINDOW_SIZE to (1L shl 30), SettingId.MAX_CONCURRENT_STREAMS to 3),
                    FrameEncoder.settingsAck(),
                    FrameEncoder.windowUpdate(0, 1 shl 30),
                )
                runCurrent()
                val upload = client.request(endStream = false)
                val size = 4 shl 20
                val sent =
                    backgroundScope.async {
                        upload.sendBody(
                            ByteReadChannel(ByteArray(size)),
                            stallMillis = null,
                        ) { error("no bound") }
                    }
                runCurrent()
                assertFalse(sent.isCompleted, "the transport is full")
                val waiting = List(2) { client.request() }
                peer.write(settings(SettingId.MAX_CONCURRENT_STREAMS to limit))
                runCurrent()
                peer.readIn(this)
                runCurrent()
                assertTrue(sent.isCompleted)

                val kept = (limit.toInt() - 1).coerceAtLeast(0)
                val frames = peer.frames.map { it.second }.filter { it is Frame.Headers || (it is Frame.Settings && it.ack) }
                val lowered = frames.indexOfLast { it is Frame.Settings }
                assertEquals(waiting.take(kept).map { it.id }, frames.drop(lowered + 1).map { it.streamId }, "limit $limit")
                assertEquals(size, peer.content(upload.id), "the upload runs on")
                for (s in waiting.drop(kept)) {
                    val e = assertFailsWith<Http2Exception.StreamReset> { s.response() }
                    assertTrue(e.notProcessed && !e.byPeer && e.code == Http2ErrorCode.REFUSED_STREAM, "$e")
                    s.release()
                }
                assertEquals(1 + kept, client.reservedStreams)
                assertFalse(client.tryReserve())

                // raised again: whoever waits for a stream is told, and the next request goes
                val before = changes
                peer.write(settings(SettingId.MAX_CONCURRENT_STREAMS to 5))
                runCurrent()
                assertTrue(changes > before)
                val next = client.request()
                runCurrent()
                assertEquals(
                    next.id,
                    peer.frames
                        .map { it.second }
                        .filterIsInstance<Frame.Headers>()
                        .last()
                        .streamId,
                )
                assertTrue(next.id > waiting.last().id)
                for (s in listOf(upload, next) + waiting.take(kept)) {
                    peer.write(peer.head(s.id, listOf(":status" to "200"), endStream = true))
                    runCurrent()
                    assertEquals(200, s.response().status)
                    s.release()
                }
                runCurrent()
                assertEquals(0, client.reservedStreams)
                assertFalse(client.isClosed)
            }
        }

    /** A body of a dropped request ends with the request: its sender does not wait for a window that never comes. */
    @Test fun negative_theBodyOfADroppedRequestEnds() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer(window = 10, maxStreams = 2)
            val first = client.request()
            runCurrent()
            val gate = kotlinx.coroutines.CompletableDeferred<Unit>()
            client.rt.writerPassForTest = { gate.await() }
            val second = client.request(endStream = false)
            val body =
                backgroundScope.async {
                    runCatching {
                        second.sendBody(
                            ByteReadChannel(ByteArray(100)),
                            stallMillis = null,
                        ) { error("") }
                    }
                }
            runCurrent()
            assertFalse(body.isCompleted, "it waits for the window")
            peer.write(settings(SettingId.MAX_CONCURRENT_STREAMS to 1))
            runCurrent()
            assertTrue(body.isCompleted)
            assertTrue((body.await().exceptionOrNull() as Http2Exception).notProcessed)
            second.release()
            gate.complete(Unit)
            runCurrent()
            assertTrue(peer.frames.none { it.second.streamId == second.id })
            assertEquals(1, client.reservedStreams)
            first.release()
        }
}
