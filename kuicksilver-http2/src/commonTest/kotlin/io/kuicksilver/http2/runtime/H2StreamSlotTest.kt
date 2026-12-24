// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalCoroutinesApi::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteReadChannel
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.frame.Frame
import io.kuicksilver.http2.frame.FrameEncoder
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration

/** The slots of `tryReserve` follow the streams the server has open (RFC 9113 section 5.1.2), not only those the calls hold. */
class H2StreamSlotTest {
    /**
     * The response came before the request's last frame went out (a transport that takes nothing at the moment) and the call
     * is over: its slot is taken until that frame is written, whoever waits for one is told then, and the next request goes
     * out behind it.
     */
    @Test fun negative_aSlotIsNotGivenAgainBeforeTheRequestsEndIsWritten() =
        runTest {
            for (reset in listOf(false, true)) {
                var changes = 0
                val (peer, client) = clientOfHandWrittenPeer(maxStreams = 1, onChange = { changes++ })
                val call = client.request(endStream = false)
                runCurrent()
                val gate = CompletableDeferred<Unit>()
                client.rt.writerPassForTest = { gate.await() } // the transport takes nothing more
                backgroundScope.launch { call.sendBody(ByteReadChannel(ByteArray(10)), stallMillis = null) { error("no bound") } }
                runCurrent()
                peer.write(peer.head(call.id, listOf(":status" to "200"), endStream = true))
                runCurrent()
                assertEquals(200, call.response().status)
                call.release()
                assertFalse(client.tryReserve(), "the server still has the stream open")
                assertEquals(1, client.reservedStreams)
                advanceTimeBy(5_000)
                val before = changes
                if (reset) {
                    // the server needs no more of the request (section 8.1): nothing of it is written now
                    peer.write(FrameEncoder.rstStream(call.id, Http2ErrorCode.NO_ERROR.code))
                } else {
                    gate.complete(Unit)
                }
                runCurrent()
                assertTrue(changes > before, "whoever waits for a stream is told")
                assertEquals(0, client.reservedStreams)
                assertEquals(currentTime, client.idleSinceMillis, "idle from now on, not from the call's end")
                val next = client.request()
                gate.complete(Unit)
                runCurrent()
                val sent = peer.frames.map { it.second }.filter { it.streamId != 0 }
                val expected = if (reset) listOf("Headers", "Headers") else listOf("Headers", "Data", "Headers")
                assertEquals(expected, sent.map { it::class.simpleName }, "reset $reset")
                assertEquals(next.id, sent.last().streamId)
                assertTrue(reset || (sent[1] as Frame.Data).endStream)
                next.release()
            }
        }

    /**
     * How long the connection was quiet or idle runs on its own clock, which may go on while the timers' clock stands (a
     * sleeping device).
     */
    @Test fun negative_quietAndIdleTimesRunOnTheIdleClock() =
        runTest {
            var idle = 7_000L
            val w = MemoryWire()
            H2ServerConnection.start(w.toServer, w.toClient, Http2Settings.Default, backgroundScope, { w.close() }, nanos())
            val client =
                H2ClientConnection.start(
                    w.toClient,
                    w.toServer,
                    Http2Settings.Default,
                    backgroundScope,
                    Duration.INFINITE,
                    { w.close() },
                    clock = nanos(),
                    idleClock = { idle },
                )
            runCurrent()
            idle += 60_000
            assertEquals(60_000, client.receivedIdleMillis)
            assertEquals(60_000, client.nowMillis() - client.idleSinceMillis)
            assertTrue(client.tryReserve())
            client.unreserve()
            assertEquals(67_000, client.idleSinceMillis)
            assertTrue(client.checkHealth(1_000))
            assertEquals(0, client.receivedIdleMillis)
        }

    /** A retired connection takes no new stream, serves the one that was reserved, and ends with GOAWAY after it. */
    @Test fun negative_aRetiredConnectionServesWhatWasReservedAndEnds() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer(maxStreams = 10)
            assertTrue(client.tryReserve())
            assertFalse(client.retireIfIdle(), "a request has a stream")
            assertTrue(client.isUsable)
            client.retire()
            assertFalse(client.isUsable)
            assertFalse(client.tryReserve())
            assertFalse(client.retireIfIdle())
            val call = client.open("GET", "https", "example.com", "/", emptyList(), endStream = true)
            runCurrent()
            assertFalse(client.isClosed)
            assertTrue(peer.frames.none { it.second is Frame.GoAway }, "not before the request is out")
            peer.write(peer.head(call.id, listOf(":status" to "200"), endStream = true))
            runCurrent()
            assertEquals(200, call.response().status)
            call.release()
            runCurrent()
            assertEquals(Http2ErrorCode.NO_ERROR.code, (peer.frames.last().second as Frame.GoAway).errorCode)
            assertTrue(client.isClosed)
        }

    /** Taken out of use while idle, a connection grants no stream any more; the caller then ends it. */
    @Test fun negative_aConnectionRetiredWhileIdleGrantsNoStream() =
        runTest {
            val (_, client) = clientOfHandWrittenPeer(maxStreams = 10)
            assertTrue(client.retireIfIdle())
            assertFalse(client.tryReserve())
            assertFalse(client.retireIfIdle(), "once")
            runCurrent()
            assertFalse(client.isClosed)
            client.shutdown()
            runCurrent()
            assertTrue(client.isClosed)
        }
}
