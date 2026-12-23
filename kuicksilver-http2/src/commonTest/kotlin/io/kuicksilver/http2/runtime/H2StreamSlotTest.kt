// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalCoroutinesApi::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteReadChannel
import io.kuicksilver.http2.Http2ErrorCode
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
}
