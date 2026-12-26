// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalCoroutinesApi::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteReadChannel
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.core.GET
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.H2
import io.kuicksilver.http2.frame.SettingId
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * What restarts the bound on a peer that gives a body no window: window the body can use, not frames that leave it where it
 * was. SETTINGS_INITIAL_WINDOW_SIZE raised and lowered in one frame wakes the writer and gives it nothing (RFC 9113 section
 * 6.5.3: the values are processed in order). Virtual time.
 */
class H2SendBoundTest {
    private class Stalled : Exception()

    private fun windows(vararg v: Long) = FrameEncoder.settings(IntArray(v.size) { SettingId.INITIAL_WINDOW_SIZE }, v)

    /** A body of [size] bytes on a stream without window, from a client or a server of ours. */
    private suspend fun TestScope.sending(
        ofClient: Boolean,
        size: Int,
    ): Triple<HandWrittenPeer, Int, suspend () -> Unit> {
        if (ofClient) {
            val (peer, client) = clientOfHandWrittenPeer(window = 0)
            val s = client.request(endStream = false)
            runCurrent()
            return Triple(peer, s.id) { s.sendBody(ByteReadChannel(ByteArray(size)), stallMillis = BOUND) { Stalled() } }
        }
        val w = MemoryWire()
        val server = H2ServerConnection.start(w.toServer, w.toClient, Http2Settings.Default, backgroundScope, { w.close() }, nanos())
        val peer = HandWrittenPeer(w.toClient, w.toServer, clientPreface = false, nanos())
        peer.readIn(this)
        peer.write(H2.PREFACE, windows(0), FrameEncoder.settingsAck(), peer.head(1, GET, endStream = true))
        val s = server.requests.receive()
        s.respond(200, emptyList())
        runCurrent()
        return Triple(peer, s.id) { s.sendBody(ByteReadChannel(ByteArray(size)), stallMillis = BOUND) { Stalled() } }
    }

    /** The bound runs through such SETTINGS and ends the stream on time, on both sides. */
    @Test fun negative_aWindowRaisedAndLoweredInOneFrameDoesNotRestartTheBound() {
        for (ofClient in listOf(true, false)) {
            for (values in listOf(longArrayOf(65_535, 0), longArrayOf(1, 0), longArrayOf(0, 65_535, 0))) {
                runTest {
                    val (peer, id, send) = sending(ofClient, 10)
                    val began = currentTime
                    val r = backgroundScope.async { runCatching { send() } to currentTime }
                    runCurrent()
                    while (!r.isCompleted && currentTime < began + 20 * BOUND) {
                        advanceTimeBy(BOUND * 9 / 10)
                        if (!r.isCompleted) peer.write(windows(*values))
                        runCurrent()
                    }
                    assertTrue(r.isCompleted, "client $ofClient, ${values.toList()}: still waiting")
                    assertIs<Stalled>(r.await().first.exceptionOrNull())
                    assertTrue(r.await().second - began in BOUND..BOUND + 1, "${r.await().second - began} ms")
                    assertEquals(0, peer.content(id))
                }
            }
        }
    }

    /** Window that stays, a byte at a time, is progress each time, and so is window that comes just before the bound ends. */
    @Test fun aWindowThatGrowsRestartsTheBound() {
        for (ofClient in listOf(true, false)) {
            for (step in listOf(BOUND * 9 / 10, BOUND - 1)) {
                runTest {
                    val (peer, id, send) = sending(ofClient, 10)
                    val r = backgroundScope.async { runCatching { send() } }
                    runCurrent()
                    repeat(10) { i ->
                        assertFalse(r.isCompleted, "client $ofClient, every $step ms, byte $i")
                        // after one that gives nothing: the bound still runs from the last byte
                        advanceTimeBy(step / 2)
                        peer.write(windows(i + 7L, i.toLong()))
                        advanceTimeBy(step - step / 2)
                        peer.write(windows(i + 1L))
                        runCurrent()
                    }
                    assertTrue(r.await().isSuccess, "${r.await().exceptionOrNull()}")
                    assertEquals(10, peer.content(id))
                    assertTrue(peer.ended(id))
                }
            }
        }
    }

    private companion object {
        const val BOUND = 1_000L
    }
}
