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
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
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
 * The send-stall bound counts the time the peer holds a stream back (its windows, a connection it does not read), not the
 * time the stream's DATA waits for its turn behind other streams of ours (RFC 9218 section 10) on a connection that moves.
 * Virtual time: every pass of the frame writer takes [PASS] ms.
 */
class H2SendTurnTest {
    private class Stalled : Exception()

    /** Sends [source] on [s] under a bound of [BOUND]; the time (ms) it ended and how. */
    private fun TestScope.send(
        s: H2ClientStream,
        source: ByteReadChannel,
    ): Deferred<Pair<Long, Result<Unit>>> =
        backgroundScope.async {
            val r = runCatching { s.sendBody(source, stallMillis = BOUND) { Stalled() } }
            currentTime to r
        }

    /** The default priority (stream order) and a less urgent stream behind a more urgent one opened after it. */
    @Test fun negative_aStreamWaitingForItsTurnIsNotStalled() {
        for (urgent in listOf(false, true)) {
            runTest {
                val (peer, client) = clientOfHandWrittenPeer(window = OPEN)
                client.rt.writerPassForTest = { delay(PASS) }
                val first = client.request(endStream = false, urgency = if (urgent) 5 else 3)
                val second = client.request(endStream = false, urgency = if (urgent) 0 else 3)
                val (ahead, behind) = if (urgent) second to first else first to second
                val long = send(ahead, ByteReadChannel(ByteArray(LONG)))
                val short = send(behind, ByteReadChannel(ByteArray(SHORT)))
                val (longEnd, longResult) = long.await()
                val (_, shortResult) = short.await()
                longResult.getOrThrow()
                shortResult.getOrThrow()
                assertTrue(longEnd > 2 * BOUND, "the wait was longer than the bound: $longEnd ms")
                advanceTimeBy(100)
                assertEquals(LONG, peer.content(ahead.id))
                assertEquals(SHORT, peer.content(behind.id))
                assertTrue(peer.ended(ahead.id) && peer.ended(behind.id))
            }
        }
    }

    /** The end of a body whose last bytes still wait for their turn waits as long. */
    @Test fun negative_theEndOfABodyWaitingForItsTurnIsNotStalled() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer(window = OPEN)
            client.rt.writerPassForTest = { delay(PASS) }
            val ahead = client.request(endStream = false)
            val behind = client.request(endStream = false)
            val long = send(ahead, ByteReadChannel(ByteArray(LONG)))
            val source = ByteChannel()
            val short = send(behind, source)
            advanceTimeBy(100) // the long body has the writer
            source.writeFully(ByteArray(1000))
            source.flush()
            runCurrent()
            source.close() // known only after the bytes were queued
            long.await().second.getOrThrow()
            short.await().second.getOrThrow()
            advanceTimeBy(100)
            assertEquals(1000, peer.content(behind.id))
            assertTrue(peer.ended(behind.id))
        }

    /** A stream the peer gives no window is stalled at the bound from its last frame, however well the others move. */
    @Test fun negative_aStreamWithoutWindowIsStalledWhileOthersMove() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer(window = WINDOW)
            client.rt.writerPassForTest = { delay(PASS) }
            val ahead = client.request(endStream = false)
            val behind = client.request(endStream = false)
            advanceTimeBy(2 * PASS) // the requests are out
            peer.write(FrameEncoder.windowUpdate(ahead.id, 1 shl 30))
            runCurrent()
            val long = send(ahead, ByteReadChannel(ByteArray(LONG)))
            val short = send(behind, ByteReadChannel(ByteArray(2 * SHORT)))
            long.await().second.getOrThrow() // the short body had its turn only then
            val (stalledAt, result) = short.await()
            assertFailsWith<Stalled> { result.getOrThrow() }
            runCurrent()
            assertEquals(WINDOW.toInt(), peer.content(behind.id))
            assertEquals(peer.dataOf(behind.id).last().first + BOUND, stalledAt, "the bound from its last frame on")
            advanceTimeBy(100)
            assertEquals(listOf<Http2ErrorCode?>(Http2ErrorCode.CANCEL), peer.resets(behind.id))
        }

    /**
     * The peer takes back the window of a stream whose frame is queued (SETTINGS_INITIAL_WINDOW_SIZE 0, RFC 9113 section
     * 6.9.2): the stream is then held by the peer, not by the streams ahead, for its content as for its end.
     */
    @Test fun negative_aQueuedFrameWithoutWindowIsStalledWhileOthersMove() {
        for (atItsEnd in listOf(false, true)) {
            runTest {
                val (peer, client) = clientOfHandWrittenPeer(window = WINDOW)
                client.rt.writerPassForTest = { delay(PASS) }
                val ahead = client.request(endStream = false)
                val behind = client.request(endStream = false)
                advanceTimeBy(2 * PASS) // the requests are out
                peer.write(FrameEncoder.windowUpdate(ahead.id, 1 shl 30))
                runCurrent()
                val long = send(ahead, ByteReadChannel(ByteArray(LONG)))
                val source = ByteChannel()
                val short = send(behind, source)
                advanceTimeBy(100)
                source.writeFully(ByteArray(if (atItsEnd) 1000 else SHORT))
                source.flush()
                runCurrent()
                source.close()
                val closedAt = currentTime
                peer.write(FrameEncoder.settings(intArrayOf(SettingId.INITIAL_WINDOW_SIZE), longArrayOf(0)))
                val (stalledAt, result) = short.await()
                assertFailsWith<Stalled>("atItsEnd=$atItsEnd") { result.getOrThrow() }
                assertTrue(stalledAt in closedAt + BOUND..closedAt + BOUND + 2 * PASS, "atItsEnd=$atItsEnd: $closedAt to $stalledAt")
                assertFalse(long.isCompleted, "the stream ahead goes on")
                assertEquals(0, peer.content(behind.id))
                long.await().second.getOrThrow()
            }
        }
    }

    /** A connection the peer does not read moves nobody: every stream is stalled at the bound. */
    @Test fun negative_aConnectionThatTakesNothingStallsEveryStream() =
        runTest {
            val (_, client) = clientOfHandWrittenPeer(window = OPEN)
            client.rt.writerPassForTest = { delay(PASS) }
            val ahead = client.request(endStream = false)
            val behind = client.request(endStream = false)
            val long = send(ahead, ByteReadChannel(ByteArray(LONG)))
            val short = send(behind, ByteReadChannel(ByteArray(SHORT)))
            advanceTimeBy(BOUND + 500)
            assertFalse(short.isCompleted)
            client.rt.writerPassForTest = { awaitCancellation() }
            runCurrent()
            val stoppedAt = currentTime
            for (sent in listOf(short, long)) {
                val (at, result) = sent.await()
                assertFailsWith<Stalled> { result.getOrThrow() }
                assertTrue(at in stoppedAt + BOUND - PASS..stoppedAt + BOUND + PASS, "stopped at $stoppedAt, stalled at $at")
            }
        }

    /** Streams that fail meanwhile are no progress of a connection the peer does not read. */
    @Test fun negative_failingStreamsDoNotKeepAStalledBodyWaiting() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer(window = OPEN)
            val s = client.request(endStream = false)
            client.rt.writerPassForTest = { awaitCancellation() }
            runCurrent()
            val source = ByteChannel()
            val sent = send(s, source)
            source.writeFully(ByteArray(1000))
            source.flush()
            runCurrent()
            source.close()
            backgroundScope.launch {
                repeat(20) {
                    delay(BOUND / 2)
                    client.request().cancel()
                }
            }
            val (at, result) = sent.await()
            assertFailsWith<Stalled> { result.getOrThrow() }
            assertTrue(at <= currentTime && at < 2 * BOUND, "stalled at $at")
            assertEquals(0, peer.content(s.id))
        }

    /** A stream cancelled while it waits for its turn gives the turn up: it is reset, the others go on. */
    @Test fun aStreamCancelledWhileItWaitsForItsTurnIsReset() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer(window = OPEN)
            client.rt.writerPassForTest = { delay(PASS) }
            val ahead = client.request(endStream = false)
            val behind = client.request(endStream = false)
            val long = send(ahead, ByteReadChannel(ByteArray(LONG)))
            val short = send(behind, ByteReadChannel(ByteArray(SHORT)))
            advanceTimeBy(BOUND + 500) // inside the second look at the bound
            assertFalse(short.isCompleted)
            short.cancel()
            long.await().second.getOrThrow()
            advanceTimeBy(100)
            assertEquals(LONG, peer.content(ahead.id))
            assertEquals(0, peer.content(behind.id))
            assertEquals(listOf<Http2ErrorCode?>(Http2ErrorCode.CANCEL), peer.resets(behind.id))
        }

    private companion object {
        const val PASS = 10L
        const val BOUND = 1_000L
        const val OPEN = 1L shl 30
        const val WINDOW = 16_384L
        const val SHORT = 65_536
        const val LONG = 4 shl 20 // 16 KiB in a pass: 2.56 s
    }
}
