// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalCoroutinesApi::class, io.ktor.utils.io.InternalAPI::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.availableForRead
import io.ktor.utils.io.toByteArray
import io.ktor.utils.io.writeFully
import io.kuicksilver.http2.frame.Frame
import io.kuicksilver.http2.frame.FrameEncoder
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** How a body becomes DATA frames (RFC 9113 section 6.1): what its source has at once, at most 16 KiB of it in a frame. */
class H2SendPieceTest {
    private fun bytes(
        from: Int,
        n: Int,
    ) = ByteArray(n) { ((from + it) * 31 + (from + it) / 251).toByte() }

    private fun HandWrittenPeer.contentOf(id: Int): ByteArray =
        frames
            .map { it.second }
            .filterIsInstance<Frame.Data>()
            .filter { it.streamId == id }
            .fold(ByteArray(0)) { all, f -> all + f.data }

    /** Sends the writes of [flushes] (each list one flush, [between] after it) as a request body and returns the peer. */
    private suspend fun TestScope.sent(
        flushes: List<List<Int>>,
        window: Long = 1 shl 20,
        between: suspend HandWrittenPeer.(Int) -> Unit = { runCurrent() },
    ): HandWrittenPeer {
        val (peer, client) = clientOfHandWrittenPeer(window)
        val s = client.request(endStream = false)
        val source = ByteChannel()
        backgroundScope.launch { s.sendBody(source, stallMillis = null) { error("stall") } }
        var at = 0
        for ((i, writes) in flushes.withIndex()) {
            for (n in writes) {
                source.writeBuffer.write(bytes(at, n))
                at += n
            }
            source.flush()
            peer.between(i)
        }
        source.flushAndClose()
        runCurrent()
        peer.write(FrameEncoder.windowUpdate(s.id, 1 shl 20))
        runCurrent()
        assertContentEquals(bytes(0, at), peer.contentOf(s.id))
        assertTrue(peer.ended(s.id))
        return peer
    }

    private fun HandWrittenPeer.sizes() = dataOf(1).map { it.second }

    @Test fun everyFlushLeavesAsItComes() =
        runTest { assertEquals(listOf(100, 1, 9000, 0), sent(listOf(listOf(100), listOf(1), listOf(4000, 5000))).sizes()) }

    @Test fun flushesTheSenderHasNotSeenShareAFrame() =
        runTest { assertEquals(listOf(3300), sent(listOf(listOf(100), listOf(200), listOf(3000))) { }.sizes()) }

    @Test fun aLargeFlushGoesInFramesOf16KiBWhateverItsSegments() =
        runTest { assertEquals(listOf(16_384, 16_384, 12_242, 0), sent(listOf(listOf(5000, 10, 40_000))).sizes()) }

    /** What came while the sender waited for the peer joins what was left of the flush before. */
    @Test fun theRestOfAFlushAndTheNextOneShareAFrame() =
        runTest {
            val peer =
                sent(listOf(listOf(20_000), listOf(5000), listOf(1)), window = 16_384) {
                    runCurrent()
                    if (it == 1) write(FrameEncoder.windowUpdate(1, 1 shl 20))
                    runCurrent()
                }
            // the second piece was taken before the window opened: what had come by then
            assertEquals(listOf(16_384, 3616, 5000, 1, 0), peer.sizes())
        }

    /** RFC 9113 section 5.2: a peer that takes nothing holds the source back, with one piece of it here. */
    @Test fun aSenderTakesOnePieceAheadOfThePeer() =
        runTest {
            val (_, client) = clientOfHandWrittenPeer(window = 0)
            val s = client.request(endStream = false)
            val source = ByteChannel()
            backgroundScope.launch { s.sendBody(source, stallMillis = null) { error("stall") } }
            source.writeBuffer.write(bytes(0, 100_000))
            source.flush()
            runCurrent()
            assertEquals(100_000 - 16_384, source.availableForRead)
        }

    /** What a source has left of one flush and got since goes in one frame, although it holds the two apart until then. */
    @Test fun aFlushLeftOverIsFilledUpWithTheNext() =
        runTest {
            val peer =
                sent(listOf(listOf(20_000), listOf(5000)), window = 10_000) {
                    runCurrent()
                    if (it == 1) write(FrameEncoder.windowUpdate(1, 1 shl 20))
                    runCurrent()
                }
            // 10,000 and 6384 are the first piece; 3616 are left of the first flush
            assertEquals(listOf(10_000, 6384, 3616 + 5000, 0), peer.sizes())
        }

    /** Only a channel closed for read has ended: END_STREAM after a wait that brought nothing would cut the body. */
    @Test fun aWaitThatBringsNothingIsNoEndOfARequest() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer(window = 1 shl 20)
            val s = client.request(endStream = false)
            s.sendBody(
                WakesWithNothing(listOf(null, bytes(0, 3), null, null, bytes(3, 20_000), null)),
                stallMillis = null,
            ) { error("stall") }
            runCurrent()
            assertContentEquals(bytes(0, 20_003), peer.contentOf(s.id))
            assertEquals(listOf(3, 16_384, 3616, 0), peer.sizes())
            assertTrue(peer.ended(s.id))
        }

    @Test fun aWaitThatBringsNothingIsNoEndOfAResponse() =
        runTest {
            val (client, server) = h2Pair()
            client.rt.prefaceReceived.await()
            val s = client.request()
            backgroundScope.launch {
                val r = server.requests.receive()
                r.respond(200)
                r.sendBody(WakesWithNothing(listOf(null, bytes(0, 3), null, bytes(3, 20_000), null)), stallMillis = null) { error("stall") }
            }
            s.response()
            assertContentEquals(bytes(0, 20_003), s.body.toByteArray())
        }

    /** A channel whose waits all come back at once leaves the thread to the one that gives its content. */
    @Test fun aSenderThatIsWokenForNothingLeavesItsThread() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer(window = 1 shl 20)
            val s = client.request(endStream = false)
            val content = ByteChannel()
            var waits = 0
            val source =
                object : ByteReadChannel by content {
                    override suspend fun awaitContent(min: Int): Boolean {
                        check(++waits < 1_000) { "the sender kept the thread" }
                        return true
                    }
                }
            val sending = launch { s.sendBody(source, stallMillis = null) { error("stall") } }
            launch {
                content.writeFully(bytes(0, 5))
                content.flushAndClose()
            }
            sending.join()
            runCurrent()
            assertContentEquals(bytes(0, 5), peer.contentOf(s.id))
            assertTrue(peer.ended(s.id))
        }

    @Test fun aPieceAboveTheWindowGoesInParts() =
        runTest {
            val peer =
                sent(listOf(listOf(3000, 9000)), window = 5000) {
                    runCurrent()
                    write(FrameEncoder.windowUpdate(1, 2000))
                    runCurrent()
                }
            assertEquals(listOf(5000, 2000, 5000, 0), peer.sizes())
        }

    /** What a cancelled sender had taken from its source and not sent is dropped with it: nothing of it follows the reset. */
    @Test fun aSenderCancelledAmidAPieceSendsNoMoreOfIt() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer(window = 5000)
            val s = client.request(endStream = false)
            val source = ByteChannel()
            val sending = backgroundScope.launch { s.sendBody(source, stallMillis = null) { error("stall") } }
            source.writeFully(bytes(0, 12_000))
            source.flush()
            runCurrent()
            sending.cancel(CancellationException("given up"))
            runCurrent()
            peer.write(FrameEncoder.windowUpdate(s.id, 1 shl 20))
            runCurrent()
            assertContentEquals(bytes(0, 5000), peer.contentOf(s.id))
            assertEquals(1, peer.resets(s.id).size)
        }
}
