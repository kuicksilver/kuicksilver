// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, InternalAPI::class)

package io.kuicksilver.quic.api

import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.peek
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.readAhead
import io.kuicksilver.quic.runtime.StreamRuntime
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * `awaitContent(min)` with a `min` above what one turn on the loop takes from the core (64 KiB): bytes the core already holds
 * are taken in as many turns as it needs, with no further packet from the peer.
 */
class LargeAwaitContentTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun bytes(n: Int) = ByteArray(n) { (it * 31 + it / 251).toByte() }

    /** A server stream whose [size] bytes and FIN the client sent and the server's core holds, none of it read. */
    private fun held(
        size: Int,
        block: suspend CoroutineScope.(server: QuicConnection, client: QuicConnection, st: QuicStream) -> Unit,
    ) = runBlocking {
        withTimeout(60.seconds) {
            ApiPair.open().use { p ->
                val (c, s) = p.connect()
                val out = c.openBidi()
                out.output.writeFully(bytes(size))
                out.output.flushAndClose()
                val st = s.acceptStream()
                (st as StreamRuntime).awaitReceivedAll()
                block(s, c, st)
            }
        }
    }

    @Test fun peekOfMoreThanOneTurnReturnsWhatArrived() =
        held(200_000) { _, _, st ->
            val got = withTimeout(20.seconds) { st.input.peek(200_000) }
            assertContentEquals(bytes(200_000), got?.toByteArray())
            assertContentEquals(bytes(200_000), st.input.readExactly(200_000), "a peek takes nothing")
            assertFalse(st.input.awaitContent())
            assertTrue(st.input.isClosedForRead)
        }

    @Test fun moreThanTheStreamHoldsIsAnsweredAtItsEnd() =
        held(200_000) { _, _, st ->
            assertFalse(withTimeout(20.seconds) { st.input.awaitContent(300_000) })
            assertContentEquals(bytes(200_000), st.input.readExactly(200_000))
        }

    @Test fun aReadAheadLimitLeavesALargeRequestWhole() =
        held(200_000) { _, _, st ->
            st.readAhead = 1
            assertTrue(withTimeout(20.seconds) { st.input.awaitContent(150_000) })
            assertEquals(150_000, (st as StreamRuntime).inputTakenForTest, "and no byte more is taken")
        }

    /** RFC 9000 section 10.2: a lost connection ends a read only after what arrived before it, up to the FIN. */
    @Test fun aLostConnectionStillGivesALargeRequestWhatArrived() =
        held(100_000) { s, c, st ->
            c.close(7, "done")
            s.closed.await()
            assertTrue(withTimeout(20.seconds) { st.input.awaitContent(100_000) })
            assertContentEquals(bytes(100_000), st.input.readExactly(100_000))
            assertFalse(st.input.awaitContent())
            assertTrue(st.input.isClosedForRead, "the FIN came: a clean end")
        }

    /** The same without a FIN: the request that cannot be met fails with the loss, after every byte was taken. */
    @Test fun negative_aLostConnectionCutsALargeRequestShortWithItsCause() =
        runBlocking {
            withTimeout(60.seconds) {
                ApiPair.open().use { p ->
                    val (c, s) = p.connect()
                    val out = c.openBidi()
                    out.output.writeFully(bytes(100_000))
                    val st = s.acceptStream()
                    (st as StreamRuntime).receivedOffset.first { it == 100_000L }
                    c.close(7, "done")
                    s.closed.await()
                    assertFailsWith<QuicException.ConnectionLost> { withTimeout(20.seconds) { st.input.awaitContent(200_000) } }
                    assertEquals(100_000, st.inputTakenForTest)
                }
            }
        }

    /** A caller cancelled between two turns loses nothing: the next read has every byte, once. */
    @Test fun aCancelledLargeRequestLosesNothing() =
        held(400_000) { _, _, st ->
            repeat(5) {
                val reader = launch { st.input.awaitContent(400_000) }
                yield()
                reader.cancel()
                reader.join()
            }
            assertContentEquals(bytes(400_000), withTimeout(20.seconds) { st.input.readExactly(400_000) })
        }

    /** More than the stream's window: credit leaves as each turn takes its bytes, and the rest arrives. */
    @Test fun aRequestAboveTheStreamWindowGetsItsCredit() =
        runBlocking {
            withTimeout(60.seconds) {
                ApiPair.open().use { p ->
                    val (c, s) = p.connect()
                    val out = c.openBidi()
                    val writer =
                        async {
                            out.output.writeFully(bytes(700_000))
                            out.output.flushAndClose()
                        }
                    val st = s.acceptStream()
                    assertTrue(withTimeout(40.seconds) { st.input.awaitContent(700_000) })
                    writer.await()
                    assertContentEquals(bytes(700_000), st.input.readExactly(700_000))
                }
            }
        }
}
