// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, ExperimentalKuicksilverApi::class)

package io.kuicksilver.quic.api

import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.core.sendsSettled
import io.kuicksilver.quic.runtime.ClosingFrame
import io.kuicksilver.quic.runtime.ConnectionRuntime
import io.kuicksilver.quic.runtime.EndpointLoop
import io.kuicksilver.testkit.VirtualTestScope
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds

/**
 * A peer's stream around the end of its connection. RFC 9000 section 10.2: a CONNECTION_CLOSE "causes all streams to immediately
 * become closed; open streams can be assumed to be implicitly reset", which leaves to the receiver what it does with the
 * bytes it has. Here they stay readable, and it makes no difference whether they came before the packet of the close or
 * in it; and no stream is left behind that nothing ends.
 */
class StreamAtCloseTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val bytes = byteArrayOf(7, 1, 4)

    private fun pair(block: suspend VirtualTestScope.(ApiPair, QuicConnection, QuicConnection) -> Unit) =
        virtualTest {
            ApiPair.open(serverQuic = quietQuic).use { p ->
                val (c, s) = p.connect(quietQuic)
                settled(p)
                block(p, c, s)
            }
        }

    /** Nothing of the handshake is on its way any more, so the next datagram is the test's. */
    private suspend fun VirtualTestScope.settled(p: ApiPair) =
        awaitUntil("both sides settled") {
            listOf(p.server, p.client).all { e -> (e as EndpointLoop).core.connections().all { it.sendsSettled() } }
        }

    /** The connection ended: its stream is still accepted, its bytes are read, then it fails with the end's reason. */
    private suspend fun assertReadAfterTheEnd(c: QuicConnection) {
        c.closed.await()
        val st = c.acceptStream()
        assertContentEquals(bytes, st.input.readByteArray(bytes.size))
        assertEquals(256L, assertFailsWith<QuicException.ConnectionLost.ApplicationClosed> { st.input.readByteArray(1) }.code)
        assertFailsWith<QuicException.ConnectionLost.ApplicationClosed> { c.acceptStream() }
        assertNoneLeft(c)
    }

    private fun assertNoneLeft(c: QuicConnection) {
        val open = (c as ConnectionRuntime).streams.values.filter { !it.done.isCompleted }
        assertEquals(emptyList(), open.map { it.id }, "streams nothing ends any more")
    }

    @Test fun aStreamOpenedBeforeTheCloseIsStillAcceptedAndRead() =
        pair { p, c, s ->
            val out = s.openUni()
            out.output.writeFully(bytes)
            out.output.flush()
            settled(p) // it arrived, and nobody accepted it
            s.close(256, "bye")
            assertReadAfterTheEnd(c)
        }

    @Test fun negative_aStreamOpenedInThePacketOfTheCloseIsAcceptedAndReadToo() =
        pair { p, c, s ->
            val out = s.openUni(StreamPriority.Critical)
            var sent: Boolean? = null
            ClosingFrame.set(
                s,
                object : ClosingFrame {
                    override fun onClosing(
                        code: Long,
                        firstUnseenBidi: Long,
                        send: (QuicStream, ByteArray) -> Boolean,
                    ) {
                        sent = send(out, bytes)
                    }
                },
            )
            var datagrams = 0
            p.net.lose = { from, _, _ ->
                if (from == p.server.localAddress) datagrams++
                false
            }
            s.close(256, "bye")
            c.closed.await()
            assertEquals(true, sent)
            assertEquals(1, datagrams, "the stream and the close in one datagram")
            assertReadAfterTheEnd(c)
        }

    /**
     * A flush waits in its send while a datagram opens a stream, and the endpoint fails: the flush goes on after the
     * connection's end and finds the stream's event. Nobody can accept that stream, and nothing would end it.
     */
    @Test fun negative_aStreamSeenOnlyAfterTheEndIsNotTaken() =
        pair { p, c, s ->
            val loop = p.client as EndpointLoop
            val core = (c as ConnectionRuntime).core
            val mine = c.openBidi()
            val reached = CompletableDeferred<Unit>()
            val go = CompletableDeferred<Unit>()
            p.clientIo.beforeSend = {
                reached.complete(Unit)
                go.await()
            }
            val writer =
                launch {
                    runCatching {
                        mine.output.writeFully(byteArrayOf(1))
                        mine.output.flush()
                    }
                }
            reached.await()
            val before = core.packetsReceived
            val out = s.openUni()
            out.output.writeFully(bytes)
            out.output.flush()
            awaitUntil("the datagram taken") { core.packetsReceived > before }
            assertTrue(c.streams.keys.none { it == out.id }, "its event waits for the flush")
            withContext(loop.dispatcher) { loop.fatal("test", IllegalStateException("the socket failed")) }
            p.clientIo.beforeSend = null
            go.complete(Unit)
            writer.join()
            assertIs<QuicException.ConnectionLost.Internal>(c.closed.await())
            assertFailsWith<QuicException.ConnectionLost.Internal> { c.acceptStream() }
            pass(1.milliseconds) // the flush has gone on to its end
            assertNoneLeft(c)
        }
}
