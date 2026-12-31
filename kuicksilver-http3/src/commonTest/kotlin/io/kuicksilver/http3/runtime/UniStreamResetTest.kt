// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.frame.StreamType
import io.kuicksilver.http3.frame.VarInt
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.fail

/**
 * RFC 9114 section 6.2: "A receiver MUST tolerate unidirectional streams being closed or reset prior to the reception of
 * the unidirectional stream header." A reset inside the type closed the whole connection with H3_INTERNAL_ERROR
 * (0.2.1 review), so any peer could kill a connection on demand.
 */
class UniStreamResetTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Waits until the server discarded [n] unidirectional streams; fails if the connection closes first. */
    private suspend fun Http3Connection.awaitDiscarded(n: Int) =
        coroutineScope {
            val discarded = async { session.discardedUniStreams.first { it >= n } }
            select {
                discarded.onAwait { }
                closed.onAwait { fail("the connection closed: $it") }
            }
        }

    /** The server read the first byte of [st]'s type and waits for the rest: a reset now comes inside the type. */
    private suspend fun Http3Connection.awaitTypeByte(st: QuicStream) =
        awaitCondition("the first byte of the type read") {
            withContext(session.dispatcher) { session.uniTypesPending[st.id]?.prefix == listOf<Byte>(0x40) }
        }

    private suspend fun withServer(block: suspend (client: QuicConnection, server: Http3Connection) -> Unit) =
        QuicPair.open().use { q ->
            val (c, s) = q.connect()
            val server = Http3Connection.server(s)
            RawPeer(c).openControl()
            block(c, server)
            assertEquals(false, server.closed.isCompleted)
            server.close()
        }

    @Test fun negative_uniStreamResetBeforeAnyByteIsTolerated() =
        h3Test {
            withServer { c, server ->
                c.openUni().reset(Http3ErrorCode.REQUEST_CANCELLED)
                server.awaitDiscarded(1)
            }
        }

    @Test fun negative_uniStreamResetInsideItsTypeIsTolerated() =
        virtualTest {
            withServer { c, server ->
                val u = c.openUni()
                u.output.writeFully(byteArrayOf(0x40)) // the first byte of a two-byte varint
                u.output.flush()
                server.awaitTypeByte(u)
                u.reset(Http3ErrorCode.REQUEST_CANCELLED)
                server.awaitDiscarded(1)
                // and again: each one is tolerated, not only the first
                val v = c.openUni()
                v.output.writeFully(byteArrayOf(0x40))
                v.output.flush()
                server.awaitTypeByte(v)
                v.reset(Http3ErrorCode.REQUEST_CANCELLED)
                server.awaitDiscarded(2)
            }
        }

    /** An unknown (here reserved) type is stopped (section 6.2.3); the peer's reset that follows changes nothing. */
    @Test fun negative_reservedStreamResetAfterItsTypeIsTolerated() =
        h3Test {
            withServer { c, server ->
                val u = c.openUni()
                // the server stops the stream once it has read the type (section 6.2.3): that may land before our flush returns
                peerMayHaveClosed {
                    u.output.writeFully(VarInt.encode(0x21L + 0x1fL * 7))
                    u.output.flush()
                }
                server.awaitDiscarded(1)
                peerMayHaveClosed { u.reset(Http3ErrorCode.REQUEST_CANCELLED) }
                // a later stream is still read: the connection is alive and processing
                c.openUni().reset(Http3ErrorCode.REQUEST_CANCELLED)
                server.awaitDiscarded(2)
            }
        }

    /**
     * RFC 9114 section 10.5, of "unknown stream types" among others: "Implementations SHOULD track the use of these features
     * and set limits on their use." The peer opens a stream of a type from [type], again and again, on a glitch budget cut to
     * [TOKENS] that does not refill. Returns how many streams the server discarded before it closed with
     * H3_EXCESSIVE_LOAD, or [most] when it did not.
     */
    private suspend fun discardedBeforeTheClose(
        most: Int,
        type: (Int) -> Long,
    ): Int =
        QuicPair.open().use { q ->
            val (c, s) = q.connect()
            val server = Http3Connection.server(s)
            val session = server.session
            withContext(session.dispatcher) {
                session.glitchClock = { 0L }
                repeat(BURST - TOKENS) { session.glitch("spent by the test") }
            }
            RawPeer(c).openControl()
            var n = 0
            while (n < most && !server.closed.isCompleted) {
                peerMayHaveClosed {
                    val u = c.openUni()
                    u.output.writeFully(VarInt.encode(type(n)))
                    u.output.flush() // our stop of it resets it
                }
                n++
                coroutineScope {
                    val discarded = async { session.discardedUniStreams.first { it >= n } }
                    select {
                        discarded.onAwait {}
                        server.closed.onAwait {}
                    }
                    discarded.cancel()
                }
                withContext(session.dispatcher) {} // the reader that discarded it has also counted it
            }
            if (n < most) assertEquals(Http3ErrorCode.EXCESSIVE_LOAD, assertIs<Http3Exception.Protocol>(server.closed.await()).h3Code)
            server.close()
            n
        }

    @Test fun negative_streamsOfUnknownTypesHaveALimit() =
        h3Test {
            assertEquals(
                TOKENS + 1,
                discardedBeforeTheClose(TOKENS * 3) { 0x4242L },
            )
        }

    /** Without WebTransport its stream type is an unknown one. */
    @Test fun negative_webTransportStreamsHaveALimitWithoutWebTransport() =
        h3Test { assertEquals(TOKENS + 1, discardedBeforeTheClose(TOKENS * 3) { StreamType.WT_UNI }) }

    /** Reserved types are there to be ignored (section 6.2.3): the first ones cost nothing, a flood of them has the limit. */
    @Test fun negative_streamsOfReservedTypesHaveALimitAfterTheFirst() =
        h3Test {
            assertEquals(
                RequestFrames.FREE_USELESS_FRAMES + TOKENS + 1,
                discardedBeforeTheClose(TOKENS * 6) { 0x21L + 0x1fL * it },
            )
        }

    /** A peer that greases is not a flood: its few reserved streams leave the whole budget. */
    @Test fun aFewReservedStreamsCostNothing() =
        h3Test {
            val few = RequestFrames.FREE_USELESS_FRAMES
            assertEquals(few, discardedBeforeTheClose(few) { 0x21L + 0x1fL * it })
        }

    /** A critical stream reset after its type is still H3_CLOSED_CRITICAL_STREAM (section 6.2.1). */
    @Test fun criticalStreamResetIsClosedCriticalStream() =
        h3Test {
            for (type in listOf(StreamType.CONTROL, StreamType.QPACK_ENCODER, StreamType.QPACK_DECODER)) {
                QuicPair.open().use { q ->
                    val (c, s) = q.connect()
                    val server = Http3Connection.server(s)
                    val raw = RawPeer(c)
                    val st = if (type == StreamType.CONTROL) raw.openControl() else raw.openControl().let { raw.uni(type) }
                    // reset only once the server read the type: a reset before it is tolerated (section 6.2)
                    val seen = if (type == StreamType.CONTROL) 1 else 2
                    server.session.criticalStreamsSeen.first { it >= seen }
                    peerMayHaveClosed { st.reset(Http3ErrorCode.REQUEST_CANCELLED) }
                    assertEquals(Http3ErrorCode.CLOSED_CRITICAL_STREAM, peerSawClose(c), "stream type $type")
                    assertEquals(
                        Http3ErrorCode.CLOSED_CRITICAL_STREAM,
                        assertIs<Http3Exception.Protocol>(server.closed.await()).h3Code,
                    )
                }
            }
        }

    private companion object {
        /** `GlitchLimiter`'s burst. */
        const val BURST = 1000

        /** What a test leaves of it. */
        const val TOKENS = 5
    }
}
