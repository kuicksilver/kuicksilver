// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.frame.FrameHeaders
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.SettingsCodec
import io.kuicksilver.http3.frame.StreamType
import io.kuicksilver.http3.frame.VarInt
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.Buffer
import kotlinx.io.readByteArray
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

internal fun h3Test(block: suspend CoroutineScope.() -> Unit) = runBlocking { withTimeout(30.seconds) { block() } }

/** The raw server-side QUIC connection's close as seen by the peer that broke the rules. */
internal suspend fun peerSawClose(q: io.kuicksilver.quic.QuicConnection): Long =
    assertIs<QuicException.ConnectionLost.ApplicationClosed>(q.closed.await()).code

class ConnectionTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun settingsSentImmediately() =
        h3Test {
            H3Pair.open(clientSettings = http3Settings { qpack { enableDynamicTable() } }).use { p ->
                // no request was made: SETTINGS left at once, in both directions
                val seen =
                    p.server.peerSettings
                        .filterNotNull()
                        .first()
                assertEquals(4096, seen.qpackMaxTableCapacity)
                assertEquals(16, seen.qpackBlockedStreams)
                assertNotNull(
                    p.client.peerSettings
                        .filterNotNull()
                        .first(),
                )
                assertEquals(true, seen.h3Datagram)
            }
        }

    /** A stream that ends cleanly inside a frame is a connection error H3_FRAME_ERROR (RFC 9114 section 7.1). */
    @Test fun truncatedFrameAtFinIsFrameError() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                val st = c.openBidi()
                val hdr = ByteArray(16)
                val n = FrameHeaders.write(FrameType.DATA, 10, hdr, 0)
                st.output.writeFully(raw.headers(st.id, GET) + hdr.copyOf(n) + ByteArray(3))
                peerMayHaveClosed { st.output.flushAndClose() } // DATA announces 10 bytes, FIN after 3
                assertEquals(Http3ErrorCode.FRAME_ERROR, withTimeout(5.seconds) { peerSawClose(c) })
            }
        }

    /**
     * The three kinds of reserved values a session sends (RFC 9114 sections 6.2.3, 7.2.4.1 and 7.2.8): a stream type, a
     * setting and a frame type on the control stream; none of them with `grease` off. In virtual time: all the server
     * sends of its own accord, and after a request, was sent when the test looks.
     */
    @Test fun greaseSentByDefault() {
        for (grease in listOf(true, false)) {
            virtualTest {
                val (c, s) = connect(quicPair())
                val streams = ArrayList<Pair<Long, QuicStream>>()
                scope.launch { runCatching { while (true) c.acceptStream().let { streams += it.readVarInt() to it } } }
                val server = now { Http3Connection.server(s, http3Settings { expert { this.grease = grease } }) }
                val raw = RawPeer(c)
                now {
                    raw.openControl()
                    val st = c.openBidi()
                    st.output.writeFully(raw.headers(st.id, GET))
                    st.output.flushAndClose()
                    server.acceptRequest().respond(204).finish()
                    assertTrue(st.input.readAllBytes().isNotEmpty(), "the request was answered")
                }
                val critical = listOf(StreamType.CONTROL, StreamType.QPACK_ENCODER, StreamType.QPACK_DECODER)
                val types = streams.map { it.first }
                assertEquals(critical, types.take(3), "the critical streams first (section 6.2)")
                assertEquals(if (grease) 1 else 0, types.drop(3).size, "other streams, grease $grease: $types")
                assertTrue(types.drop(3).all { FrameType.isGrease(it) }, "types $types")

                val arrived = Buffer()
                scope.launch {
                    val b = ByteArray(1024)
                    runCatching { while (true) arrived.write(b, 0, streams[0].second.input.readAvailable(b, 0, b.size)) }
                }
                scheduler.runCurrent()
                val sent = arrived.readByteArray()
                val frames = ArrayList<Pair<Long, ByteArray>>()
                var at = 0
                while (at < sent.size) {
                    val h = assertNotNull(FrameHeaders.parse(sent, at, sent.size), "a whole frame at $at")
                    val payload = at + h.headerSize
                    at = payload + h.length.toInt()
                    frames += h.type to sent.copyOfRange(payload, at)
                }
                assertEquals(FrameType.SETTINGS, frames.first().first)
                val reserved =
                    SettingsCodec
                        .decode(frames.first().second)
                        .keys
                        .filter { FrameType.isGrease(it) }
                assertEquals(if (grease) 1 else 0, reserved.size, "reserved settings, grease $grease: $reserved")
                val others = frames.drop(1).map { it.first }
                assertEquals(if (grease) 1 else 0, others.size, "frames after SETTINGS, grease $grease: $others")
                assertTrue(others.all { FrameType.isGrease(it) }, "frames $others")
            }
        }
    }

    @Test fun greaseSettingSeenByPeer() =
        h3Test {
            H3Pair.open().use { p ->
                assertTrue(
                    p.server.peerSettings
                        .filterNotNull()
                        .first()
                        .unknown.keys
                        .any { FrameType.isGrease(it) },
                )
            }
        }

    private suspend fun violation(block: suspend (RawPeer) -> Unit): Pair<Long, Throwable> =
        QuicPair.open().use { q ->
            val (c, s) = q.connect()
            val server = Http3Connection.server(s)
            val raw = RawPeer(c)
            peerMayHaveClosed { block(raw) }
            val code = peerSawClose(c)
            val local = server.closed.await()
            code to local
        }

    @Test fun missingSettingsFirst() =
        h3Test {
            val (code, local) =
                violation {
                    it.openControl(sendSettings = false)
                    it.control.output.writeFully(it.frame(FrameType.GOAWAY, byteArrayOf(0)))
                    it.control.output.flush()
                }
            assertEquals(Http3ErrorCode.MISSING_SETTINGS, code)
            assertEquals(Http3ErrorCode.MISSING_SETTINGS, assertIs<Http3Exception.Protocol>(local).h3Code)
            assertEquals(Initiator.Local, local.initiator)
        }

    @Test fun secondControlStreamIsCreationError() =
        h3Test {
            assertEquals(
                Http3ErrorCode.STREAM_CREATION_ERROR,
                violation {
                    it.openControl()
                    it.uni(StreamType.CONTROL)
                }.first,
            )
        }

    @Test fun closingControlStreamIsCriticalError() =
        h3Test {
            assertEquals(Http3ErrorCode.CLOSED_CRITICAL_STREAM, violation { it.openControl().output.flushAndClose() }.first)
        }

    @Test fun closingQpackStreamIsCriticalError() =
        h3Test {
            assertEquals(
                Http3ErrorCode.CLOSED_CRITICAL_STREAM,
                violation {
                    it.openControl()
                    it.uni(StreamType.QPACK_ENCODER, fin = true)
                }.first,
            )
        }

    @Test fun unknownUniStreamStoppedNotFatal() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                // the stream is stopped with H3_STREAM_CREATION_ERROR: writing more fails with Stopped. The stop can arrive
                // before the first flush returns (seen on a Linux runner), so opening the stream is inside the same try.
                val stopped =
                    withTimeout(5.seconds) {
                        try {
                            val u = raw.uni(0x54, ByteArray(100))
                            while (true) {
                                u.output.writeFully(ByteArray(1000))
                                u.output.flush()
                                delay(20)
                            }
                        } catch (
                            e: Throwable,
                        ) {
                            return@withTimeout e
                        }
                        @Suppress("UNREACHABLE_CODE")
                        null
                    }
                assertEquals(
                    Http3ErrorCode.STREAM_CREATION_ERROR,
                    assertIs<QuicException.StreamError.Stopped>(
                        generateSequence(stopped) {
                            it.cause
                        }.first { it is QuicException.StreamError.Stopped },
                    ).code,
                )
                assertTrue(!server.closed.isCompleted)
                server.close()
            }
        }

    @Test fun pushStreamCodesByRole() =
        h3Test {
            // a client opening a push stream to a server: H3_STREAM_CREATION_ERROR
            assertEquals(
                Http3ErrorCode.STREAM_CREATION_ERROR,
                violation {
                    it.openControl()
                    it.uni(StreamType.PUSH, byteArrayOf(0))
                }.first,
            )
            // a server opening a push stream to a client that never sent MAX_PUSH_ID: H3_ID_ERROR
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val client = Http3Connection.client(c)
                val raw = RawPeer(s)
                raw.openControl()
                raw.uni(StreamType.PUSH, byteArrayOf(0))
                assertEquals(Http3ErrorCode.ID_ERROR, peerSawClose(s))
                assertIs<Http3Exception.Protocol>(client.closed.await())
            }
        }

    /** RFC 9114 section 7.2.7: a MAX_PUSH_ID smaller than the previous one is a connection error H3_ID_ERROR. */
    @Test fun decreasingMaxPushIdIsIdError() =
        h3Test {
            assertEquals(
                Http3ErrorCode.ID_ERROR,
                violation {
                    it.openControl()
                    it.control.output.writeFully(
                        it.frame(FrameType.MAX_PUSH_ID, VarInt.encode(10)) + it.frame(FrameType.MAX_PUSH_ID, VarInt.encode(5)),
                    )
                    it.control.output.flush()
                }.first,
            )
        }

    /** RFC 9114 section 7.1: a MAX_PUSH_ID payload with bytes after its push ID, or ending inside it, is H3_FRAME_ERROR. */
    @Test fun malformedMaxPushIdIsFrameError() =
        h3Test {
            for (payload in listOf(byteArrayOf(5, 0), byteArrayOf(0x40), ByteArray(0))) {
                assertEquals(
                    Http3ErrorCode.FRAME_ERROR,
                    violation {
                        it.openControl()
                        it.control.output.writeFully(it.frame(FrameType.MAX_PUSH_ID, payload))
                        it.control.output.flush()
                    }.first,
                    payload.contentToString(),
                )
            }
        }

    /**
     * We never push, so a MAX_PUSH_ID does no useful work once the client has told us its limit: after the first valid
     * one, each further one spends a glitch token (RFC 9114 section 10.5: "Implementations SHOULD track the use of these
     * features and set limits on their use"). [count] increasing MAX_PUSH_IDs (0, 1, ...) with the bucket's clock frozen
     * at its 1000 tokens; returns whether the connection stayed open once the server had read the last one.
     */
    private suspend fun maxPushIdsLeaveTheConnectionOpen(count: Int): Boolean =
        QuicPair.open().use { q ->
            val (c, s) = q.connect()
            val server = Http3Connection.server(s)
            server.session.glitchClock = { 0L } // no refill: exactly 1000 tokens
            val raw = RawPeer(c)
            raw.openControl()
            val frames = (0 until count).map { raw.frame(FrameType.MAX_PUSH_ID, VarInt.encode(it.toLong())) }.reduce { a, b -> a + b }
            peerMayHaveClosed {
                raw.control.output.writeFully(frames)
                raw.control.output.flush()
            }
            withTimeout(5.seconds) {
                while (!server.closed.isCompleted &&
                    withContext(server.session.dispatcher) { server.session.peerMaxPushId } < count - 1L
                ) {
                    kotlinx.coroutines.yield() // until the server read the marker or closed
                }
            }
            if (!server.closed.isCompleted) return@use true
            assertEquals(Http3ErrorCode.EXCESSIVE_LOAD, peerSawClose(c))
            false
        }

    /** The first MAX_PUSH_ID is free and each later one spends one token: 1 + 1000 empty the bucket but fit it. */
    @Test fun firstMaxPushIdIsFreeAndLaterOnesSpendGlitchTokens() =
        h3Test {
            assertTrue(maxPushIdsLeaveTheConnectionOpen(1001), "1 free + 1000 tokens")
        }

    /** A flood of increasing MAX_PUSH_IDs, each valid on its own, closes the connection with H3_EXCESSIVE_LOAD. */
    @Test fun negative_maxPushIdFloodIsExcessiveLoad() =
        h3Test {
            assertFalse(maxPushIdsLeaveTheConnectionOpen(1002), "1 free + 1001 tokens")
        }

    /**
     * [count] empty frames of [type] on the control stream, then a MAX_PUSH_ID as a marker, against a glitch bucket that is
     * not refilled: true when the connection is still open once the marker was read (other unknown types spend a token
     * each: `GlitchLimiterTest.unknownControlFramesFloodClosesExcessiveLoad`).
     */
    private suspend fun controlFramesLeaveTheConnectionOpen(
        type: (Int) -> Long,
        count: Int,
    ): Boolean =
        QuicPair.open().use { q ->
            val (c, s) = q.connect()
            val server = Http3Connection.server(s)
            server.session.glitchClock = { 0L } // no refill: exactly 1000 tokens
            val raw = RawPeer(c)
            raw.openControl()
            val frames = (0 until count).map { raw.frame(type(it), ByteArray(0)) }.reduce { a, b -> a + b }
            peerMayHaveClosed {
                raw.control.output.writeFully(frames + raw.frame(FrameType.MAX_PUSH_ID, VarInt.encode(7)))
                raw.control.output.flush()
            }
            withTimeout(5.seconds) {
                while (!server.closed.isCompleted && withContext(server.session.dispatcher) { server.session.peerMaxPushId } < 7L) {
                    kotlinx.coroutines.yield() // until the server read the marker or closed
                }
            }
            if (!server.closed.isCompleted) return@use true
            assertEquals(Http3ErrorCode.EXCESSIVE_LOAD, peerSawClose(c))
            false
        }

    /**
     * RFC 9114 sections 7.2.8 and 9: reserved (GREASE) frame types on the control stream are ignored; the first
     * [RequestFrames.FREE_USELESS_FRAMES] cost nothing, as on request streams, and the bucket takes 1000 more.
     */
    @Test fun aFewGreaseFramesOnTheControlStreamAreFree() =
        h3Test {
            assertTrue(controlFramesLeaveTheConnectionOpen({ FrameType.grease(it.toLong()) }, RequestFrames.FREE_USELESS_FRAMES + 1000))
        }

    /**
     * RFC 9114 section 10.5: "The ability to send undefined protocol elements that the peer is required to ignore can be
     * abused ... Implementations SHOULD track the use of these features and set limits on their use": a flood of reserved
     * frames on the control stream ends the connection with H3_EXCESSIVE_LOAD (before 0.3.0 they were free in any number).
     */
    @Test fun negative_greaseFloodOnTheControlStreamIsExcessiveLoad() =
        h3Test {
            assertFalse(controlFramesLeaveTheConnectionOpen({ FrameType.grease(it.toLong()) }, RequestFrames.FREE_USELESS_FRAMES + 1001))
        }

    @Test fun serverInitiatedBidiIsCreationError() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                Http3Connection.client(c)
                val raw = RawPeer(s)
                raw.openControl()
                val b = s.openBidi()
                b.output.writeFully(raw.data(byteArrayOf(1)))
                peerMayHaveClosed { b.output.flush() }
                assertEquals(Http3ErrorCode.STREAM_CREATION_ERROR, peerSawClose(s))
            }
        }
}
