// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.H3Fixtures
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.frame.ControlFrames
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.StreamType
import io.kuicksilver.http3.useScoped
import io.kuicksilver.http3.withHttp3Endpoints
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.LeakRegistry
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.yield
import kotlinx.io.readByteArray
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * RFC 9114 section 3.3: "When either endpoint chooses to close the HTTP/3 connection, the terminating endpoint SHOULD first
 * send a GOAWAY frame (Section 5.2) so that both endpoints can reliably determine whether previously sent frames have been
 * processed". It goes in the packet of the CONNECTION_CLOSE (section 5.3: "Including the GOAWAY frame in the same packet as
 * the QUIC CONNECTION_CLOSE frame improves the chances of the frame being received by clients").
 */
class CloseGoAwayTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** The control stream the other side opened on [q]. */
    private suspend fun controlOf(q: QuicConnection): QuicStream {
        while (true) {
            val st = q.acceptStream()
            if (st.id and 2L != 0L && st.readVarInt() == StreamType.CONTROL) return st
        }
    }

    /** A server's connection is there before its control stream is: only from then on can it send a GOAWAY. */
    private suspend fun Http3Connection.awaitControlOpen() = awaitCondition("the control stream open") { session.openControl != null }

    /** The ids of every GOAWAY on [control] until the connection's end takes it, and that end. */
    private suspend fun goAwaysUntilTheEnd(
        q: QuicConnection,
        control: QuicStream,
    ): Pair<List<Long>, QuicException.ConnectionLost> {
        val ids = ArrayList<Long>()
        try {
            while (true) {
                val (type, payload) = control.readControlFrame()
                if (type == FrameType.GOAWAY) ids += ControlFrames.parseGoAway(payload)
            }
        } catch (_: QuicException.ConnectionLost) {
        }
        return ids to q.closed.await()
    }

    private suspend fun request(
        raw: RawPeer,
        c: QuicConnection,
    ): QuicStream {
        val st = c.openBidi()
        st.output.writeFully(raw.headers(st.id, GET))
        st.output.flushAndClose()
        return st
    }

    /** A server on [QuicPair]'s other end whose hand-driven client had request 0 accepted; [close] ends the connection. */
    private fun serverClose(close: suspend CoroutineScope.(Http3Connection) -> Unit): Pair<List<Long>, QuicException.ConnectionLost> {
        var seen: Pair<List<Long>, QuicException.ConnectionLost>? = null
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                val control = controlOf(c)
                request(raw, c)
                server.acceptRequest()
                server.awaitControlOpen()
                close(server)
                seen = goAwaysUntilTheEnd(c, control)
            }
        }
        return seen!!
    }

    private fun assertNoError(end: QuicException.ConnectionLost) =
        assertEquals(Http3ErrorCode.NO_ERROR, assertIs<QuicException.ConnectionLost.ApplicationClosed>(end).code)

    /** Request 0 may have been processed, request 4 was not: the client may send that one again elsewhere. */
    @Test fun negative_aServersCloseTellsWhichRequestsItTook() {
        val (ids, end) = serverClose { it.close(Http3ErrorCode.NO_ERROR, "") }
        assertEquals(listOf(4L), ids)
        assertNoError(end)
    }

    @Test fun negative_aServersCloseWithoutWaitingTellsItToo() {
        val (ids, end) = serverClose { (it as AutoCloseable).close() }
        assertEquals(listOf(4L), ids)
        assertNoError(end)
    }

    /** The connection's reason is the peer's to act on, and an error is no graceful end. */
    @Test fun anErrorCloseCarriesNoGoAway() {
        val (ids, end) = serverClose { it.close(Http3ErrorCode.INTERNAL_ERROR, "") }
        assertEquals(emptyList(), ids)
        assertEquals(Http3ErrorCode.INTERNAL_ERROR, assertIs<QuicException.ConnectionLost.ApplicationClosed>(end).code)
    }

    /** Closed many times over, also from several coroutines: one GOAWAY. */
    @Test fun negative_aCloseTwiceTellsItOnce() {
        val (ids, end) =
            serverClose { s ->
                List(8) { launch(start = CoroutineStart.UNDISPATCHED) { s.close(Http3ErrorCode.NO_ERROR, "") } }.forEach { it.join() }
            }
        assertEquals(listOf(4L), ids)
        assertNoError(end)
    }

    /** A caller cancelled as it closes: the peer is told of the end and of what was taken all the same. */
    @Test fun negative_aCloseWhoseCallerIsCancelledStillTellsIt() {
        val (ids, end) =
            serverClose { s -> launch(start = CoroutineStart.UNDISPATCHED) { s.close(Http3ErrorCode.NO_ERROR, "") }.cancel() }
        assertEquals(listOf(4L), ids)
        assertNoError(end)
    }

    /** A stop that ran its course told it already: the ids never grow and are not repeated (RFC 9114 section 5.2). */
    @Test fun aCloseAfterGoAwaySendsNoSecondOne() {
        val (ids, end) =
            serverClose { s ->
                s.goAway()
                s.close(Http3ErrorCode.NO_ERROR, "")
            }
        assertEquals(listOf((1L shl 62) - 4, 4L), ids)
        assertNoError(end)
    }

    /** A close that finds the final GOAWAY chosen but not sent (its write waits for the stream) tells it instead. */
    @Test fun negative_aCloseDuringGoAwayTellsTheFinalId() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                val control = controlOf(c)
                request(raw, c)
                server.acceptRequest()
                server.awaitControlOpen()
                val round = launch { runCatching { server.goAway() } }
                while (control.readControlFrame().first != FrameType.GOAWAY) continue // the first, for any request
                server.session.controlLock.withLock {
                    awaitCondition("the final id chosen") { server.session.goAwaySentId != null }
                    // rejected: from the id on, so the id told stays below it; the STOP_SENDING may pass the request's end
                    peerStopped(Http3ErrorCode.REQUEST_REJECTED) { request(raw, c) }
                    awaitCondition("the later request seen") { server.session.maxRequestId == 4L }
                    server.close(Http3ErrorCode.NO_ERROR, "")
                }
                val (ids, end) = goAwaysUntilTheEnd(c, control)
                assertEquals(listOf(4L), ids)
                assertNoError(end)
                round.join()
            }
        }

    /** A client sends push ID 0: it takes no push. */
    @Test fun negative_aClientsCloseSendsItsGoAway() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val opened = async { controlOf(s) }
                val client = Http3Connection.client(c)
                val control = opened.await()
                client.close(Http3ErrorCode.NO_ERROR, "")
                val (ids, end) = goAwaysUntilTheEnd(s, control)
                assertEquals(listOf(0L), ids)
                assertNoError(end)
            }
        }

    /** The close a client makes by itself, idle after the server's GOAWAY. */
    @Test fun negative_aClientsIdleCloseSendsItsGoAway() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val opened = async { controlOf(s) }
                Http3Connection.client(c)
                val control = opened.await()
                val raw = RawPeer(s)
                raw.openControl()
                raw.control.output.writeFully(raw.frame(FrameType.GOAWAY, ControlFrames.goAwayPayload(0)))
                peerMayHaveClosed { raw.control.output.flush() }
                val (ids, end) = goAwaysUntilTheEnd(s, control)
                assertEquals(listOf(0L), ids)
                assertNoError(end)
            }
        }

    /** What it is for: the client knows its request 0 was taken, and that nothing above it was. */
    @Test fun negative_theClientLearnsWhatTheServerTook() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val call = async { runCatching { p.client.request(get("/")) } }
                p.server.acceptRequest()
                p.server.awaitControlOpen()
                p.server.close(Http3ErrorCode.NO_ERROR, "")
                assertEquals(
                    4L,
                    p.client.goAwayReceived
                        .filterNotNull()
                        .first(),
                )
                assertTrue(call.await().isFailure)
                assertNull(p.server.goAwayReceived.value)
            }
        }

    /** The endpoint's close ends every connection the same way. */
    @Test fun negative_anEndpointsCloseTellsEveryConnection() =
        h3Test {
            withHttp3Endpoints { server, client ->
                val clients =
                    List(3) {
                        val accepted = async { server.accept() }
                        client.connect(server.localAddress, H3Fixtures.client()).also { accepted.await().awaitControlOpen() }
                    }
                server.close()
                assertEquals(listOf(0L, 0L, 0L), clients.map { c -> async { c.goAwayReceived.filterNotNull().first() } }.awaitAll())
            }
        }

    /**
     * A frame of ours waits half written for the client's credit: the close comes at once, and nothing is put into the
     * middle of that frame.
     */
    @Test fun negative_aCloseNeverWaitsForCreditNorCutsAFrame() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val control = controlOf(c)
                control.readControlFrame() // SETTINGS
                server.awaitControlOpen()
                val large = ByteArray(8 * 1024 * 1024)
                val writer = launch { runCatching { server.session.sendControl(FrameType.grease(7), large) } }
                control.input.awaitContent(100_000) // the frame is on its way and more than the credit of the stream
                yield()
                server.close(Http3ErrorCode.NO_ERROR, "")
                val got = kotlinx.io.Buffer()
                val part = ByteArray(8192)
                val end =
                    try {
                        while (true) got.write(part, 0, control.input.readAvailable(part, 0, part.size).also { check(it >= 0) })
                        null
                    } catch (e: QuicException.ConnectionLost) {
                        e
                    }
                assertNoError(assertIs(end))
                writer.join()
                val bytes = got.readByteArray()
                // the GREASE frame of the start may come first; the last frame is ours: its payload is all zero to the cut
                assertTrue(bytes.size > 100_000)
                assertEquals(0, bytes.drop(64).count { it != 0.toByte() }, "a frame inside a frame")
            }
        }

    /**
     * The packet with the server's control stream is lost and the server stops: the GOAWAY in the packet of the close is the
     * first the client sees of that stream. It is no stream the client could read, and it is over with the connection.
     */
    @Test fun negative_aControlStreamFirstSeenInTheCloseIsNotLeftBehind() =
        virtualTest {
            val mark = LeakRegistry.mark()
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                // the handshake is over on both sides: what is lost from here on is the start of HTTP/3
                pass(1.seconds)
                q.net.drop = { from, _, _ -> from == q.server.localAddress }
                val starting = async { Http3Connection.client(c) }
                val server = Http3Connection.server(s)
                val client = starting.await()
                server.awaitControlOpen()
                q.net.drop = null
                q.server.shutdown(Duration.ZERO, Http3ErrorCode.NO_ERROR, "stop")
                assertNoError(c.closed.await())
                client.close()
            }
            pass(1.seconds)
            val left = LeakRegistry.openSince(mark).map { it.kind }
            assertTrue("quic.stream" !in left, "a stream nothing ends any more: $left")
        }

    /**
     * A STOP_SENDING on the client's control stream in front of the CONNECTION_CLOSE, in one packet: the stop came first, and RFC
     * 9114 section 6.2.1 makes a control stream "closed at any point" an H3_CLOSED_CRITICAL_STREAM, whatever code the close has.
     */
    @Test fun negative_aStoppedControlStreamInThePacketOfTheCloseIsTheEnd() =
        virtualTest {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val client = Http3Connection.client(c)
                pass(1.seconds) // the client's streams are open and watched, and nothing of the handshake is on its way
                val stop = byteArrayOf(0x05, 0x02, 0x43, 0xff.toByte()) // stream 2, code 0x3ff
                val close = listOf<Byte>(0x1d, 0x41, 0x00, 0x00) // the application's, 0x100, an empty reason
                var joined = 0
                q.net.drop = { from, to, bytes ->
                    // no cryptography here: the packet is its frames and a tag of zeros
                    val at = if (from == q.server.localAddress && joined == 0) bytes.toList().windowed(4).indexOf(close) else -1
                    if (at >= 0) {
                        joined++
                        q.net.deliver(from, to, bytes.copyOf(at) + stop + bytes.copyOfRange(at, bytes.size))
                    }
                    at >= 0
                }
                s.close(Http3ErrorCode.NO_ERROR, "")
                assertNoError(c.closed.await())
                assertEquals(1, joined)
                assertEquals(Http3ErrorCode.CLOSED_CRITICAL_STREAM, assertIs<Http3Exception.Protocol>(client.closed.await()).h3Code)
            }
        }
}
