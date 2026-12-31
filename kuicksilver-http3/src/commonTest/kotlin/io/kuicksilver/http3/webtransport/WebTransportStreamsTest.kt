// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.http3.webtransport

import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.ClosedWriteChannelException
import io.ktor.utils.io.cancel
import io.ktor.utils.io.copyTo
import io.ktor.utils.io.readFully
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.H3Fixtures
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.WebTransportException
import io.kuicksilver.http3.WebTransportSession
import io.kuicksilver.http3.acceptWebTransport
import io.kuicksilver.http3.frame.ControlFrames
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.runtime.FIRST_PTO
import io.kuicksilver.http3.runtime.PROMPT
import io.kuicksilver.http3.runtime.atMost
import io.kuicksilver.http3.runtime.h3Test
import io.kuicksilver.http3.useScoped
import io.kuicksilver.http3.webTransport
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.DatagramSendResult
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.awaitSendStopped
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.readAhead
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.Sink
import kotlin.concurrent.Volatile
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** A client and a server session over [p]: the server accepts the first WebTransport request. */
internal suspend fun CoroutineScope.sessions(p: H3Pair): Pair<WebTransportSession, WebTransportSession> {
    val server = CompletableDeferred<WebTransportSession>()
    launch { server.complete(p.server.acceptRequest().acceptWebTransport()) }
    val client = p.client.webTransport(wtReq())
    return client to withTimeout(atMost(5.seconds)) { server.await() }
}

/** The [T] in the cause chain of what [block] throws (ktor-io may wrap the cause a channel was closed with). */
internal suspend inline fun <reified T : Throwable> causeOf(crossinline block: suspend () -> Unit): T {
    val e = assertFailsWith<Throwable> { block() }
    return generateSequence(e) { it.cause }.filterIsInstance<T>().firstOrNull()
        ?: throw AssertionError("no ${T::class.simpleName} in $e", e)
}

class WebTransportStreamsTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun bidiEchoBothDirections() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val (client, server) = sessions(p)
                // each side echoes what the other opens
                val echoes =
                    listOf(server, client).map { s ->
                        launch {
                            val st = s.acceptBidi()
                            st.input.copyTo(st.output)
                            st.output.flushAndClose()
                        }
                    }
                for ((opener, payload) in listOf(client to ByteArray(200_000) { it.toByte() }, server to "pong".encodeToByteArray())) {
                    val st = opener.openBidi()
                    val got = async { st.input.readAllBytes() }
                    st.output.writeFully(payload)
                    st.output.flushAndClose()
                    assertContentEquals(payload, withTimeout(5.seconds) { got.await() })
                }
                echoes.forEach { it.join() }
            }
        }

    /**
     * With blocked QPACK sections allowed, a request stream is read with almost no read-ahead (RFC 9204 section 2.2.1);
     * a WebTransport stream that arrives on the same path carries no field section and gets the transport's usual
     * read-ahead back, so an upload is not pulled a few bytes at a time.
     */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    @Test
    fun webTransportStreamsKeepTheUsualReadAheadWithTheDynamicTable() =
        h3Test {
            val dyn =
                http3Settings {
                    enableConnectProtocol = true
                    webTransport { enabled = true }
                    qpack { enableDynamicTable() }
                }
            H3Pair.open(clientSettings = dyn, serverSettings = dyn).useScoped { p ->
                val (client, server) = sessions(p)
                val accepted = async { server.acceptBidi() }
                val st = client.openBidi()
                st.output.writeFully(ByteArray(100_000))
                st.output.flushAndClose()
                val got = withTimeout(5.seconds) { accepted.await() } as WtStreamImpl
                assertTrue(got.st.readAhead >= 65_536, "read-ahead ${got.st.readAhead}")
                assertEquals(100_000, withTimeout(5.seconds) { got.input.readAllBytes() }.size)
            }
        }

    @Test fun uniFromServer() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val (client, server) = sessions(p)
                val out = server.openUni()
                out.output.writeFully("hello".encodeToByteArray())
                out.output.flushAndClose()
                val st = withTimeout(5.seconds) { client.acceptUni() }
                assertEquals(out.streamId, st.streamId)
                assertEquals("hello", st.input.readAllBytes().decodeToString())
            }
        }

    @Test fun datagramEcho() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val (client, server) = sessions(p)
                launch { server.sendDatagram(server.receiveDatagram() + byteArrayOf(9)) }
                assertEquals(DatagramSendResult.Sent, client.trySendDatagram(byteArrayOf(1, 2)))
                assertContentEquals(byteArrayOf(1, 2, 9), withTimeout(5.seconds) { client.receiveDatagram() })
            }
        }

    /** The limit reported is the payload's, the quarter stream ID of the session already taken off (section 4.5). */
    @Test fun datagramTooLargeReportsPayloadMax() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val (client, _) = sessions(p)
                val quicMax = assertIs<DatagramSendResult.TooLarge>(p.client.quic.trySendDatagram(ByteArray(100_000))).max
                assertEquals(quicMax - 1, assertIs<DatagramSendResult.TooLarge>(client.trySendDatagram(ByteArray(100_000))).max)
            }
        }

    /** Section 4.4: application codes travel mapped into the HTTP/3 space and come back as they were. */
    @Test fun streamResetCodeMapped() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val (client, server) = sessions(p)
                val st = client.openBidi()
                st.output.writeFully("x".encodeToByteArray())
                st.output.flush()
                val peer = withTimeout(5.seconds) { server.acceptBidi() }
                st.reset(7)
                val e = causeOf<WebTransportException.StreamReset> { withTimeout(5.seconds) { peer.input.readAllBytes() } }
                assertEquals(7L, e.code)
                // STOP_SENDING with a code reaches the writer as that code
                val st2 = client.openBidi()
                st2.output.writeFully("y".encodeToByteArray())
                st2.output.flush()
                withTimeout(5.seconds) { server.acceptBidi() }.stopSending(9)
                val stopped =
                    causeOf<WebTransportException.StreamStopped> {
                        withTimeout(5.seconds) {
                            while (true) {
                                st2.output.writeFully(ByteArray(1024))
                                st2.output.flush()
                            }
                        }
                    }
                assertEquals(9L, stopped.code)
            }
        }

    /** A connection whose streams give their [output] in place of the real one. */
    private class StreamsWith(
        private val real: QuicConnection,
        private val output: (QuicStream) -> ByteWriteChannel,
    ) : QuicConnection by real {
        /** From the session's own streams on: only then are they replaced. */
        @Volatile var on = false

        private fun QuicStream.replaced(): QuicStream =
            if (!on) {
                this
            } else {
                val st = this
                object : QuicStream by st {
                    override val output = output(st)
                }
            }

        override suspend fun openBidi(priority: StreamPriority) = real.openBidi(priority).replaced()

        override suspend fun openUni(priority: StreamPriority) = real.openUni(priority).replaced()
    }

    /** A client's and a server's session, the client's over [StreamsWith] ([output]). */
    private fun withStreams(
        output: (QuicStream) -> ByteWriteChannel,
        block: suspend CoroutineScope.(WebTransportSession, WebTransportSession) -> Unit,
    ) = h3Test {
        QuicPair.open(H3Fixtures.quic).useScoped { q ->
            val (c, s) = q.connect(H3Fixtures.quic)
            val transport = StreamsWith(c, output)
            val server = async { Http3Connection.server(s, wtOn) }
            H3Pair(q, Http3Connection.client(transport, wtOn), server.await()).useScoped { p ->
                val (client, accepted) = sessions(p)
                transport.on = true
                block(client, accepted)
            }
        }
    }

    /**
     * The peer has a stream once its header went out and may stop it at once, before the opener's write even returned (its
     * flush waits here for the stop): the stream was opened all the same, and what is written to it fails with the
     * peer's code.
     */
    @OptIn(io.ktor.utils.io.InternalAPI::class)
    @Test
    fun aStreamThePeerStopsAsItArrivesIsOpenedAllTheSame() =
        withStreams({ st ->
            object : ByteWriteChannel by st.output {
                override suspend fun flush() {
                    st.output.flush()
                    st.awaitSendStopped()
                }
            }
        }) { client, server ->
            for (bidi in listOf(false, true)) {
                val stopping =
                    async {
                        if (bidi) {
                            server.acceptBidi().also { it.stopSending(7) }.streamId
                        } else {
                            server.acceptUni().also { it.stopSending(7) }.streamId
                        }
                    }
                val st = withTimeout(5.seconds) { if (bidi) client.openBidi() else client.openUni() }
                assertEquals(st.streamId, withTimeout(5.seconds) { stopping.await() }, "bidi: $bidi")
                val stopped =
                    causeOf<WebTransportException.StreamStopped> {
                        withTimeout(5.seconds) {
                            while (true) {
                                st.output.writeFully(ByteArray(1024))
                                st.output.flush()
                            }
                        }
                    }
                assertEquals(7L, stopped.code, "bidi: $bidi")
            }
        }

    /** A stream stopped before its header went out was never opened: the open fails with the stop. */
    @OptIn(io.ktor.utils.io.InternalAPI::class)
    @Test
    fun negative_aStreamStoppedBeforeItsHeaderWentOutFailsItsOpen() =
        withStreams({ st ->
            object : ByteWriteChannel by st.output {
                override val writeBuffer: Sink
                    get() = throw ClosedWriteChannelException(QuicException.StreamError.Stopped(st.id, 7, Initiator.Peer))
            }
        }) { client, _ ->
            assertFailsWith<Http3Exception> { withTimeout(5.seconds) { client.openUni() } }
            assertFailsWith<Http3Exception> { withTimeout(5.seconds) { client.openBidi() } }
        }

    /**
     * Firefox 161 answers `reader.cancel(new WebTransportError("", {streamErrorCode}))` with STOP_SENDING carrying
     * H3_REQUEST_CANCELLED (0x10c), an HTTP/3 code outside the WebTransport range, whatever the code (browser page, error
     * code stage, 2026-11-26). The writer still fails at once, with [WebTransportException.StreamStopped] whose code is
     * null, on a stream either side opened.
     */
    @Test fun peerStopSendingWithAnHttp3CodeFailsTheWriterWithoutACode() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val (client, server) = sessions(p)
                val bidi = client.openBidi()
                bidi.output.writeFully("x".encodeToByteArray())
                bidi.output.flush()
                val serverBidi = withTimeout(5.seconds) { server.acceptBidi() }
                val uni = server.openUni()
                uni.output.writeFully("y".encodeToByteArray())
                uni.output.flush()
                val clientUni = withTimeout(5.seconds) { client.acceptUni() }
                (bidi as WtStreamImpl).st.stopSending(Http3ErrorCode.REQUEST_CANCELLED)
                (clientUni as WtStreamImpl).st.stopSending(Http3ErrorCode.REQUEST_CANCELLED)
                for ((name, out) in listOf("bidi" to serverBidi.output, "uni" to uni.output)) {
                    val stopped =
                        causeOf<WebTransportException.StreamStopped> {
                            withTimeout(5.seconds) {
                                while (true) {
                                    out.writeFully(ByteArray(1024))
                                    out.flush()
                                }
                            }
                        }
                    assertEquals(null, stopped.code, name)
                }
            }
        }

    /**
     * The peer's STOP_SENDING does two things to our stream on the transport's thread: it ends the transport's output with
     * the peer's code, and it fixes the final size, which takes the stream out of the session's credit and so wakes the
     * pump with none. The pump then asks the output why. The test holds the transport's thread inside the completion of
     * the final size until the writer failed, so the pump runs with everything that thread did before the completion and
     * nothing it does after: the writer still gets [WebTransportException.StreamStopped] with the peer's code. (The size
     * used to complete first: the pump found the output open, took the end for the application's own, reported "sending
     * ended" and the code was lost; linux-x64, 2026-12-09.) With [blocked] the session's credit is used up and the pump
     * waits for more when the stop comes, so the size's completion itself resumes it; otherwise it waits for bytes.
     */
    private fun stoppedInTheSizesCompletion(blocked: Boolean) =
        h3Test {
            val serverSettings = if (blocked) wtLimits(data = 1000) else wtOn
            H3Pair.open(clientSettings = wtOn, serverSettings = serverSettings).useScoped { p ->
                val (client, server) = sessions(p)
                for (bidi in if (blocked) listOf(false) else listOf(true, false)) {
                    val st = if (bidi) client.openBidi() else client.openUni()
                    // more than the session's credit: the pump hands over 1000 bytes and waits for credit for the rest
                    st.output.writeFully(ByteArray(if (blocked) 5000 else 1))
                    st.output.flush()
                    val peer = withTimeout(5.seconds) { if (bidi) server.acceptBidi() else server.acceptUni() }
                    if (blocked) p.client.awaitFlow(client) { (it.sentForTest[WtFlow.DATA_BLOCKED] ?: 0) >= 1 }
                    withContext(p.client.session.dispatcher) {} // the pump handed over what it could and waits
                    val size = assertNotNull((st as WtStreamImpl).st.sentFinalSize)
                    val entered = CompletableDeferred<Unit>()
                    val release = CompletableDeferred<Unit>()
                    size.invokeOnCompletion {
                        // on the transport's thread, inside the completion: the thread is blocked here, so nothing else
                        // runs on it. Bounded below the writer's own limit, so a writer that needed this thread still
                        // gets its answer, and the test tells which
                        entered.complete(Unit)
                        runBlocking { withTimeoutOrNull(2.seconds) { release.await() } }
                    }
                    try {
                        peer.stopSending(9)
                        withTimeout(5.seconds) { entered.await() }
                        // the stream's own watcher of the size was resumed before the handler above ran (it awaited first):
                        // behind it on the session's one thread, the credit is closed
                        withContext(p.client.session.dispatcher) {}
                        val stopped =
                            causeOf<WebTransportException.StreamStopped> {
                                withTimeout(5.seconds) {
                                    while (true) {
                                        st.output.writeFully(ByteArray(1024))
                                        st.output.flush()
                                    }
                                }
                            }
                        assertEquals(9L, stopped.code, "bidi=$bidi")
                    } finally {
                        release.complete(Unit)
                    }
                }
            }
        }

    @Test fun negative_aPumpWokenByTheStoppedStreamsFinalSizeStillTellsThePeersCode() = stoppedInTheSizesCompletion(blocked = false)

    @Test fun negative_aPumpWaitingForCreditWhenTheStreamIsStoppedStillTellsThePeersCode() = stoppedInTheSizesCompletion(blocked = true)

    @Test fun negative_codesAbove32BitsRefused() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val (client, _) = sessions(p)
                val st = client.openBidi()
                assertFailsWith<IllegalArgumentException> { st.reset(0x1_0000_0000L) }
                assertFailsWith<IllegalArgumentException> { client.close(0x1_0000_0000L) }
            }
        }

    /** The application cancelling its output abandons the stream: the peer sees a reset with code 0. */
    @Test fun outputCancelResetsStream() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val (client, server) = sessions(p)
                val st = client.openBidi()
                st.output.writeFully("x".encodeToByteArray())
                st.output.flush()
                val peer = withTimeout(5.seconds) { server.acceptBidi() }
                st.output.cancel(kotlinx.io.IOException("the application gives up"))
                assertEquals(0L, causeOf<WebTransportException.StreamReset> { withTimeout(5.seconds) { peer.input.readAllBytes() } }.code)
            }
        }

    /** So does one cancelled with the end of another connection (a relay's source): that is no failure of this stream. */
    @Test fun negative_outputCancelledWithAnotherConnectionsEndResetsStream() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val (client, server) = sessions(p)
                val st = client.openBidi()
                st.output.writeFully("x".encodeToByteArray())
                st.output.flush()
                val peer = withTimeout(5.seconds) { server.acceptBidi() }
                st.output.cancel(
                    io.kuicksilver.quic.QuicException.ConnectionLost
                        .StatelessReset(),
                )
                assertEquals(0L, causeOf<WebTransportException.StreamReset> { withTimeout(5.seconds) { peer.input.readAllBytes() } }.code)
            }
        }

    /** The application cancelling its input stops the peer at once (code 0), without waiting for more data. */
    @Test fun inputCancelStopsStream() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val (client, server) = sessions(p)
                val st = client.openBidi()
                st.output.writeFully("x".encodeToByteArray())
                st.output.flush()
                val peer = withTimeout(5.seconds) { server.acceptBidi() }
                withTimeout(5.seconds) { peer.input.readFully(ByteArray(1)) }
                peer.input.cancel()
                val stopped =
                    causeOf<WebTransportException.StreamStopped> {
                        withTimeout(5.seconds) {
                            while (true) {
                                st.output.writeFully(ByteArray(1024))
                                st.output.flush()
                            }
                        }
                    }
                assertEquals(0L, stopped.code)
            }
        }

    /**
     * Section 3.4: "it is RECOMMENDED that clients and servers apply the scheduling guidance in both Section 9 of [RFC9218]
     * and Section 10 of [RFC9218] for all data that they send in the enclosing WebTransport session": the session's streams,
     * opened or accepted, are sent at the CONNECT stream's priority.
     */
    @Test fun wtStreamsAreSentAtTheConnectPriority() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                val client = p.client.webTransport(wtReq(fields = arrayOf("priority" to "u=1")))
                val server = withTimeout(5.seconds) { serverSide.await() }
                val urgent = StreamPriority(1, incremental = false)
                val bidi = client.openBidi()
                assertEquals(urgent, (bidi as WtStreamImpl).st.priority)
                assertEquals(urgent, (client.openUni() as WtStreamImpl).st.priority)
                bidi.output.writeFully("x".encodeToByteArray())
                bidi.output.flush()
                assertEquals(urgent, (withTimeout(5.seconds) { server.acceptBidi() } as WtStreamImpl).st.priority)
                assertEquals(urgent, (server.openUni() as WtStreamImpl).st.priority)
            }
        }

    /** Section 3.4 with RFC 9218 section 7: a PRIORITY_UPDATE for the CONNECT stream moves the session's streams with it. */
    @Test fun wtStreamsFollowAPriorityUpdateOfTheConnect() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val request = CompletableDeferred<Http3ServerRequest>()
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch {
                    val r = p.server.acceptRequest()
                    request.complete(r)
                    serverSide.complete(r.acceptWebTransport())
                }
                val client = p.client.webTransport(wtReq())
                val server = withTimeout(5.seconds) { serverSide.await() }
                val opened = server.openUni() as WtStreamImpl
                val bidi = client.openBidi()
                bidi.output.writeFully("x".encodeToByteArray())
                bidi.output.flush()
                val accepted = withTimeout(5.seconds) { server.acceptBidi() } as WtStreamImpl
                val moved = StreamPriority(6, incremental = false)
                p.client.session.sendControl(
                    FrameType.PRIORITY_UPDATE_REQUEST,
                    ControlFrames.priorityUpdatePayload(client.sessionId, "u=6"),
                )
                withTimeout(5.seconds) { request.await().priority.first { it == moved } }
                assertEquals(moved, opened.st.priority)
                assertEquals(moved, accepted.st.priority)
                assertEquals(moved, (server.openBidi() as WtStreamImpl).st.priority)
            }
        }

    /** Waiting for the peer's stream credit ends with the session. */
    @Test fun openWaitingForCreditEndsWithSession() =
        h3Test {
            H3Pair
                .open(
                    clientSettings = wtOn,
                    serverSettings = wtOn,
                    serverQuic =
                        quicConfig {
                            maxBidiStreams = 1
                            expert { resetStreamAt = true }
                        },
                ).useScoped { p ->
                    val (client, _) = sessions(p) // the CONNECT took the only bidirectional stream
                    val opening = async { runCatching { client.openBidi() } }
                    client.close()
                    assertIs<WebTransportException.SessionClosed>(withTimeout(5.seconds) { opening.await() }.exceptionOrNull())
                }
        }

    /**
     * Section 4.4: with `reset_stream_at` on both sides a reset stream keeps its header (RESET_STREAM_AT with the header as
     * the reliable size): a stream whose header was lost and then reset still reaches the peer's session, with the code.
     */
    @Test fun wtResetUsesResetStreamAtWhenNegotiated() =
        virtualTest {
            val reliable = quicConfig { expert { resetStreamAt = true } }
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn, serverQuic = reliable, clientQuic = reliable).useScoped { p ->
                val (client, server) = sessions(p)
                val clientAddr =
                    p.client.quic.paths
                        .first()
                        .localAddress
                var lost = 0
                p.quic.net.drop = { from, _, _ -> (from == clientAddr).also { if (it) lost++ } } // the header is lost
                val out = client.openUni()
                out.reset(5)
                pass(PROMPT)
                assertTrue(lost > 0, "nothing was lost")
                p.quic.net.drop = null
                val st = withTimeout(FIRST_PTO) { server.acceptUni() }
                assertEquals(out.streamId, st.streamId)
                assertEquals(5L, causeOf<WebTransportException.StreamReset> { withTimeout(PROMPT) { st.input.readAllBytes() } }.code)
            }
        }
}
