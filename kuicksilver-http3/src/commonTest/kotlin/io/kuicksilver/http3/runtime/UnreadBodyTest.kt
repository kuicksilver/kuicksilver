// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.readFully
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3Response
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.frame.SettingsId
import io.kuicksilver.http3.frame.VarInt
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.awaitSendStopped
import io.kuicksilver.quic.inputTakenForTest
import io.kuicksilver.quic.quicConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A message body the application does not read: what the HTTP/3 layer holds of it is bounded, and nothing of it is left
 * once its exchange is over, however it ended. RFC 9114 section 4.1.1: "Implementations SHOULD cancel requests by abruptly
 * terminating any directions of a stream that are still open".
 */
class UnreadBodyTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** The request's pump waits for the body's reader. */
    private fun waits(r: ServerRequestImpl): Boolean = runCatching { !r.bodyChannel.hasRoom() }.getOrDefault(false)

    private suspend fun awaitWaiting(r: ServerRequestImpl) = awaitCondition("the pump waiting for the body's reader") { waits(r) }

    /** Writes [size] bytes of DATA on [st] in the background, as the peer's credit lets them go; failures are the peer's reaction. */
    private fun CoroutineScope.upload(
        raw: RawPeer,
        st: QuicStream,
        size: Int,
    ) = launch(start = CoroutineStart.UNDISPATCHED) {
        runCatching {
            repeat(size / CHUNK) { st.output.writeFully(raw.data(ByteArray(CHUNK))) }
            st.output.flush()
        }
    }

    /**
     * Requests whose handlers read nothing: the transport gives credit back only for what the HTTP/3 layer took, and that is a
     * fixed small amount of each body, whatever the client offers, so the connection's window bounds the rest
     * (`QuicConfig flowControl { maxConnectionWindow }`).
     */
    @Test fun negative_unreadBodiesStayInTheConnectionsWindow() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                val requests = ArrayList<ServerRequestImpl>()
                // every request first: once the bodies fill the connection's window, no HEADERS would get through either
                val streams =
                    List(4) {
                        val st = c.openBidi()
                        st.output.writeFully(raw.headers(st.id, POST))
                        st.output.flush()
                        requests += withTimeout(5.seconds) { server.acceptRequest() } as ServerRequestImpl
                        st
                    }
                val writers = streams.map { upload(raw, it, 2 * 1024 * 1024) }
                // the client sent all that its credit allows; each pump whose body got enough of it waits
                awaitCondition("a pump waiting for its reader") { requests.any { waits(it) } }

                fun taken() = requests.map { it.stream.inputTakenForTest }
                for (n in taken()) assertTrue(n <= HELD, "$n bytes of an unread body left the transport")
                // read, the bodies go on far beyond the window: the credit follows their readers
                val readers = requests.map { r -> launch { runCatching { r.body.readAllBytes() } } }
                awaitCondition("the bodies going on as they are read") { taken().sum() > 4 * 1024 * 1024 }
                c.close()
                readers.forEach { it.join() }
                writers.forEach { it.join() }
            }
        }

    /** A request whose body waits for its reader, on a connection with the dynamic table, and the client's call that sent it. */
    private class Waiting(
        scope: CoroutineScope,
        val p: H3Pair,
        val r: ServerRequestImpl,
        val call: Deferred<Result<Http3Response>>,
    ) : CoroutineScope by scope

    /**
     * Ends a request whose body waits for its reader with [end], then nothing of it may be left on the server: its pump, its
     * entry in the session's books, or the reference its client's encoder holds on it (RFC 9204 section 2.2.2.2). [bodyCode]:
     * what a handler that reads on gets.
     */
    private fun afterTheEndNothingIsLeft(
        bodyCode: Long? = Http3ErrorCode.REQUEST_CANCELLED,
        end: suspend Waiting.() -> Unit,
    ) = h3Test {
        val dynamic = http3Settings { qpack { enableDynamicTable() } }
        H3Pair.open(clientSettings = dynamic, serverSettings = dynamic).useScoped { p ->
            val body = ByteChannel()
            val writer =
                launch {
                    runCatching {
                        repeat(128) {
                            body.writeFully(ByteArray(CHUNK))
                            body.flush()
                        }
                    }
                }
            val call = async { runCatching { p.client.request(http3Request("POST", "server.test", "/") { this.body = body }) } }
            val r = withTimeout(5.seconds) { p.server.acceptRequest() } as ServerRequestImpl
            awaitWaiting(r)
            Waiting(this, p, r, call).end()
            awaitNoEndedDrainer(p.server.session)
            val s = p.server.session
            awaitCondition("the request leaving the session's books") { withContext(s.dispatcher) { s.activeServerRequests.isEmpty() } }
            awaitCondition("the Stream Cancellation at the client") {
                withContext(p.client.session.dispatcher) { p.client.session.qpack.peerStreamCancellations } == 1L
            }
            if (bodyCode != null) {
                val e = assertFailsWith<Http3Exception.Protocol> { withTimeout(5.seconds) { r.body.readAllBytes() } }
                assertEquals(bodyCode to Initiator.Local, e.h3Code to e.initiator)
            }
            writer.join() // the client's upload was stopped: its writer is released
            withTimeout(5.seconds) { call.await() }
        }
    }

    @Test fun negative_aResetRequestLeavesNothingBehind() = afterTheEndNothingIsLeft { r.reset(Http3ErrorCode.REQUEST_CANCELLED) }

    @Test fun negative_anUnansweredRequestLeavesNothingBehind() =
        afterTheEndNothingIsLeft(Http3ErrorCode.INTERNAL_ERROR) { r.resetIfUnanswered(Http3ErrorCode.INTERNAL_ERROR) }

    /** The response's content fails: the client is stopped too, not left uploading to an exchange that is over. */
    @Test fun negative_aResponseThatFailsMidwayStopsTheRequestToo() =
        afterTheEndNothingIsLeft {
            val w = r.respond(200)
            w.output.writeFully(ByteArray(10))
            w.output.flush()
            val resp = withTimeout(5.seconds) { call.await() }.getOrThrow() as ResponseImpl
            w.output.cancel(IOException("the content failed"))
            assertEquals(Http3ErrorCode.REQUEST_CANCELLED, withTimeout(5.seconds) { resp.stream.awaitSendStopped() })
            assertFailsWith<Http3Exception> { withTimeout(5.seconds) { resp.body.readAllBytes() } }
        }

    @Test fun negative_aResponseWithRefusedTrailersLeavesNothingBehind() =
        afterTheEndNothingIsLeft {
            val w = r.respond(200)
            assertFailsWith<IllegalArgumentException> { w.finish(Http3Headers.of("connection" to "close")) }
        }

    @Test fun negative_aFinishCancelledBeforeItsFinLeavesNothingBehind() =
        afterTheEndNothingIsLeft {
            val atFin = CompletableDeferred<Unit>()
            p.server.session.beforeResponseFinForTest = {
                atFin.complete(Unit)
                awaitCancellation()
            }
            val w = r.respond(200)
            val finish = launch { w.finish() }
            withTimeout(5.seconds) { atFin.await() }
            finish.cancelAndJoin()
        }

    @Test fun negative_aRefusedResponseLeavesNothingBehind() =
        afterTheEndNothingIsLeft { assertFailsWith<IllegalArgumentException> { r.respond(200, Http3Headers.of("connection" to "close")) } }

    /** The client gives the response up, and its request with it. */
    @Test fun negative_aRequestItsClientCancelledLeavesNothingBehind() =
        afterTheEndNothingIsLeft(bodyCode = null) {
            val w = r.respond(200)
            withTimeout(5.seconds) { call.await() }.getOrThrow().cancel()
            withTimeout(5.seconds) { r.awaitAbandoned() }
            assertFailsWith<Throwable> {
                withTimeout(5.seconds) {
                    while (true) {
                        w.output.writeFully(ByteArray(CHUNK))
                        w.output.flush()
                    }
                }
            }
        }

    /**
     * A hand-driven client's POST whose body waits for its reader. The client's own [end] of its request stream reaches the
     * handler and the pump at once, though neither reads the stream.
     */
    private fun withRawUpload(
        end: suspend CoroutineScope.(raw: RawPeer, st: QuicStream, r: ServerRequestImpl, server: Http3Connection) -> Unit,
    ) = h3Test {
        QuicPair.open(quicConfig { expert { resetStreamAt = true } }).useScoped { q ->
            val (c, s) = q.connect(quicConfig { expert { resetStreamAt = true } })
            val server = Http3Connection.server(s, http3Settings { enableConnectProtocol = true })
            val raw = RawPeer(c)
            raw.openControl(listOf(SettingsId.H3_DATAGRAM to 1L))
            withTimeout(5.seconds) { server.peerSettings.filterNotNull().first() }
            val st = c.openBidi()
            st.output.writeFully(raw.headers(st.id, POST))
            st.output.flush()
            val r = withTimeout(5.seconds) { server.acceptRequest() } as ServerRequestImpl
            end(raw, st, r, server)
        }
    }

    /** Only a RESET_STREAM, no STOP_SENDING: the request is abandoned all the same. */
    @Test fun negative_aResetMeetsAPumpThatWaitsForItsReader() =
        withRawUpload { raw, st, r, server ->
            val writer = upload(raw, st, 2 * 1024 * 1024)
            awaitWaiting(r)
            st.reset(Http3ErrorCode.REQUEST_CANCELLED)
            writer.join()
            withTimeout(5.seconds) { r.awaitAbandoned() }
            awaitNoEndedDrainer(server.session)
            val e = assertFailsWith<Http3Exception.Protocol> { withTimeout(5.seconds) { r.body.readAllBytes() } }
            assertEquals(Http3ErrorCode.REQUEST_CANCELLED to Initiator.Peer, e.h3Code to e.initiator)
        }

    /**
     * A RESET_STREAM_AT: the transport reports it after the bytes that come before it, so the pump goes on as the body is
     * read, and the reset then ends the body, the pump and the request.
     */
    @Test fun negative_aResetAfterReliableBytesEndsThePumpOnceTheyWereRead() =
        withRawUpload { raw, st, r, server ->
            val data = ByteArray(20 * CHUNK) { (it * 7).toByte() }
            val frame = raw.data(data)
            st.output.writeFully(frame)
            st.output.flush()
            awaitWaiting(r)
            st.resetAt(Http3ErrorCode.REQUEST_CANCELLED, raw.headers(st.id, POST).size + frame.size.toLong())
            val got = ByteArray(4 * CHUNK)
            withTimeout(5.seconds) { r.body.readFully(got) }
            assertContentEquals(data.copyOf(got.size), got)
            val e = assertFailsWith<Http3Exception.Protocol> { withTimeout(5.seconds) { r.body.readAllBytes() } }
            assertEquals(Http3ErrorCode.REQUEST_CANCELLED to Initiator.Peer, e.h3Code to e.initiator)
            withTimeout(5.seconds) { r.awaitAbandoned() }
            awaitNoEndedDrainer(server.session)
        }

    /** The runtime's own abort of a request without datagram semantics (RFC 9297 section 2). */
    @Test fun negative_aRequestAbortedForADatagramLeavesNothingBehind() =
        withRawUpload { raw, st, r, server ->
            val writer = upload(raw, st, 2 * 1024 * 1024)
            awaitWaiting(r)
            raw.quic.sendDatagram(VarInt.encode(st.id / 4) + byteArrayOf(1))
            awaitNoEndedDrainer(server.session)
            writer.join()
            val e = assertFailsWith<Http3Exception.Protocol> { withTimeout(5.seconds) { r.body.readAllBytes() } }
            assertEquals(Http3ErrorCode.DATAGRAM_ERROR, e.h3Code)
        }

    /** The client stops only the response and goes on uploading: the response cannot be sent, so the exchange is over both ways. */
    @Test fun negative_aStoppedResponseStopsTheRequestToo() =
        withRawUpload { raw, st, r, server ->
            val writer = upload(raw, st, 2 * 1024 * 1024)
            awaitWaiting(r)
            val w = r.respond(200)
            st.stopSending(Http3ErrorCode.REQUEST_CANCELLED)
            awaitOutputStopped(r.stream)
            assertFailsWith<Throwable> {
                w.output.writeFully(ByteArray(1))
                w.finish()
            }
            assertEquals(Http3ErrorCode.REQUEST_CANCELLED, withTimeout(5.seconds) { st.awaitSendStopped() })
            writer.join()
            awaitNoEndedDrainer(server.session)
        }

    /** A tunnel's application stops its input while the pump waits: the pump ends, and the other direction goes on. */
    @Test fun negative_aStoppedTunnelInputEndsItsPump() =
        h3Test {
            H3Pair.open(serverSettings = http3Settings { enableConnectProtocol = true }).useScoped { p ->
                val server =
                    async {
                        val r = p.server.acceptRequest() as ServerRequestImpl
                        r to r.acceptConnect()
                    }
                val c = p.client.connect(http3Request("CONNECT", "server.test", "/chat"), "websocket")
                val (r, tunnel) = withTimeout(5.seconds) { server.await() }
                val writer =
                    launch {
                        runCatching {
                            repeat(128) {
                                c.output.writeFully(ByteArray(CHUNK))
                                c.output.flush()
                            }
                        }
                    }
                awaitWaiting(r)
                tunnel.stopSending(Http3ErrorCode.CONNECT_ERROR)
                awaitNoEndedDrainer(p.server.session)
                writer.join()
                tunnel.output.writeFully("still".encodeToByteArray())
                tunnel.output.flushAndClose()
                assertContentEquals("still".encodeToByteArray(), withTimeout(5.seconds) { c.input.readAllBytes() })
            }
        }

    /** The client's side: a response nobody reads whose server resets it leaves no pump. */
    @Test fun negative_aResetResponseEndsAPumpThatWaitsForItsReader() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val goOn = CompletableDeferred<Unit>()
                launch {
                    val r = p.server.acceptRequest()
                    val w = r.respond(200)
                    val writer =
                        launch {
                            runCatching {
                                repeat(128) {
                                    w.output.writeFully(ByteArray(CHUNK))
                                    w.output.flush()
                                }
                            }
                        }
                    goOn.await()
                    r.reset(Http3ErrorCode.INTERNAL_ERROR)
                    writer.join()
                }
                val resp = withTimeout(5.seconds) { p.client.request(get("/")) } as ResponseImpl
                awaitCondition("the client's pump waiting for its reader") { resp.bodyWaitsForTest }
                goOn.complete(Unit)
                withTimeout(5.seconds) { resp.pump.join() }
                val e = assertFailsWith<Http3Exception.Protocol> { withTimeout(5.seconds) { resp.body.readAllBytes() } }
                assertEquals(Http3ErrorCode.INTERNAL_ERROR, e.h3Code)
            }
        }

    private companion object {
        /** What the HTTP/3 layer may hold of one unread body: the body's limit and a chunk, and what the stream's input took ahead. */
        const val HELD = BodyChannel.LIMIT + CHUNK + 64 * 1024 + 64
    }
}
