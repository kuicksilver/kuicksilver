// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.copyTo
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.SettingsCodec
import io.kuicksilver.http3.frame.SettingsId
import io.kuicksilver.http3.frame.StreamType
import io.kuicksilver.http3.frame.VarInt
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.useScoped
import io.kuicksilver.http3.webtransport.resetCode
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.DatagramSendResult
import io.kuicksilver.quic.DatagramUnsupportedReason
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.receiveAborted
import io.kuicksilver.quic.receivedAll
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

internal fun connectReq(path: String = "/chat") = http3Request("CONNECT", "server.test", path)

private val connectOn = http3Settings { enableConnectProtocol = true }

class ExtendedConnectTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun connectWaitsForPeerSettings() =
        virtualTest {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val client = Http3Connection.client(c)
                val raw = RawPeer(s)
                val stream = async { client.connect(connectReq(), "echo") }
                assertNull(withTimeoutOrNull(300.milliseconds) { s.acceptBidi() }) // nothing sent before the peer's SETTINGS
                raw.openControl(listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L))
                val st = withTimeout(PROMPT) { s.acceptBidi() }
                st.output.writeFully(raw.headers(st.id, listOf(":status" to "200")))
                st.output.flush()
                assertEquals(st.id, withTimeout(PROMPT) { stream.await() }.streamId)
            }
        }

    @Test fun connectWithoutSettingFails() =
        h3Test {
            H3Pair.open().use { p -> assertFailsWith<Http3Exception.Settings> { p.client.connect(connectReq(), "echo") } }
        }

    @Test fun bidirectionalEcho() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                launch {
                    val r = p.server.acceptRequest()
                    assertEquals("echo", r.protocol)
                    assertEquals("CONNECT", r.method)
                    val s = r.acceptConnect()
                    s.input.copyTo(s.output)
                    s.output.flushAndClose()
                }
                val s = p.client.connect(connectReq(), "echo")
                val payload = ByteArray(1 shl 20) { it.toByte() }
                launch {
                    s.output.writeFully(payload)
                    s.output.flushAndClose()
                }
                assertContentEquals(payload, s.input.readAllBytes())
            }
        }

    /** The server closing its direction (FIN) leaves the client's direction open (RFC 9114 section 4.4). */
    @Test fun serverHalfCloseKeepsClientDirection() =
        virtualTest {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                val got =
                    async {
                        val s = p.server.acceptRequest().acceptConnect()
                        s.output.writeFully("bye".encodeToByteArray())
                        s.output.flushAndClose()
                        s.input.readAllBytes().decodeToString()
                    }
                val s = p.client.connect(connectReq(), "echo")
                assertEquals("bye", s.input.readAllBytes().decodeToString())
                pass(PROMPT) // the server's FIN has been processed before the client answers
                s.output.writeFully("reply".encodeToByteArray())
                s.output.flushAndClose()
                assertEquals("reply", withTimeout(PROMPT) { got.await() })
            }
        }

    /** A tunnel that ended cleanly both ways releases its datagram registration on both sides. */
    @Test fun cleanEndUnregistersDatagrams() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                launch {
                    val s = p.server.acceptRequest().acceptConnect()
                    s.input.copyTo(s.output)
                    s.output.flushAndClose()
                }
                val s = p.client.connect(connectReq(), "echo")
                s.output.writeFully("x".encodeToByteArray())
                s.output.flushAndClose()
                assertEquals("x", s.input.readAllBytes().decodeToString())

                suspend fun registered(c: Http3Connection) =
                    kotlinx.coroutines.withContext(c.session.dispatcher) { c.session.datagrams.registeredCount }
                assertEquals(
                    true,
                    withTimeoutOrNull(3.seconds) {
                        while (registered(p.client) + registered(p.server) >
                            0
                        ) {
                            delay(10)
                        }
                        true
                    },
                    "client ${registered(p.client)}, server ${registered(p.server)} registrations left",
                )
            }
        }

    /** The 2xx's fields reach the client (e.g. `sec-websocket-protocol`, RFC 9220 section 3); found by the vendored Ktor contract. */
    @Test fun streamCarriesThePeersFields() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                launch {
                    val r = p.server.acceptRequest()
                    val s = r.acceptConnect(Http3Headers(listOf("sec-websocket-protocol" to "chat")))
                    assertEquals("v1, chat", s.headers["sec-websocket-protocol"])
                    s.output.flushAndClose()
                }
                val s =
                    p.client.connect(
                        http3Request("CONNECT", "server.test", "/chat") {
                            headers =
                                Http3Headers(
                                    listOf("sec-websocket-protocol" to "v1, chat"),
                                )
                        },
                        "echo",
                    )
                assertEquals("chat", s.headers["sec-websocket-protocol"])
                s.output.flushAndClose()
            }
        }

    @Test fun protocolWithoutSettingIsMessageError() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                val st = c.openBidi()
                st.output.writeFully(
                    raw.headers(
                        st.id,
                        listOf(
                            ":method" to "CONNECT",
                            ":protocol" to "websocket",
                            ":scheme" to "https",
                            ":authority" to "a",
                            ":path" to "/",
                        ),
                    ),
                )
                peerMayHaveClosed { st.output.flush() }
                assertEquals(
                    Http3ErrorCode.MESSAGE_ERROR,
                    assertFailsWith<QuicException.StreamError.Reset> { st.input.readAllBytes() }.code,
                )
            }
        }

    /**
     * RFC 9114 section 4.4: once CONNECT completed only DATA may follow; any other known frame (HEADERS) is a connection
     * error H3_FRAME_UNEXPECTED. Before, the server took it as the request's trailers and ended the tunnel's input.
     */
    @Test fun headersOnEstablishedTunnelIsFrameUnexpectedOnServer() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s, connectOn)
                val raw = RawPeer(c)
                raw.openControl()
                val st = c.openBidi()
                val req =
                    listOf(
                        ":method" to "CONNECT",
                        ":protocol" to "websocket",
                        ":scheme" to "https",
                        ":authority" to "a",
                        ":path" to "/ws",
                    )
                st.output.writeFully(raw.headers(st.id, req) + raw.data("hello".encodeToByteArray()))
                st.output.flush()
                val tunnel = server.acceptRequest().acceptConnect()
                launch { runCatching { tunnel.input.readAllBytes() } }
                // the 2xx arrived: the tunnel is established
                val head = ByteArray(1)
                st.input.readAvailable(head, 0, 1)
                peerMayHaveClosed {
                    st.output.writeFully(raw.headers(st.id, listOf("x-after" to "tunnel")))
                    st.output.flush()
                }
                assertEquals(Http3ErrorCode.FRAME_UNEXPECTED, withTimeout(5.seconds) { peerSawClose(c) })
            }
        }

    /**
     * A WebSocket's peer sends its Close frame and, without a FIN, closes the connection right after (RFC 9220 section 3: the
     * frames are the CONNECT stream's DATA): the frame came before the loss, so the tunnel's reader gets it, however late it
     * reads, and then the connection's reason. The session does not wait for that reader to end.
     */
    @Test fun closeFrameRightBeforeConnectionCloseIsReadOnTheServer() =
        virtualTest {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s, connectOn)
                val raw = RawPeer(c)
                raw.openControl()
                val st = c.openBidi()
                val req =
                    listOf(
                        ":method" to "CONNECT",
                        ":protocol" to "websocket",
                        ":scheme" to "https",
                        ":authority" to "a",
                        ":path" to "/ws",
                    )
                st.output.writeFully(raw.headers(st.id, req))
                st.output.flush()
                val tunnel = server.acceptRequest().acceptConnect()
                q.inOneBatch(q.server.localAddress) { closeWithAFrame(raw, st) }
                readsTheCloseFrame(server, tunnel.input)
            }
        }

    @Test fun closeFrameRightBeforeConnectionCloseIsReadOnTheClient() =
        virtualTest {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val client = Http3Connection.client(c)
                val raw = RawPeer(s)
                raw.openControl(listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L))
                val answering =
                    async {
                        s.acceptBidi().also {
                            it.output.writeFully(raw.headers(it.id, listOf(":status" to "200")))
                            it.output.flush()
                        }
                    }
                val tunnel = client.connect(connectReq(), "websocket")
                val st = answering.await()
                q.inOneBatch(q.client.localAddress) { closeWithAFrame(raw, st) }
                readsTheCloseFrame(client, tunnel.input)
            }
        }

    /**
     * More than a body holds, no FIN, no reader, and the connection lost: the session still ends, once the grace of its
     * readers is over, and keeps no more for a reader that comes later than it held before; that much is read, then the cause.
     */
    @Test fun negative_anUnreadTunnelOfALostConnectionHoldsNothingBack() =
        virtualTest {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                val accepting = async { p.server.acceptRequest().acceptConnect() }
                val c = p.client.connect(connectReq(), "websocket")
                val tunnel = accepting.await()
                val sent = ByteArray(200_000) { it.toByte() }
                c.output.writeFully(sent)
                c.output.flush()
                awaitCondition("the pump waiting for its reader", 1.seconds) { (tunnel.input as BodyReadChannel).pumpWaitsForTest }
                p.client.close()
                p.server.session.job
                    .join()
                val got = ByteArray(sent.size)
                var n = 0
                val end = runCatching { while (n < got.size) n += tunnel.input.readAvailable(got, n, got.size - n) }.exceptionOrNull()
                assertTrue(n in BodyChannel.LIMIT..BodyChannel.LIMIT + CHUNK, "$n bytes held")
                assertContentEquals(sent.copyOf(n), got.copyOf(n))
                assertIs<Http3Exception>(end)
            }
        }

    /** RFC 6455 section 5.5.1: a Close frame with status 1000. */
    private val closeFrame = byteArrayOf(0x88.toByte(), 2, 0x03, 0xE8.toByte())

    private suspend fun closeWithAFrame(
        raw: RawPeer,
        st: QuicStream,
    ) {
        st.output.writeFully(raw.data(closeFrame))
        st.output.flush()
        raw.quic.close(Http3ErrorCode.NO_ERROR, "")
    }

    private suspend fun readsTheCloseFrame(
        c: Http3Connection,
        input: ByteReadChannel,
    ) {
        withTimeout(PROMPT) { c.session.job.join() } // nobody has read the tunnel yet
        assertNull(input.closedCause, "bytes wait to be read before the cause")
        val got = ByteArray(16)
        assertContentEquals(closeFrame, got.copyOf(input.readAvailable(got, 0, got.size)))
        assertFailsWith<Http3Exception> { input.readAvailable(got, 0, got.size) }
        assertTrue(input.closedCause != null && !input.isClosedForRead, "the tunnel reads as ended in order")
    }

    /** The client side of the same rule: HEADERS from the server after its 2xx closes the connection with H3_FRAME_UNEXPECTED. */
    @Test fun headersOnEstablishedTunnelIsFrameUnexpectedOnClient() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val client = Http3Connection.client(c)
                val raw = RawPeer(s)
                raw.openControl(listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L))
                launch {
                    val st = s.acceptBidi()
                    peerMayHaveClosed {
                        st.output.writeFully(raw.headers(st.id, listOf(":status" to "200")) + raw.data("hi".encodeToByteArray()))
                        st.output.flush()
                        st.output.writeFully(raw.headers(st.id, listOf("x-after" to "tunnel")))
                        st.output.flush()
                    }
                }
                val stream = client.connect(connectReq(), "websocket")
                runCatching { stream.input.readAllBytes() }
                assertEquals(Http3ErrorCode.FRAME_UNEXPECTED, withTimeout(5.seconds) { peerSawClose(s) })
            }
        }

    @Test fun rejectedConnectReportsStatus() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                launch {
                    val w = p.server.acceptRequest().respond(501)
                    runCatching { w.finish() }
                } // the client may cancel on the 501 before the server's FIN
                assertEquals(501, assertFailsWith<Http3Exception.ConnectRejected> { p.client.connect(connectReq(), "unknown") }.status)
            }
        }

    /**
     * The client abandons a rejected CONNECT (STOP_SENDING) as soon as it has the 501 HEADERS, which may be before the
     * server's respond() returned: the response went out, so respond() still hands back its writer, and only the writer
     * reports the stop. The hook lets the stop arrive between the HEADERS and respond()'s flush every time.
     */
    @Test fun rejectedConnectStoppedBeforeRespondReturns() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                p.server.session.afterResponseHeadersForTest = { st -> awaitOutputStopped(st) }
                val served =
                    async {
                        val w = p.server.acceptRequest().respond(501)
                        runCatching { w.finish() }.exceptionOrNull()
                    }
                assertEquals(501, assertFailsWith<Http3Exception.ConnectRejected> { p.client.connect(connectReq(), "unknown") }.status)
                val finishFailure = withTimeout(5.seconds) { served.await() }
                assertIs<Http3Exception>(finishFailure, "the writer reports the client's stop as an HTTP/3 error")
            }
        }

    /**
     * RFC 9114 section 4.1: "Clients MUST NOT discard complete responses as a result of having their request terminated
     * abruptly". A server answers a CONNECT with a complete 501 and stops the request stream, with H3_NO_ERROR or
     * abruptly with another code, before the client's flush after its HEADERS: connect still reports the 501.
     */
    @Test fun rejectedConnectWithStopBeforeTheClientsFlush() =
        h3Test {
            for (code in listOf(Http3ErrorCode.NO_ERROR, Http3ErrorCode.REQUEST_CANCELLED)) {
                QuicPair.open().useScoped { q ->
                    val (c, s) = q.connect()
                    val client = Http3Connection.client(c)
                    client.session.afterRequestHeadersForTest = { st -> awaitOutputStopped(st) }
                    val raw = RawPeer(s)
                    raw.openControl(listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L))
                    launch {
                        val st = withTimeout(5.seconds) { s.acceptBidi() }
                        st.output.writeFully(raw.headers(st.id, listOf(":status" to "501")))
                        peerMayHaveClosed { st.output.flushAndClose() }
                        st.stopSending(code)
                    }
                    val e =
                        assertFailsWith<Http3Exception.ConnectRejected>("STOP_SENDING ${Http3ErrorCode.name(code)}") {
                            client.connect(connectReq(), "unknown")
                        }
                    assertEquals(501, e.status)
                }
            }
        }

    /**
     * RFC 9110 section 9.3.6: a CONNECT request has no content, and what follows its header section is the tunnel; per
     * RFC 9114 section 4.1.2 its `content-length` then does not describe the DATA frames. A CONNECT (classic and
     * Extended) declaring `content-length: 0` delivers its tunnel bytes instead of failing with H3_MESSAGE_ERROR.
     */
    @Test fun connectContentLengthDoesNotLimitTheTunnel() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s, connectOn)
                val raw = RawPeer(c)
                raw.openControl()
                val classic = listOf(":method" to "CONNECT", ":authority" to "server.test:443", "content-length" to "0")
                val extended =
                    listOf(
                        ":method" to "CONNECT",
                        ":protocol" to "websocket",
                        ":scheme" to "https",
                        ":authority" to "a",
                        ":path" to "/ws",
                        "content-length" to "0",
                    )
                for (req in listOf(classic, extended)) {
                    val st = c.openBidi()
                    st.output.writeFully(raw.headers(st.id, req) + raw.data("hello".encodeToByteArray()))
                    st.output.flushAndClose()
                    val tunnel = server.acceptRequest().acceptConnect()
                    assertContentEquals("hello".encodeToByteArray(), withTimeout(5.seconds) { tunnel.input.readAllBytes() })
                }
            }
        }

    /** Answers a client's Extended CONNECT with [head] and "hello"; what connect() gave, or why it failed. */
    private suspend fun kotlinx.coroutines.CoroutineScope.answerConnect(head: List<Pair<String, String>>): Result<ByteArray> =
        QuicPair.open().useScoped { q ->
            val (c, s) = q.connect()
            val client = Http3Connection.client(c)
            val raw = RawPeer(s)
            raw.openControl(listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L))
            val connect = async { runCatching { client.connect(connectReq(), "echo").input.readAllBytes() } }
            val st = withTimeout(5.seconds) { s.acceptBidi() }
            runCatching {
                st.output.writeFully(raw.headers(st.id, head) + raw.data("hello".encodeToByteArray()))
                st.output.flushAndClose()
            }
            withTimeout(5.seconds) { connect.await() }
        }

    /**
     * RFC 9110 section 9.3.6: "A client MUST ignore any Content-Length or Transfer-Encoding header fields received in a
     * successful response to CONNECT", whatever the length says: also one that is no length, and several that differ.
     */
    @Test fun contentLengthOfASuccessfulConnectResponseIsIgnored() =
        h3Test {
            for (values in listOf(listOf("0"), listOf("abc"), listOf("3", "4"), listOf("+5"), listOf("99999999999999999999"))) {
                val got = answerConnect(listOf(":status" to "200") + values.map { "content-length" to it })
                assertContentEquals("hello".encodeToByteArray(), got.getOrThrow(), "$values")
            }
        }

    /** Only the 2xx: a refusal of the CONNECT is a response with content, and there the same fields are malformed. */
    @Test fun negative_aContentLengthThatIsNoLengthFailsARefusedConnect() =
        h3Test {
            for (values in listOf(listOf("abc"), listOf("3", "4"))) {
                val got = answerConnect(listOf(":status" to "404") + values.map { "content-length" to it })
                assertIs<Http3Exception.MessageError>(got.exceptionOrNull(), "$values")
            }
        }

    /** Still a violation where the Capsule Protocol runs on the stream (RFC 9297 section 3.2), whatever the value. */
    @Test fun negative_aContentLengthThatIsNoLengthFailsACapsuleTunnel() =
        h3Test {
            val got = answerConnect(listOf(":status" to "200", "capsule-protocol" to "?1", "content-length" to "abc"))
            assertIs<Http3Exception.MessageError>(got.exceptionOrNull())
        }

    /**
     * RFC 9114 section 4.4: "Once the CONNECT method has completed, only DATA frames are permitted to be sent on the
     * stream." Trailers are a HEADERS frame: finish() refuses them on a tunnel before anything is sent, and the tunnel
     * still ends with a FIN. Before, they went out and the client closed the connection with H3_FRAME_UNEXPECTED.
     */
    @Test fun negative_serverTrailersOnAnEstablishedTunnelAreRefused() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                val served =
                    async {
                        val w = p.server.acceptRequest().respond(200)
                        w.output.writeFully("tunnel".encodeToByteArray())
                        val refused = runCatching { w.finish(Http3Headers.of("x-after" to "tunnel")) }.exceptionOrNull()
                        w.finish()
                        refused
                    }
                val s = p.client.connect(connectReq(), "echo")
                assertIs<IllegalArgumentException>(withTimeout(5.seconds) { served.await() })
                assertEquals("tunnel", withTimeout(5.seconds) { s.input.readAllBytes() }.decodeToString())
                assertFalse(p.client.closed.isCompleted, "the client saw a frame other than DATA on the tunnel")
                s.output.flushAndClose()
            }
        }

    /**
     * The client side of the same rule: a CONNECT, classic or Extended, has no content, and once it completed only DATA
     * may follow, so a CONNECT with trailers is refused before a stream is opened. Before, the trailers went out and a
     * server that had already answered 2xx closed the connection with H3_FRAME_UNEXPECTED.
     */
    @Test fun negative_connectRequestWithTrailersIsRefused() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                val trailers: suspend () -> Http3Headers? = { Http3Headers.of("x-after" to "tunnel") }
                val classic =
                    http3Request("CONNECT", "server.test:443", null) {
                        body = ByteReadChannel("x".encodeToByteArray())
                        this.trailers = trailers
                    }
                val extended =
                    http3Request("CONNECT", "server.test", "/chat") {
                        protocol = "echo"
                        body = ByteReadChannel("x".encodeToByteArray())
                        this.trailers = trailers
                    }
                for (r in listOf(classic, extended)) {
                    assertFailsWith<IllegalArgumentException>(r.protocol ?: "classic") { withTimeout(5.seconds) { p.client.request(r) } }
                }
                assertFalse(p.client.closed.isCompleted)
            }
        }

    /**
     * RFC 8441 section 4 (RFC 9220 section 3): `:protocol` "contains a value from the 'Hypertext Transfer Protocol (HTTP)
     * Upgrade Token Registry'", a token (RFC 9110 sections 5.6.2, 16.7). An empty or non-token protocol is refused before
     * a stream is opened. Before, it went out and the server reset the stream with H3_MESSAGE_ERROR.
     */
    @Test fun negative_connectProtocolMustBeAToken() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                for (protocol in listOf("", "web socket", "a/b")) {
                    assertFailsWith<IllegalArgumentException>(
                        "'$protocol'",
                    ) { withTimeout(5.seconds) { p.client.connect(connectReq(), protocol) } }
                }
            }
        }
}

class H3DatagramTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun datagramsPerStream() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                p.client.peerSettings
                    .filterNotNull()
                    .first()
                launch {
                    repeat(2) {
                        val r = p.server.acceptRequest()
                        launch {
                            val s = r.acceptConnect()
                            s.datagrams.take(3).collect {
                                s.sendDatagram(r.path!!.encodeToByteArray() + it)
                            }
                        }
                    }
                }
                val a = p.client.connect(connectReq("/a"), "echo")
                val b = p.client.connect(connectReq("/b"), "echo")
                delay(100)
                val gotA =
                    async {
                        a.datagrams
                            .take(3)
                            .toList()
                            .map { it.decodeToString() }
                    }
                val gotB =
                    async {
                        b.datagrams
                            .take(3)
                            .toList()
                            .map { it.decodeToString() }
                    }
                repeat(3) {
                    assertEquals(DatagramSendResult.Sent, a.trySendDatagram("x$it".encodeToByteArray()))
                    assertEquals(DatagramSendResult.Sent, b.trySendDatagram("y$it".encodeToByteArray()))
                }
                assertEquals(listOf("/ax0", "/ax1", "/ax2"), withTimeout(5.seconds) { gotA.await() }.sorted())
                assertEquals(listOf("/by0", "/by1", "/by2"), withTimeout(5.seconds) { gotB.await() }.sorted())
            }
        }

    /**
     * RFC 9297 section 2.1: "If a datagram is received after the corresponding stream's receive side is closed, the
     * received datagrams MUST be silently dropped": the stream's datagram flow ends with its receive side.
     */
    @Test fun datagramsAfterReceiveSideClosedAreDropped() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s, connectOn)
                val raw = RawPeer(c)
                raw.openControl(listOf(SettingsId.H3_DATAGRAM to 1L))
                withTimeout(5.seconds) { server.peerSettings.filterNotNull().first() }
                val st = c.openBidi()
                val req = listOf(":method" to "CONNECT", ":protocol" to "echo", ":scheme" to "https", ":authority" to "a", ":path" to "/d")
                st.output.writeFully(raw.headers(st.id, req))
                st.output.flush()
                val tunnel = server.acceptRequest().acceptConnect()
                val got = kotlinx.coroutines.flow.MutableStateFlow(listOf<String>())
                val collector = launch { tunnel.datagrams.collect { d -> got.value = got.value + d.decodeToString() } }
                val quarter = VarInt.encode(st.id / 4)
                c.sendDatagram(quarter + "a".encodeToByteArray())
                withTimeout(5.seconds) { got.first { it == listOf("a") } }
                st.output.flushAndClose() // the receive side of the server's stream ends
                tunnel.input.readAllBytes()
                withTimeout(5.seconds) { collector.join() } // the flow ended with the receive side
                c.sendDatagram(quarter + "b".encodeToByteArray())
                // "b" was handled (dropped) once the datagram sent after it reached the session: they are read in order
                c.sendDatagram(quarter + "c".encodeToByteArray())
                awaitCondition("the datagrams after the receive side's end read") {
                    withContext(server.session.dispatcher) { server.session.datagrams.receivedCount } == 3
                }
                // dropped: not kept for a stream that may still open, and not queued for the flow, which a second
                // collector finds ended and empty (the first is gone, so what it got says nothing about "b")
                assertEquals(0, withContext(server.session.dispatcher) { server.session.datagrams.pendingCount })
                assertEquals(emptyList(), withTimeout(5.seconds) { tunnel.datagrams.toList() }.map { it.decodeToString() })
                assertEquals(listOf("a"), got.value)
                assertFalse(server.closed.isCompleted)
            }
        }

    /**
     * RFC 9297 section 2.1: "HTTP/3 Datagrams MUST NOT be sent unless the corresponding stream's send side is open": once
     * our output is closed or the stream reset, trySendDatagram answers Closed and sendDatagram throws.
     */
    @Test fun noDatagramsAfterSendSideClosed() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                p.client.peerSettings
                    .filterNotNull()
                    .first()
                val serverSide = async { p.server.acceptRequest().acceptConnect() }
                val s = p.client.connect(connectReq(), "echo")
                assertEquals(DatagramSendResult.Sent, s.trySendDatagram(byteArrayOf(1)))
                s.output.flushAndClose()
                assertEquals(DatagramSendResult.Closed, s.trySendDatagram(byteArrayOf(2)))
                assertFailsWith<IllegalStateException> { s.sendDatagram(byteArrayOf(3)) }
                val t = serverSide.await()
                assertEquals(DatagramSendResult.Sent, t.trySendDatagram(byteArrayOf(4)))
                t.reset(Http3ErrorCode.REQUEST_CANCELLED)
                assertEquals(DatagramSendResult.Closed, t.trySendDatagram(byteArrayOf(5)))
            }
        }

    /**
     * RFC 9297 section 2.1: a datagram for a stream "that has not yet been created" is dropped silently (or buffered); one
     * within the stream limit here (stream 200, the 51st of 100; stream 400, the 101st, lies beyond it, see below).
     */
    @Test fun unknownStreamDroppedSilently() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                RawPeer(c).openControl(listOf(SettingsId.H3_DATAGRAM to 1L))
                c.sendDatagram(VarInt.encode(50) + byteArrayOf(1, 2, 3))
                // the first was handled once the second reached the session: datagrams are read one after the other
                c.sendDatagram(VarInt.encode(50) + byteArrayOf(4))
                awaitCondition("both datagrams read") {
                    withContext(server.session.dispatcher) { server.session.datagrams.receivedCount } == 2
                }
                assertFalse(server.closed.isCompleted)
            }
        }

    /**
     * RFC 9297 section 2.1: a datagram whose stream "cannot be created due to client-initiated bidirectional stream limits
     * ... SHOULD be treated as an HTTP/3 connection error of type H3_ID_ERROR". The server granted 10 streams: stream 40 is
     * the eleventh.
     */
    @Test fun negative_datagramBeyondTheStreamLimitIsIdErrorOnTheServer() =
        h3Test {
            QuicPair.open(serverQuic = quicConfig { maxBidiStreams = 10 }).use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                RawPeer(c).openControl(listOf(SettingsId.H3_DATAGRAM to 1L))
                c.sendDatagram(VarInt.encode(10) + byteArrayOf(1))
                assertEquals(Http3ErrorCode.ID_ERROR, withTimeout(5.seconds) { peerSawClose(c) })
                assertEquals(Http3ErrorCode.ID_ERROR, assertIs<Http3Exception.Protocol>(server.closed.await()).h3Code)
            }
        }

    /** The client's mirror: the server allowed it 10 streams, so a datagram for stream 40 names no request it could make. */
    @Test fun negative_datagramBeyondTheStreamLimitIsIdErrorOnTheClient() =
        h3Test {
            QuicPair.open(serverQuic = quicConfig { maxBidiStreams = 10 }).use { q ->
                val (c, s) = q.connect()
                RawPeer(s).openControl(listOf(SettingsId.H3_DATAGRAM to 1L))
                val client = Http3Connection.client(c)
                withTimeout(5.seconds) { client.peerSettings.filterNotNull().first() }
                s.sendDatagram(VarInt.encode(10) + byteArrayOf(1))
                assertEquals(Http3ErrorCode.ID_ERROR, withTimeout(5.seconds) { peerSawClose(s) })
            }
        }

    /**
     * RFC 9297 section 2: "If an HTTP Datagram is received and it is associated with a request that has no known semantics
     * for HTTP Datagrams, the receiver MUST terminate the request. If HTTP/3 is in use, the request stream MUST be aborted
     * with H3_DATAGRAM_ERROR (0x33)." A GET whose request side is still open; the connection lives on.
     */
    @Test fun negative_datagramForAGetAbortsItsStreamOnTheServer() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s, connectOn)
                val raw = RawPeer(c)
                raw.openControl(listOf(SettingsId.H3_DATAGRAM to 1L))
                withTimeout(5.seconds) { server.peerSettings.filterNotNull().first() }
                val st = c.openBidi()
                st.output.writeFully(raw.headers(st.id, GET))
                st.output.flush() // no FIN: the request's direction stays open
                withTimeout(5.seconds) { server.acceptRequest() }
                c.sendDatagram(VarInt.encode(st.id / 4) + byteArrayOf(1))
                assertEquals(Http3ErrorCode.DATAGRAM_ERROR, resetCode(st))
                assertFalse(server.closed.isCompleted)
            }
        }

    /**
     * A peer whose max_datagram_frame_size leaves no room for the Quarter Stream ID (2: the QUIC payload maximum is 0) fits
     * no HTTP datagram, not even an empty one: the maximum reported is 0, not negative (TooLarge(-1) before). The end-to-end
     * case needs H3Session to accept such a peer's H3_DATAGRAM=1, which the QUIC branch's peerSupportsDatagrams brings.
     */
    @Test fun httpDatagramMaximumIsNeverNegative() {
        assertEquals(0, DatagramDemux.httpDatagramMax(quicMax = 0, prefix = 1))
        assertEquals(0, DatagramDemux.httpDatagramMax(quicMax = 1, prefix = 2))
        assertEquals(0, DatagramDemux.httpDatagramMax(quicMax = 1, prefix = 1))
        assertEquals(1197, DatagramDemux.httpDatagramMax(quicMax = 1200, prefix = 3))
    }

    /**
     * Extended CONNECT protocols without datagram semantics are no exception to section 2's MUST (review 2026-10-28 h3.md
     * H3R-4): RFC 9220's `websocket` and a classic CONNECT tunnel (RFC 9110 section 9.3.6) define none, so a datagram for
     * such a stream aborts it with H3_DATAGRAM_ERROR, as for a GET. Other protocols (WebTransport, an application's own)
     * keep their datagrams ([datagramsPerStream]).
     */
    @Test fun negative_datagramForAWebSocketStreamAbortsItOnTheServer() =
        h3Test {
            for (protocol in listOf("websocket", null)) {
                QuicPair.open().useScoped { q ->
                    val (c, s) = q.connect()
                    val server = Http3Connection.server(s, connectOn)
                    val raw = RawPeer(c)
                    raw.openControl(listOf(SettingsId.H3_DATAGRAM to 1L))
                    withTimeout(5.seconds) { server.peerSettings.filterNotNull().first() }
                    val st = c.openBidi()
                    val fields =
                        if (protocol == null) {
                            listOf(":method" to "CONNECT", ":authority" to "server.test:443")
                        } else {
                            listOf(
                                ":method" to "CONNECT",
                                ":protocol" to protocol,
                                ":scheme" to "https",
                                ":authority" to "server.test",
                                ":path" to "/",
                            )
                        }
                    st.output.writeFully(raw.headers(st.id, fields))
                    st.output.flush()
                    withTimeout(5.seconds) { server.acceptRequest() }
                    c.sendDatagram(VarInt.encode(st.id / 4) + byteArrayOf(1))
                    assertEquals(Http3ErrorCode.DATAGRAM_ERROR, resetCode(st), "CONNECT ${protocol ?: "(classic)"}")
                    assertFalse(server.closed.isCompleted)
                }
            }
        }

    /** The client side: a datagram for its WebSocket stream aborts it, and it sends none on it (no datagram semantics). */
    @Test fun negative_datagramForAWebSocketStreamAbortsItOnTheClient() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val raw = RawPeer(s)
                raw.openControl(listOf(SettingsId.H3_DATAGRAM to 1L, SettingsId.ENABLE_CONNECT_PROTOCOL to 1L))
                val client = Http3Connection.client(c)
                withTimeout(5.seconds) { client.peerSettings.filterNotNull().first() }
                val ws = async { client.connect(connectReq(), "websocket") }
                val st = withTimeout(5.seconds) { s.acceptBidi() }
                st.output.writeFully(raw.headers(st.id, listOf(":status" to "200")))
                st.output.flush()
                val stream = withTimeout(5.seconds) { ws.await() }
                assertEquals(DatagramSendResult.Closed, stream.trySendDatagram(byteArrayOf(1)), "a datagram was sent on a WebSocket stream")
                s.sendDatagram(VarInt.encode(st.id / 4) + byteArrayOf(1))
                assertEquals(Http3ErrorCode.DATAGRAM_ERROR, resetCode(st))
                assertFalse(client.closed.isCompleted)
            }
        }

    /**
     * Section 2.1 takes precedence once the request's direction is over: "If a datagram is received after the
     * corresponding stream's receive side is closed, the received datagrams MUST be silently dropped". The GET is answered.
     */
    @Test fun datagramForAWholeGetIsDropped() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s, connectOn)
                val raw = RawPeer(c)
                raw.openControl(listOf(SettingsId.H3_DATAGRAM to 1L))
                withTimeout(5.seconds) { server.peerSettings.filterNotNull().first() }
                val st = c.openBidi()
                st.output.writeFully(raw.headers(st.id, GET))
                st.output.flushAndClose()
                val req = withTimeout(5.seconds) { server.acceptRequest() }
                withTimeout(5.seconds) { req.body.readAllBytes() } // the request's direction ended
                val seen = withContext(server.session.dispatcher) { server.session.datagrams.receivedCount }
                c.sendDatagram(VarInt.encode(st.id / 4) + byteArrayOf(1))
                withTimeout(5.seconds) {
                    while (withContext(server.session.dispatcher) { server.session.datagrams.receivedCount } == seen) delay(5)
                }
                req.respond(204).output.flushAndClose()
                val answer = withTimeout(5.seconds) { st.input.readAllBytes() }
                assertTrue(answer.isNotEmpty(), "the response arrived, the stream was not reset")
                assertFalse(server.closed.isCompleted)
            }
        }

    /**
     * A request that came whole (every byte and the FIN received, RFC 9000 "Data Recvd") is not aborted for a datagram while
     * its body still waits to be read (review 2026-10-28 h3.md H3R-6): its receive side is over, so section 2.1 drops the
     * datagram, as for a request read to its end. Here a POST body larger than the body holds for a reader, which no handler reads.
     */
    @Test fun datagramForAWholeUnreadPostIsDropped() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s, connectOn)
                val raw = RawPeer(c)
                raw.openControl(listOf(SettingsId.H3_DATAGRAM to 1L))
                withTimeout(5.seconds) { server.peerSettings.filterNotNull().first() }
                val st = c.openBidi()
                val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "server.test", ":path" to "/")
                st.output.writeFully(raw.headers(st.id, post) + raw.data(ByteArray(448 * 1024)))
                st.output.flushAndClose()
                val req = withTimeout(5.seconds) { server.acceptRequest() }
                awaitCondition("all of the POST arriving at the server") {
                    withContext(server.session.dispatcher) {
                        server.session.activeServerRequests[st.id]
                            ?.stream
                            ?.receivedAll
                    } == true
                }
                assertFalse(
                    withContext(server.session.dispatcher) {
                        server.session.activeServerRequests[st.id]!!
                            .stream.input.isClosedForRead
                    },
                    "the body was read to its end: the case this test is about did not arise",
                )
                val seen = withContext(server.session.dispatcher) { server.session.datagrams.receivedCount }
                c.sendDatagram(VarInt.encode(st.id / 4) + byteArrayOf(1))
                awaitCondition("the server receiving the datagram") {
                    withContext(server.session.dispatcher) { server.session.datagrams.receivedCount } != seen
                }
                req.respond(204).output.flushAndClose()
                val answer = withTimeout(5.seconds) { st.input.readAllBytes() }
                assertTrue(answer.isNotEmpty(), "the response arrived, the stream was not reset")
                assertFalse(server.closed.isCompleted)
            }
        }

    /**
     * A POST on a hand-driven client whose direction [end]s short of its FIN while the handler still has to answer; then a
     * datagram for its stream arrives. "If a datagram is received after the corresponding stream's receive side is closed,
     * the received datagrams MUST be silently dropped" (RFC 9297 section 2.1): the response goes out whole.
     */
    private fun datagramAfterTheRequestsEnd(end: suspend (st: QuicStream, req: ServerRequestImpl) -> Unit) =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s, connectOn)
                val raw = RawPeer(c)
                raw.openControl(listOf(SettingsId.H3_DATAGRAM to 1L))
                withTimeout(5.seconds) { server.peerSettings.filterNotNull().first() }
                val st = c.openBidi()
                val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "server.test", ":path" to "/")
                st.output.writeFully(raw.headers(st.id, post) + raw.data(ByteArray(100)))
                st.output.flush()
                val req = withTimeout(5.seconds) { server.acceptRequest() } as ServerRequestImpl
                end(st, req)
                val seen = withContext(server.session.dispatcher) { server.session.datagrams.receivedCount }
                c.sendDatagram(VarInt.encode(st.id / 4) + byteArrayOf(1))
                awaitCondition("the server receiving the datagram") {
                    withContext(server.session.dispatcher) { server.session.datagrams.receivedCount } != seen
                }
                val body = ByteArray(1000) { it.toByte() }
                val w = req.respond(200)
                w.output.writeFully(body)
                w.finish()
                val answer = withTimeout(5.seconds) { st.input.readAllBytes() }
                assertContentEquals(body, answer.copyOfRange(answer.size - body.size, answer.size))
                assertFalse(server.closed.isCompleted)
            }
        }

    @Test fun negative_datagramAfterTheClientsResetOfItsHalfIsDropped() =
        datagramAfterTheRequestsEnd { st, req ->
            st.reset(Http3ErrorCode.NO_ERROR) // the client needs no more of its request sent, and still wants the answer
            withTimeout(5.seconds) { req.stream.receiveAborted!!.await() }
        }

    @Test fun negative_datagramAfterTheServerStoppedReadingTheRequestIsDropped() =
        datagramAfterTheRequestsEnd { _, req ->
            req.body.cancel(null)
            awaitCondition("the request's direction stopped") { req.stream.input.closedCause != null }
        }

    /** The client's mirror: a datagram on a GET's stream before its response ends aborts the request with H3_DATAGRAM_ERROR. */
    @Test fun negative_datagramForAGetAbortsItsStreamOnTheClient() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val raw = RawPeer(s)
                raw.openControl(listOf(SettingsId.H3_DATAGRAM to 1L))
                val client = Http3Connection.client(c)
                withTimeout(5.seconds) { client.peerSettings.filterNotNull().first() }
                val response = async { runCatching { client.request(get()) } }
                val st = withTimeout(5.seconds) { s.acceptBidi() }
                withTimeout(5.seconds) { st.input.readAllBytes() }
                s.sendDatagram(VarInt.encode(st.id / 4) + byteArrayOf(1))
                // the request side is over (FIN sent), so what the server sees of the abort is its STOP_SENDING; the probe
                // writes reserved (GREASE) frames, which a request stream must ignore (RFC 9114 section 7.2.8)
                val stopped =
                    assertFailsWith<Throwable> {
                        withTimeout(5.seconds) {
                            while (true) {
                                st.output.writeFully(raw.frame(0x21, ByteArray(0)))
                                st.output.flush()
                                delay(5)
                            }
                        }
                    }
                val stop = generateSequence(stopped) { it.cause }.filterIsInstance<QuicException.StreamError.Stopped>().firstOrNull()
                assertEquals(Http3ErrorCode.DATAGRAM_ERROR, stop?.code, "STOP_SENDING H3_DATAGRAM_ERROR, got $stopped")
                assertTrue(withTimeout(5.seconds) { response.await() }.isFailure, "the request failed")
                assertFalse(client.closed.isCompleted)
            }
        }

    @Test fun truncatedQuarterIdIsDatagramError() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                Http3Connection.server(s)
                RawPeer(c).openControl(listOf(SettingsId.H3_DATAGRAM to 1L))
                c.sendDatagram(byteArrayOf(0x40)) // a 2-byte varint cut after its first byte
                assertEquals(Http3ErrorCode.DATAGRAM_ERROR, peerSawClose(c))
            }
        }

    /**
     * H3_DATAGRAM=1 from a peer without QUIC datagram support is no connection error: RFC 9297 section 2.1.1 makes only a
     * value other than 0 or 1 an H3_SETTINGS_ERROR. HTTP/3 Datagrams are QUIC DATAGRAM frames, which RFC 9221 section 3
     * forbids sending to that peer, so none is: sending is unsupported (before 0.3.0 the connection closed).
     */
    @Test fun negative_h3DatagramWithoutTransportIsNoErrorAndNothingIsSent() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect(clientQuic = quicConfig { datagrams { maxFrameSize = null } })
                val h = Http3Connection.server(s)
                RawPeer(c).openControl(listOf(SettingsId.H3_DATAGRAM to 1L))
                val seen = withTimeoutOrNull(10.seconds) { h.peerSettings.filterNotNull().first() }
                assertEquals(true, seen?.h3Datagram, "the server took the client's SETTINGS (closed: ${c.closed.isCompleted})")
                assertEquals(false, c.closed.isCompleted)
                val r = withContext(h.session.dispatcher) { h.session.datagrams.unsupported() }
                assertEquals(DatagramUnsupportedReason.PeerDoesNotSupport, r?.reason)
            }
        }

    /**
     * A transport limit of 2 leaves the QUIC layer room for an empty DATAGRAM frame only (maxDatagramSize 0), but the peer
     * did advertise max_datagram_frame_size: its H3_DATAGRAM=1 is no SETTINGS_ERROR (RFC 9221 section 3).
     */
    @Test fun h3DatagramWithATinyTransportLimitIsNoSettingsError() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect(clientQuic = quicConfig { datagrams { maxFrameSize = 2 } })
                val h = Http3Connection.server(s)
                RawPeer(c).openControl(listOf(SettingsId.H3_DATAGRAM to 1L))
                val seen = withTimeoutOrNull(10.seconds) { h.peerSettings.filterNotNull().first() }
                assertEquals(true, seen?.h3Datagram, "the server took the client's SETTINGS (closed: ${c.closed.isCompleted})")
                assertEquals(false, c.closed.isCompleted)
            }
        }

    /**
     * A transport limit of 1 is DATAGRAM support (RFC 9221 section 3) that no frame fits: the SETTINGS are taken, the session
     * works, and an HTTP/3 datagram is too large rather than unsupported.
     */
    @Test fun h3DatagramOverAOneByteTransportLimitIsTooLarge() =
        h3Test {
            H3Pair.open(serverSettings = connectOn, serverQuic = quicConfig { datagrams { maxFrameSize = 1 } }).useScoped { p ->
                val ps =
                    p.client.peerSettings
                        .filterNotNull()
                        .first()
                assertEquals(true, ps.h3Datagram, "the client took the server's H3_DATAGRAM=1")
                launch { p.server.acceptRequest().acceptConnect() }
                val s = p.client.connect(connectReq(), "echo")
                assertIs<DatagramSendResult.TooLarge>(s.trySendDatagram(byteArrayOf(1)))
            }
        }

    @Test fun unsupportedUntilBothSettings() =
        h3Test {
            H3Pair
                .open(
                    serverSettings =
                        http3Settings {
                            enableConnectProtocol = true
                            h3Datagram = false
                        },
                ).useScoped { p ->
                    launch { p.server.acceptRequest().acceptConnect() }
                    val s = p.client.connect(connectReq(), "echo")
                    assertEquals(
                        DatagramSendResult.Unsupported(DatagramUnsupportedReason.PeerDoesNotSupport),
                        s.trySendDatagram(byteArrayOf(1)),
                    )
                }
        }

    @Test fun h3DatagramSettingAlwaysSent() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                Http3Connection.server(s, http3Settings { h3Datagram = false })
                val control =
                    withTimeout(5.seconds) {
                        while (true) {
                            val st = c.acceptStream()
                            if (st.readVarInt() ==
                                StreamType.CONTROL
                            ) {
                                return@withTimeout st
                            }
                        }
                        @Suppress("UNREACHABLE_CODE")
                        null!!
                    }
                val (t, payload) = control.readControlFrame()
                assertEquals(FrameType.SETTINGS, t)
                assertEquals(0L, SettingsCodec.decode(payload)[SettingsId.H3_DATAGRAM])
            }
        }
}
