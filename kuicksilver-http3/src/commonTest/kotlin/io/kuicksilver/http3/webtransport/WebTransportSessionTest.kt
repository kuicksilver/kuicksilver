// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.http3.webtransport

import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.H3Fixtures
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.WebTransportException
import io.kuicksilver.http3.WebTransportSession
import io.kuicksilver.http3.acceptWebTransport
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.SettingsId
import io.kuicksilver.http3.frame.StreamType
import io.kuicksilver.http3.frame.VarInt
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.qpack.DecodeResult
import io.kuicksilver.http3.qpack.QpackDecoder
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.runtime.H3Session
import io.kuicksilver.http3.runtime.PROMPT
import io.kuicksilver.http3.runtime.RawPeer
import io.kuicksilver.http3.runtime.acceptBidi
import io.kuicksilver.http3.runtime.awaitOutputStopped
import io.kuicksilver.http3.runtime.close
import io.kuicksilver.http3.runtime.h3Test
import io.kuicksilver.http3.runtime.peerMayHaveClosed
import io.kuicksilver.http3.runtime.peerStopped
import io.kuicksilver.http3.runtime.readControlFrame
import io.kuicksilver.http3.useScoped
import io.kuicksilver.http3.webTransport
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QlogSink
import io.kuicksilver.quic.QlogTrace
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.testkit.virtualTest
import io.kuicksilver.tls.TlsRole
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.readByteArray
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

internal fun wtReq(
    path: String = "/wt",
    vararg fields: Pair<String, String>,
) = http3Request("CONNECT", "server.test", path) { headers = Http3Headers(fields.toList()) }

/** The fields of the next HEADERS frame on [st] (the peer's encoder uses the static table only). */
internal suspend fun readHeaders(st: QuicStream): Map<String, String> {
    val (t, payload) = withTimeout(5.seconds) { st.readControlFrame() }
    assertEquals(FrameType.HEADERS, t)
    val d = QpackDecoder(0, 0, 65_536).decode(st.id, payload)
    return (d as DecodeResult.Decoded).fields.toMap()
}

/** A WebTransport CONNECT from a raw client on a new stream. */
internal fun RawPeer.wtConnect(
    st: QuicStream,
    token: String = WtTokens.H3,
    vararg extra: Pair<String, String>,
): ByteArray =
    headers(
        st.id,
        listOf(":method" to "CONNECT", ":protocol" to token, ":scheme" to "https", ":authority" to "server.test", ":path" to "/wt") +
            extra,
    )

private val connectOnly = http3Settings { enableConnectProtocol = true }

/** The frame types the client's qlog shows it sent. */
internal class SentFrameTypes : QlogSink {
    /** Written on the endpoint loop only, read by the test. */
    @kotlin.concurrent.Volatile var types: Set<String> = emptySet()

    override fun open(
        odcidHex: String,
        role: TlsRole,
    ): QlogTrace? =
        if (role != TlsRole.Client) {
            null
        } else {
            object : QlogTrace {
                override fun write(record: String) {
                    if ("packet_sent" !in record) return
                    types = types + Regex("\"frame_type\":\"([a-z_]+)\"").findAll(record).map { it.groupValues[1] }
                }

                override fun close() {}
            }
        }
}

/** The server stopped our side of [st] with H3_MESSAGE_ERROR (a malformed request, RFC 9114 section 4.1.2): writes fail with it. */
private suspend fun assertMessageErrorStop(st: QuicStream) =
    peerStopped(Http3ErrorCode.MESSAGE_ERROR) {
        withTimeout(5.seconds) {
            while (true) {
                st.output.writeFully(ByteArray(1024))
                st.output.flush()
            }
        }
    }

class WebTransportSessionTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * WebTransport streams in the qlog trace: the bidirectional stream's `WT_STREAM` signal as an unknown frame of type 0x41
     * and the unidirectional stream's type 0x54 as an unknown stream type, each with its Session ID, as sent and as read.
     */
    @Test fun webTransportStreamsAreInTheQlogTrace() =
        h3Test {
            val sink =
                io.kuicksilver.http3.runtime
                    .MemoryQlogSink()
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn, serverQlog = sink, clientQlog = sink).useScoped { p ->
                val (client, server) = sessions(p)
                val bidi = client.openBidi()
                bidi.output.writeFully("b".encodeToByteArray())
                bidi.output.flush()
                val uni = client.openUni()
                uni.output.writeFully("u".encodeToByteArray())
                uni.output.flush()
                withTimeout(5.seconds) { server.acceptBidi() }
                withTimeout(5.seconds) { server.acceptUni() }
                val sid = client.sessionId

                fun has(
                    role: TlsRole,
                    vararg parts: String,
                ) = sink.trace(role).records.any { r -> parts.all { it in r } }
                io.kuicksilver.http3.runtime.awaitCondition("both streams logged at both ends") {
                    has(TlsRole.Client, "http:frame_created", "\"frame_type_value\":65,\"session_id\":$sid") &&
                        has(TlsRole.Server, "http:frame_parsed", "\"frame_type_value\":65,\"session_id\":$sid") &&
                        has(TlsRole.Client, "\"owner\":\"local\"", "\"stream_type_value\":84,\"session_id\":$sid") &&
                        has(TlsRole.Server, "\"owner\":\"remote\"", "\"stream_type_value\":84,\"session_id\":$sid")
                }
                for (t in sink.traces) {
                    io.kuicksilver.http3.runtime.QlogSchema
                        .check(t.records)
                }
            }
        }

    /**
     * draft-ietf-quic-qlog-h3-events-14 section 6: every capsule sent or read on the CONNECT stream is `http:capsule_created`
     * / `http:capsule_parsed`, by its type (WT_CLOSE_SESSION is 0x2843, an "unknown" capsule there) and lengths, never its
     * value (the close reason stays out of the trace). The client's close shows at both ends.
     */
    @Test fun capsulesAreInTheQlogTrace() =
        h3Test {
            val sink =
                io.kuicksilver.http3.runtime
                    .MemoryQlogSink()
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn, serverQlog = sink, clientQlog = sink).useScoped { p ->
                val (client, server) = sessions(p)
                client.close(7, "a secret reason")
                withTimeout(5.seconds) { server.closed.await() }

                fun has(
                    role: TlsRole,
                    vararg parts: String,
                ) = sink.trace(role).records.any { r -> parts.all { it in r } }
                io.kuicksilver.http3.runtime.awaitCondition("the close capsule logged at both ends") {
                    has(TlsRole.Client, "http:capsule_created", "\"capsule_type_value\":${WtCloseCapsule.TYPE}") &&
                        has(TlsRole.Server, "http:capsule_parsed", "\"capsule_type_value\":${WtCloseCapsule.TYPE}")
                }
                assertTrue(sink.traces.none { t -> t.records.any { "a secret reason" in it } }, "the reason stays out of the trace")
                for (t in sink.traces) {
                    io.kuicksilver.http3.runtime.QlogSchema
                        .check(t.records)
                }
            }
        }

    @Test fun establishDraft16() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch {
                    val r = p.server.acceptRequest()
                    assertTrue(r.isWebTransport)
                    assertEquals(WtTokens.H3, r.protocol)
                    serverSide.complete(r.acceptWebTransport())
                }
                val session = p.client.webTransport(wtReq(fields = arrayOf("origin" to "https://app.test")))
                assertEquals(0L, session.sessionId)
                assertNull(session.protocol)
                val s = withTimeout(5.seconds) { serverSide.await() }
                assertEquals(0L, s.sessionId)
                assertEquals("https://app.test", s.headers["origin"])
            }
        }

    /** Browsers send draft-02's token and field; the server answers 200 with the field Chrome checks. */
    @Test fun establishLegacyTokenAccepted() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val server = Http3Connection.server(s, wtOn)
                val raw = RawPeer(c)
                raw.openControl(listOf(SettingsId.H3_DATAGRAM to 1L, SettingsId.ENABLE_WEBTRANSPORT_DRAFT02 to 1L))
                launch {
                    val r = server.acceptRequest()
                    assertTrue(r.isWebTransport)
                    r.acceptWebTransport()
                }
                val st = c.openBidi()
                st.output.writeFully(raw.wtConnect(st, WtTokens.LEGACY, WtTokens.DRAFT02_REQUEST_FIELD to "1"))
                st.output.flush()
                val h = readHeaders(st)
                assertEquals("200", h[":status"])
                assertEquals(WtTokens.DRAFT02_RESPONSE_VALUE, h[WtTokens.DRAFT02_RESPONSE_FIELD])
            }
        }

    /**
     * Compatibility shim 2 answers a draft-02 session only: a client of draft-16 and draft-02 whose `webtransport-h3`
     * CONNECT carries the draft-02 request field runs draft-16 and gets no draft-02 marker in its 200.
     */
    @Test fun negative_draft02ResponseFieldOnlyForADraft02Session() =
        h3Test {
            for ((token, value) in listOf(WtTokens.H3 to "1")) {
                QuicPair.open(H3Fixtures.quic).useScoped { q ->
                    val (c, s) = q.connect(H3Fixtures.quic)
                    val server = Http3Connection.server(s, wtOn)
                    val raw = RawPeer(c)
                    raw.openControl(wtClientSettings)
                    val accepted = async { server.acceptRequest().acceptWebTransport() }
                    val st = c.openBidi()
                    st.output.writeFully(raw.wtConnect(st, token, WtTokens.DRAFT02_REQUEST_FIELD to value))
                    st.output.flush()
                    val h = readHeaders(st)
                    assertEquals("200", h[":status"], "$token $value")
                    assertEquals(WtVersion.Draft16, (withTimeout(5.seconds) { accepted.await() } as WtSessionImpl).version)
                    assertNull(h[WtTokens.DRAFT02_RESPONSE_FIELD], "$token $value")
                }
            }
        }

    @Test fun clientUsesLegacyTokenForDraft02Server() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val raw = RawPeer(s)
                raw.openControl(
                    listOf(
                        SettingsId.ENABLE_CONNECT_PROTOCOL to 1L,
                        SettingsId.H3_DATAGRAM to 1L,
                        SettingsId.ENABLE_WEBTRANSPORT_DRAFT02 to 1L,
                    ),
                )
                val client = Http3Connection.client(c, wtOn)
                val session = async { client.webTransport(wtReq()) }
                val st = withTimeout(5.seconds) { s.acceptBidi() }
                val h = readHeaders(st)
                assertEquals(WtTokens.LEGACY, h[":protocol"])
                assertEquals("1", h[WtTokens.DRAFT02_REQUEST_FIELD])
                st.output.writeFully(raw.headers(st.id, listOf(":status" to "200")))
                st.output.flush()
                assertEquals(st.id, withTimeout(5.seconds) { session.await() }.sessionId)
            }
        }

    /** Section 5.1: without flow control a connection has one session; a second CONNECT is refused before the application. */
    @Test fun negative_secondSessionRejected() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val server = Http3Connection.server(s, wtOn)
                val raw = RawPeer(c)
                raw.openControl(wtClientSettings)
                val accepted = CompletableDeferred<WebTransportSession>()
                launch { accepted.complete(server.acceptRequest().acceptWebTransport()) }
                val first = c.openBidi()
                first.output.writeFully(raw.wtConnect(first))
                first.output.flush()
                assertEquals("200", readHeaders(first)[":status"])
                withTimeout(5.seconds) { accepted.await() }
                val second = c.openBidi()
                peerMayHaveClosed {
                    second.output.writeFully(raw.wtConnect(second))
                    second.output.flush()
                }
                assertEquals(Http3ErrorCode.REQUEST_REJECTED, resetCode(second))
                // the first lives on: its streams still reach it
                raw.uni(StreamType.WT_UNI, VarInt.encode(first.id) + "still".encodeToByteArray(), fin = true)
                val st = withTimeout(5.seconds) { accepted.await().acceptUni() }
                assertEquals("still", st.input.readAllBytes().decodeToString())
                assertFalse(server.closed.isCompleted)
            }
        }

    /** Section 5.1: without the server's flow control a client keeps to one session per connection. */
    @Test fun negative_clientRefusesSecondSessionWithoutFlowControl() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtLimits(0, 0, 0)).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                val first = p.client.webTransport(wtReq())
                assertFailsWith<WebTransportException.ConnectionFull> { p.client.webTransport(wtReq()) }
                // the first lives on: a stream the client opens for it reaches the server's session
                val uni = p.client.quic.openUni()
                uni.output.writeFully(VarInt.encode(StreamType.WT_UNI) + VarInt.encode(first.sessionId) + "alive".encodeToByteArray())
                uni.output.flushAndClose()
                val st = withTimeout(5.seconds) { serverSide.await().acceptUni() }
                assertEquals("alive", st.input.readAllBytes().decodeToString())
            }
        }

    /** A session whose CONNECT stream ended frees the connection's slot, and its late streams are rejected. */
    @Test fun endedSessionFreesTheSlot() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val server = Http3Connection.server(s, wtOn)
                val raw = RawPeer(c)
                raw.openControl(wtClientSettings)
                launch {
                    repeat(2) {
                        val session = server.acceptRequest().acceptWebTransport() as WtSessionImpl
                        if (it == 0) session.capsules.close() // the server's side of the first session ends
                    }
                }
                val first = c.openBidi()
                first.output.writeFully(raw.wtConnect(first))
                first.output.flush()
                assertEquals("200", readHeaders(first)[":status"])
                first.output.flushAndClose()
                first.input.readAllBytes() // the server's FIN: both sides ended
                val second = c.openBidi()
                second.output.writeFully(raw.wtConnect(second))
                second.output.flush()
                assertEquals("200", readHeaders(second)[":status"])
                val late = c.wtBidi(first.id, fin = false)
                assertEquals(Http3ErrorCode.WT_BUFFERED_STREAM_REJECTED, resetCode(late))
            }
        }

    /**
     * The exchange's end can reach the session before its capsule reader read the peer's FIN (both are dispatched from the
     * same stream): the session then waits for the reader's verdict, a clean close with code 0 (section 6), and does not
     * reset the CONNECT stream, whose RESET_STREAM could overtake the FIN it already sent (RFC 9000 section 3.1).
     */
    @Test fun exchangeEndBeforeTheReaderSawFinIsACleanClose() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val server = Http3Connection.server(s, wtOn)
                val raw = RawPeer(c)
                raw.openControl(wtClientSettings)
                val accepted = CompletableDeferred<WtSessionImpl>()
                launch { accepted.complete(server.acceptRequest().acceptWebTransport() as WtSessionImpl) }
                val first = c.openBidi()
                first.output.writeFully(raw.wtConnect(first))
                first.output.flush()
                assertEquals("200", readHeaders(first)[":status"])
                val session = withTimeout(5.seconds) { accepted.await() }
                session.capsules.close() // the server's side ends
                withContext(server.session.dispatcher) { session.ended() } // ahead of the reader, as the race had it
                first.output.flushAndClose() // the client's FIN, no WT_CLOSE_SESSION
                val seen = withTimeout(5.seconds) { session.closed.await() }
                assertEquals(0L, seen.code)
                assertNull(seen.cause)
                assertEquals(0, withTimeout(5.seconds) { first.input.readAllBytes() }.size) // the server's FIN, not a reset
            }
        }

    @Test fun protocolNegotiated() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                launch {
                    val r = p.server.acceptRequest()
                    assertEquals(listOf("chat-v1", "chat-v2"), r.availableProtocols)
                    assertEquals("chat-v2", r.acceptWebTransport(protocol = "chat-v2").protocol)
                }
                assertEquals("chat-v2", p.client.webTransport(wtReq(), listOf("chat-v1", "chat-v2")).protocol)
            }
        }

    @Test fun serverRefusesProtocolNotOffered() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val refused = CompletableDeferred<Throwable>()
                launch {
                    val r = p.server.acceptRequest()
                    refused.complete(assertFailsWith<IllegalArgumentException> { r.acceptWebTransport(protocol = "other") })
                    runCatching { r.respond(400).finish() } // the client may cancel on the 400 before our FIN
                }
                assertEquals(400, assertFailsWith<Http3Exception.ConnectRejected> { p.client.webTransport(wtReq(), listOf("chat")) }.status)
                withTimeout(5.seconds) { refused.await() }
            }
        }

    /** Section 3.3: a `WT-Protocol` the client did not offer closes the session with WT_ALPN_ERROR. */
    @Test fun negative_wtProtocolOutsideOfferIsAlpnError() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val raw = RawPeer(s)
                raw.openControl(listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L) + wtClientSettings)
                val client = Http3Connection.client(c, wtOn)
                launch {
                    val st = withTimeout(5.seconds) { s.acceptBidi() }
                    assertEquals("\"chat\"", readHeaders(st)["wt-available-protocols"])
                    // the client aborts the stream on these HEADERS at once, reset and STOP_SENDING both WT_ALPN_ERROR, and on
                    // a slow host the stop lands before this flush returns (the write itself sends; the channel auto-flushes):
                    // that order is the one tested, and only that stop is tolerated
                    peerStopped(Http3ErrorCode.WT_ALPN_ERROR) {
                        st.output.writeFully(raw.headers(st.id, listOf(":status" to "200", "wt-protocol" to "\"other\"")))
                        awaitOutputStopped(st)
                        st.output.flush()
                    }
                    assertEquals(Http3ErrorCode.WT_ALPN_ERROR, resetCode(st))
                }
                val e = assertFailsWith<WebTransportException.Alpn> { client.webTransport(wtReq(), listOf("chat")) }
                assertEquals("other", e.selected)
            }
        }

    /** The client sends no CONNECT before the server's SETTINGS: it must know which draft the server speaks. */
    @Test fun wtBeforeServerSettingsWaits() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val client = Http3Connection.client(c, wtOn)
                val waiting = CompletableDeferred<Unit>()
                client.session.wtTimer = {
                    waiting.complete(Unit)
                    awaitCancellation()
                }
                val raw = RawPeer(s)
                val session = async { client.webTransport(wtReq()) }
                withTimeout(5.seconds) { waiting.await() } // the client waits for SETTINGS ...
                assertTrue(withContext(client.session.dispatcher) { client.session.clientStreams.isEmpty() }) // ... with no CONNECT out
                raw.openControl(listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L) + wtClientSettings)
                val st = withTimeout(5.seconds) { s.acceptBidi() }
                assertEquals(WtTokens.H3, readHeaders(st)[":protocol"])
                st.output.writeFully(raw.headers(st.id, listOf(":status" to "200")))
                st.output.flush()
                withTimeout(5.seconds) { session.await() }
            }
        }

    @Test fun negative_wtWithoutServerSupportFails() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = connectOnly).useScoped { p ->
                assertFailsWith<Http3Exception.Settings> { p.client.webTransport(wtReq()) }
            }
        }

    @Test fun clientWithoutWebTransportSettingFails() =
        h3Test {
            H3Pair.open(clientSettings = connectOnly, serverSettings = wtOn).useScoped { p ->
                assertFailsWith<IllegalStateException> { p.client.webTransport(wtReq()) }
            }
        }

    /** Sections 3.1, 7.1: the server waits for the client's SETTINGS, and not forever; without them the request is malformed. */
    @Test fun negative_acceptWithoutClientSettingsFails() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val server = Http3Connection.server(s, wtOn)
                val asked = CompletableDeferred<Duration>()
                server.session.wtTimer = { asked.complete(it) } // the deadline passes at once
                val raw = RawPeer(c)
                val st = c.openBidi()
                st.output.writeFully(raw.wtConnect(st))
                st.output.flush()
                val r = withTimeout(5.seconds) { server.acceptRequest() }
                assertFailsWith<Http3Exception.Settings> { r.acceptWebTransport() }
                assertEquals(10.seconds, asked.await())
                assertEquals("400", readHeaders(st)[":status"])
            }
        }

    @Test fun negative_acceptWithoutClientDatagramsIs400() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val server = Http3Connection.server(s, wtOn)
                val raw = RawPeer(c)
                raw.openControl(listOf(SettingsId.WT_ENABLED_DRAFT16 to 1L))
                val st = c.openBidi()
                st.output.writeFully(raw.wtConnect(st))
                st.output.flush()
                val r = withTimeout(5.seconds) { server.acceptRequest() }
                assertFailsWith<Http3Exception.Settings> { r.acceptWebTransport() }
                assertEquals("400", readHeaders(st)[":status"])
            }
        }

    /**
     * Section 3.1: "A client MUST NOT establish WebTransport sessions if ... the server's transport parameters do not have
     * correct values for every required transport parameter": a draft-16 server without `reset_stream_at` gets no CONNECT.
     */
    @Test fun negative_wtWithoutServerResetStreamAtFails() =
        h3Test {
            QuicPair.open(QuicConfig.Default).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                // a draft-16 server only: no draft-02 to fall back to
                RawPeer(s).openControl(
                    listOf(
                        SettingsId.ENABLE_CONNECT_PROTOCOL to 1L,
                        SettingsId.H3_DATAGRAM to 1L,
                        SettingsId.WT_ENABLED_DRAFT16 to 1L,
                    ),
                )
                val client = Http3Connection.client(c, wtOn)
                val e = assertFailsWith<Http3Exception.Settings> { client.webTransport(wtReq()) }
                assertTrue("reset_stream_at" in e.message.orEmpty(), e.message)
            }
        }

    /**
     * Both sides announce draft-17, draft-16 and draft-02, and neither has `reset_stream_at`: draft-17 section 7.1 selects
     * draft-17, which cannot run (section 3.1: "A client MUST NOT establish WebTransport sessions if ... the server's
     * transport parameters do not have correct values for every required transport parameter"), so no session is opened;
     * there is no fallback to draft-02 (hardening audit S3).
     */
    @Test fun negative_withoutResetStreamAtBothSidesNoSessionIsOpened() =
        h3Test {
            H3Pair
                .open(clientSettings = wtOn, serverSettings = wtOn, serverQuic = QuicConfig.Default, clientQuic = QuicConfig.Default)
                .useScoped { p ->
                    val e = assertFailsWith<Http3Exception.Settings> { p.client.webTransport(wtReq()) }
                    assertTrue("reset_stream_at" in e.message.orEmpty(), e.message)
                }
        }

    /**
     * A draft-02 session without `reset_stream_at` (both sides announce draft-02 only, the draft of Chrome and Firefox): its streams are reset with RESET_STREAM (draft-02 predates RESET_STREAM_AT; section 4.4 binds draft-14 and
     * later).
     */
    @Test fun draft02SessionWithoutResetStreamAtResetsWithResetStream() =
        h3Test {
            val frames = SentFrameTypes()
            val draft02Only = setOf(SettingsId.WT_ENABLED_DRAFT17, SettingsId.WT_ENABLED_DRAFT16, SettingsId.WT_MAX_SESSIONS_DRAFT14)
            // both sides speak draft-02 only, as a browser of that draft and a server that took it
            H3Session.createdForTest = { it.ourSettingsForTest = { l -> l.filter { (id, _) -> id !in draft02Only } } }
            try {
                H3Pair
                    .open(
                        clientSettings = wtOn,
                        serverSettings = wtOn,
                        serverQuic = QuicConfig.Default,
                        clientQlog = frames,
                    ).useScoped { p ->
                        val (client, server) = sessions(p)
                        assertEquals("1", server.headers[WtTokens.DRAFT02_REQUEST_FIELD])
                        assertEquals(WtVersion.Draft02, (client as WtSessionImpl).version)
                        assertEquals(WtVersion.Draft02, (server as WtSessionImpl).version)
                        val out = client.openUni()
                        out.output.writeFully("x".encodeToByteArray())
                        out.output.flush()
                        val st = withTimeout(5.seconds) { server.acceptUni() }
                        out.reset(5)
                        assertEquals(
                            5L,
                            causeOf<WebTransportException.StreamReset> { withTimeout(5.seconds) { st.input.readAllBytes() } }.code,
                        )
                        assertTrue("reset_stream" in frames.types, "${frames.types}")
                        assertFalse("reset_stream_at" in frames.types, "${frames.types}")
                    }
            } finally {
                H3Session.createdForTest = null
            }
        }

    /**
     * The server side: a client of draft-16 and draft-02 without `reset_stream_at` selects draft-16 (draft-17 section
     * 7.1), which it cannot run, so even its draft-02 request (`:protocol webtransport`, `sec-webtransport-http3-draft02:
     * 1`) is malformed (section 3.1: "the server MUST treat all established and newly incoming WebTransport sessions as
     * malformed"): 400 and STOP_SENDING H3_MESSAGE_ERROR, no draft-02 session (hardening audit S3).
     */
    @Test fun negative_draft16And02ClientWithoutResetStreamAtIsMalformedInDraft02FormToo() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(QuicConfig.Default)
                val server = Http3Connection.server(s, wtOn)
                val raw = RawPeer(c)
                raw.openControl(wtClientSettings)
                val st = c.openBidi()
                st.output.writeFully(raw.wtConnect(st, WtTokens.LEGACY, WtTokens.DRAFT02_REQUEST_FIELD to "1"))
                st.output.flush()
                val r = withTimeout(5.seconds) { server.acceptRequest() }
                val e = assertFailsWith<Http3Exception.Settings> { r.acceptWebTransport() }
                assertTrue("reset_stream_at" in e.message.orEmpty(), e.message)
                assertEquals("400", readHeaders(st)[":status"])
                assertMessageErrorStop(st)
            }
        }

    /**
     * draft-17 section 7.1 selects the version from the client's SETTINGS, not from the form of its request: a client of
     * draft-16 and draft-02 with `reset_stream_at` runs draft-16, whose token is `webtransport-h3` (section 3.2), so its
     * CONNECT in draft-02 form is malformed: 400, no draft-02 marker, and no draft-02 session (hardening audit S3, the
     * fallback's second half).
     */
    @Test fun negative_draft02FormConnectOnANewerDraftIsMalformed() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val server = Http3Connection.server(s, wtOn)
                val raw = RawPeer(c)
                raw.openControl(wtClientSettings)
                val st = c.openBidi()
                st.output.writeFully(raw.wtConnect(st, WtTokens.LEGACY, WtTokens.DRAFT02_REQUEST_FIELD to "1"))
                st.output.flush()
                val r = withTimeout(5.seconds) { server.acceptRequest() }
                val e = assertFailsWith<Http3Exception.Settings> { r.acceptWebTransport() }
                assertTrue("Draft16" in e.message.orEmpty(), e.message)
                val h = readHeaders(st)
                assertEquals("400", h[":status"])
                assertNull(h[WtTokens.DRAFT02_RESPONSE_FIELD])
            }
        }

    /**
     * A draft-16 CONNECT (`:protocol webtransport-h3`) from a client of draft-16 and draft-02 without `reset_stream_at`
     * would be a draft-16 session without the transport parameter (section 3.1), whose resets could not keep their header
     * (section 4.4), so it is malformed: 400 and STOP_SENDING H3_MESSAGE_ERROR.
     */
    @Test fun negative_draft16ConnectWithoutResetStreamAtIsMalformedEvenWithDraft02Offered() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(QuicConfig.Default)
                val server = Http3Connection.server(s, wtOn)
                val raw = RawPeer(c)
                raw.openControl(wtClientSettings)
                val st = c.openBidi()
                st.output.writeFully(raw.wtConnect(st, WtTokens.H3))
                st.output.flush()
                val r = withTimeout(5.seconds) { server.acceptRequest() }
                val e = assertFailsWith<Http3Exception.Settings> { r.acceptWebTransport() }
                assertTrue("reset_stream_at" in e.message.orEmpty(), e.message)
                assertEquals("400", readHeaders(st)[":status"])
                assertMessageErrorStop(st)
            }
        }

    /**
     * Section 3.1: a client of draft-14 or draft-16 without `reset_stream_at` makes every session malformed ("the server
     * MUST treat all established and newly incoming WebTransport sessions as malformed"): 400 and STOP_SENDING
     * H3_MESSAGE_ERROR (RFC 9114 section 4.1.2).
     */
    @Test fun negative_acceptWithoutClientResetStreamAtIsMalformed() =
        h3Test {
            for (version in listOf(SettingsId.WT_ENABLED_DRAFT16, SettingsId.WT_MAX_SESSIONS_DRAFT14)) {
                QuicPair.open(H3Fixtures.quic).useScoped { q ->
                    val (c, s) = q.connect(QuicConfig.Default)
                    val server = Http3Connection.server(s, wtOn)
                    val raw = RawPeer(c)
                    raw.openControl(listOf(SettingsId.H3_DATAGRAM to 1L, version to 1L))
                    val st = c.openBidi()
                    st.output.writeFully(raw.wtConnect(st, if (version == SettingsId.WT_ENABLED_DRAFT16) WtTokens.H3 else WtTokens.LEGACY))
                    st.output.flush()
                    val r = withTimeout(5.seconds) { server.acceptRequest() }
                    val e = assertFailsWith<Http3Exception.Settings> { r.acceptWebTransport() }
                    assertTrue("reset_stream_at" in e.message.orEmpty(), e.message)
                    assertEquals("400", readHeaders(st)[":status"])
                    assertMessageErrorStop(st)
                }
            }
        }

    /**
     * Browsers speak draft-02 (Chrome, Firefox), which predates RESET_STREAM_AT and requires no `reset_stream_at`: such a
     * client is served without it.
     */
    @Test fun draft02ClientWithoutResetStreamAtIsAccepted() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(QuicConfig.Default)
                val server = Http3Connection.server(s, wtOn)
                val raw = RawPeer(c)
                raw.openControl(listOf(SettingsId.H3_DATAGRAM to 1L, SettingsId.ENABLE_WEBTRANSPORT_DRAFT02 to 1L))
                launch { server.acceptRequest().acceptWebTransport() }
                val st = c.openBidi()
                st.output.writeFully(raw.wtConnect(st, WtTokens.LEGACY, WtTokens.DRAFT02_REQUEST_FIELD to "1"))
                st.output.flush()
                assertEquals("200", readHeaders(st)[":status"])
            }
        }

    /** The answer to the CONNECT has a deadline too: an unanswered CONNECT is reset and the call fails. */
    @Test fun negative_unansweredConnectTimesOut() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val raw = RawPeer(s)
                raw.openControl(listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L) + wtClientSettings)
                val client = Http3Connection.client(c, wtOn)
                withTimeout(5.seconds) { client.peerSettings.filterNotNull().first() }
                val expire = CompletableDeferred<Unit>()
                client.session.wtTimer = { expire.await() }
                val call = async { runCatching { client.webTransport(wtReq()) } }
                val st = withTimeout(5.seconds) { s.acceptBidi() }
                readHeaders(st) // the CONNECT is out; the server never answers
                expire.complete(Unit)
                assertIs<WebTransportException.Timeout>(withTimeout(5.seconds) { call.await() }.exceptionOrNull())
                assertEquals(Http3ErrorCode.REQUEST_CANCELLED, resetCode(st))
                // the slot is free again
                assertEquals(0, withContext(client.session.dispatcher) { client.session.wtClientSessions })
            }
        }

    /**
     * A caller cancelled as the CONNECT's answer arrives (the deadline's wait ends with the session in hand, while its timer
     * winds down) resets the CONNECT stream instead of leaving the session's stream open with no one to end it.
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    @Test
    fun negative_aCallerCancelledAsTheConnectIsAnsweredResetsTheStream() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val raw = RawPeer(s)
                raw.openControl(listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L) + wtClientSettings)
                val client = Http3Connection.client(c, wtOn)
                withTimeout(5.seconds) { client.peerSettings.filterNotNull().first() }
                val armed = kotlin.concurrent.atomics.AtomicInt(0)
                val timerEnding = CompletableDeferred<Unit>()
                val gate = CompletableDeferred<Unit>()
                client.session.wtTimer = {
                    try {
                        awaitCancellation()
                    } finally {
                        // the CONNECT's timer, cancelled once the answer won: its end holds the deadline's scope open
                        if (armed.load() == 1) {
                            withContext(kotlinx.coroutines.NonCancellable) {
                                timerEnding.complete(Unit)
                                gate.await()
                            }
                        }
                    }
                }
                val call = async { client.webTransport(wtReq()) }
                val st = withTimeout(5.seconds) { s.acceptBidi() }
                readHeaders(st)
                armed.store(1)
                st.output.writeFully(raw.headers(st.id, listOf(":status" to "200")))
                st.output.flush()
                withTimeout(5.seconds) { timerEnding.await() }
                call.cancel()
                gate.complete(Unit)
                call.join()
                assertEquals(Http3ErrorCode.REQUEST_CANCELLED, withTimeout(5.seconds) { resetCode(st) })
                assertEquals(0, withContext(client.session.dispatcher) { client.session.wtClientSessions })
            }
        }

    /**
     * The capsules (type, value) in [bytes], what a CONNECT stream carried after its HEADERS: the payloads of its DATA frames
     * (RFC 9297 section 3.2), other frames skipped.
     */
    private fun capsulesIn(bytes: ByteArray): List<Pair<Long, ByteArray>> {
        val data = ArrayList<Byte>()
        var off = 0
        while (off < bytes.size) {
            val type = VarInt.read(bytes, off, bytes.size)
            off += VarInt.encodedLength(bytes[off])
            val len = VarInt.read(bytes, off, bytes.size).toInt()
            off += VarInt.encodedLength(bytes[off])
            if (type == FrameType.DATA) data.addAll(bytes.copyOfRange(off, off + len).toList())
            off += len
        }
        val payload = data.toByteArray()
        val out = ArrayList<Pair<Long, ByteArray>>()
        off = 0
        while (off < payload.size) {
            val type = VarInt.read(payload, off, payload.size)
            off += VarInt.encodedLength(payload[off])
            val len = VarInt.read(payload, off, payload.size).toInt()
            off += VarInt.encodedLength(payload[off])
            out += type to payload.copyOfRange(off, off + len)
            off += len
        }
        return out
    }

    /** The client's WebTransport session count, read on the session's dispatcher. */
    private suspend fun sessions(client: Http3Connection): Int = withContext(client.session.dispatcher) { client.session.wtClientSessions }

    /**
     * A caller cancelled as the session is counted (the count's withContext returns into a cancelled caller) takes it off
     * the count again: a count left at one for good refuses the connection's next session without WebTransport flow control
     * and lowers the limit with it (section 5.1).
     */
    @Test fun negative_aCallerCancelledAsItsSessionIsCountedLeavesTheCountAtZero() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val raw = RawPeer(s)
                raw.openControl(listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L) + wtClientSettings)
                val client = Http3Connection.client(c, wtOn)
                withTimeout(5.seconds) { client.peerSettings.filterNotNull().first() }
                lateinit var call: kotlinx.coroutines.Job
                client.session.wtClientStepForTest = { if (it == "counted") call.cancel() }
                try {
                    call = launch { client.webTransport(wtReq()) }
                    call.join()
                } finally {
                    client.session.wtClientStepForTest = null
                }
                assertEquals(0, sessions(client), "the cancelled setup's count is given back")
            }
        }

    /**
     * A connection that ends before the server's SETTINGS came sent nothing of a WebTransport CONNECT, which waits for
     * them (RFC 9220 section 3): the setup fails with RequestNotProcessed, neverSent, so a pool may take another
     * connection, not with the connection's own error.
     */
    @Test fun negative_aConnectionThatEndsBeforeTheSettingsLeavesTheConnectNeverSent() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, _) = q.connect(H3Fixtures.quic)
                val client = Http3Connection.client(c, wtOn)
                val call = async { runCatching { client.webTransport(wtReq()) }.exceptionOrNull() }
                pass(PROMPT)
                assertFalse(call.isCompleted, "it waits for the server's SETTINGS")
                client.close()
                val e = assertIs<Http3Exception.RequestNotProcessed>(withTimeout(PROMPT) { call.await() })
                assertTrue(e.neverSent, "nothing of the CONNECT went out: $e")
            }
        }

    /**
     * The race seen under load (ktor-client, ClientWebTransportTest.negative_twoConnectionsEndedBeforeTheConnectAreBothPassedOver):
     * the server's SETTINGS are read as the connection ends, so the setup's wait sees the end while peerSettings is set
     * just after it. Nothing of the CONNECT went out, and the failure says so itself: a caller that judged it by
     * peerSettings read after the failure took a CONNECT never sent for one that may have gone out.
     */
    @Test fun negative_settingsAppliedAsTheConnectionEndsStillLeaveTheConnectNeverSent() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val raw = RawPeer(s)
                val client = Http3Connection.client(c, wtOn)
                client.session.beforePeerSettingsSetForTest = {
                    client.session.beforePeerSettingsSetForTest = null
                    // the end comes first, the SETTINGS read with it are set after the waiters saw it
                    withContext(kotlinx.coroutines.NonCancellable) { client.session.close(Http3ErrorCode.NO_ERROR, "") }
                }
                try {
                    val call = async { runCatching { client.webTransport(wtReq()) }.exceptionOrNull() }
                    raw.openControl(listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L) + wtClientSettings)
                    val e = assertIs<Http3Exception.RequestNotProcessed>(withTimeout(5.seconds) { call.await() })
                    assertTrue(e.neverSent, "nothing of the CONNECT went out: $e")
                    withTimeout(5.seconds) { client.peerSettings.filterNotNull().first() }
                } finally {
                    client.session.beforePeerSettingsSetForTest = null
                }
            }
        }

    /** The same for a bare Extended CONNECT (RFC 9220 section 3): a connection that ended before the SETTINGS sent none of it. */
    @Test fun negative_anExtendedConnectOnAConnectionThatEndsBeforeTheSettingsIsNeverSent() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, _) = q.connect(H3Fixtures.quic)
                val client = Http3Connection.client(c, wtOn)
                val call = async { runCatching { client.connect(wtReq(), "websocket") }.exceptionOrNull() }
                pass(PROMPT)
                assertFalse(call.isCompleted, "it waits for the server's SETTINGS")
                client.close()
                val e = assertIs<Http3Exception.RequestNotProcessed>(withTimeout(PROMPT) { call.await() })
                assertTrue(e.neverSent, "nothing of the CONNECT went out: $e")
                // one asked once the end is known is never sent either
                val late =
                    assertIs<Http3Exception.RequestNotProcessed>(runCatching { client.connect(wtReq(), "websocket") }.exceptionOrNull())
                assertTrue(late.neverSent, "nothing of the CONNECT went out: $late")
            }
        }

    /**
     * The same through `request()` with a `protocol` (rv-wt MINOR-A): the request waits for the server's SETTINGS before
     * its stream opens, and a connection that ends in that wait sent nothing of it (RequestNotProcessed, neverSent). The
     * request is given 200 ms to get into the wait (it takes microseconds); one that has not by the close is refused
     * at the closed connection before it, with the same failure.
     */
    @Test fun negative_aRequestWithAProtocolOnAConnectionThatEndsBeforeTheSettingsIsNeverSent() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, _) = q.connect(H3Fixtures.quic)
                val client = Http3Connection.client(c, wtOn)
                val call =
                    async {
                        runCatching { client.request(http3Request("CONNECT", "server.test", "/ws") { protocol = "websocket" }) }
                            .exceptionOrNull()
                    }
                pass(PROMPT)
                assertFalse(call.isCompleted, "the request waits for the server's SETTINGS")
                client.close(Http3ErrorCode.NO_ERROR, "")
                val e = assertIs<Http3Exception.RequestNotProcessed>(withTimeout(PROMPT) { call.await() })
                assertTrue(e.neverSent, "nothing of the request went out: $e")
            }
        }

    /**
     * An Extended CONNECT asked of a connection that ended after the server's SETTINGS came: the request is refused before
     * its stream opens, with nothing of it sent (RequestNotProcessed, neverSent), not with the connection's error.
     */
    @Test fun negative_anExtendedConnectOnAConnectionThatEndedAfterTheSettingsIsNeverSent() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val raw = RawPeer(s)
                raw.openControl(listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L) + wtClientSettings)
                val client = Http3Connection.client(c, wtOn)
                withTimeout(5.seconds) { client.peerSettings.filterNotNull().first() }
                client.close(Http3ErrorCode.NO_ERROR, "")
                val e = assertIs<Http3Exception.RequestNotProcessed>(runCatching { client.connect(wtReq(), "websocket") }.exceptionOrNull())
                assertTrue(e.neverSent, "nothing of the CONNECT went out: $e")
            }
        }

    /**
     * A caller cancelled as its session is handed to the watcher of its end (the setup's last withContext returns into a
     * cancelled caller): the started session nobody got is closed (WT_CLOSE_SESSION, FIN), and it is taken off the count
     * once, by that watcher, not also by the setup (a count below zero lifts the section 5.1 limit by one).
     */
    @Test fun negative_aCallerCancelledAsItsSessionIsHandedOverCountsItOffOnce() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val raw = RawPeer(s)
                raw.openControl(listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L) + wtClientSettings)
                val client = Http3Connection.client(c, wtOn)
                withTimeout(5.seconds) { client.peerSettings.filterNotNull().first() }
                lateinit var call: kotlinx.coroutines.Job
                val ended = CompletableDeferred<Unit>()
                client.session.wtClientStepForTest = {
                    when (it) {
                        "owned" -> call.cancel()
                        "ended" -> ended.complete(Unit)
                    }
                }
                try {
                    call = launch { client.webTransport(wtReq()) }
                    val st = withTimeout(5.seconds) { s.acceptBidi() }
                    readHeaders(st)
                    st.output.writeFully(raw.headers(st.id, listOf(":status" to "200")))
                    st.output.flush()
                    call.join()
                    // the started session nobody got is closed: WT_CLOSE_SESSION (code 0, no reason) and the client's FIN, then
                    // the server's FIN
                    val rest = withTimeout(5.seconds) { st.input.readBuffer().readByteArray() }
                    val capsules = capsulesIn(rest)
                    assertEquals(listOf(WtCloseCapsule.TYPE), capsules.map { it.first }, "one WT_CLOSE_SESSION before the FIN")
                    assertEquals(0L to "", WtCloseCapsule.decode(capsules.single().second))
                    st.output.flushAndClose()
                    withTimeout(5.seconds) { ended.await() }
                } finally {
                    client.session.wtClientStepForTest = null
                }
                assertEquals(0, sessions(client), "the session is counted off exactly once")
            }
        }

    /**
     * A setup that fails after the CONNECT was answered, for a reason of its own (the session fails to start), resets the
     * CONNECT stream with H3_INTERNAL_ERROR instead of leaving the server's session open, and takes it off the count.
     */
    @Test fun negative_aSessionThatFailsToStartResetsItsConnectStream() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val raw = RawPeer(s)
                raw.openControl(listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L) + wtClientSettings)
                val client = Http3Connection.client(c, wtOn)
                withTimeout(5.seconds) { client.peerSettings.filterNotNull().first() }
                client.session.wtClientStepForTest = { if (it == "registered") throw IllegalStateException("the session did not start") }
                val st =
                    try {
                        val call = async { runCatching { client.webTransport(wtReq()) } }
                        val st = withTimeout(5.seconds) { s.acceptBidi() }
                        readHeaders(st)
                        st.output.writeFully(raw.headers(st.id, listOf(":status" to "200")))
                        st.output.flush()
                        assertIs<IllegalStateException>(withTimeout(5.seconds) { call.await() }.exceptionOrNull())
                        st
                    } finally {
                        client.session.wtClientStepForTest = null
                    }
                assertEquals(Http3ErrorCode.INTERNAL_ERROR, withTimeout(5.seconds) { resetCode(st) })
                assertEquals(0, sessions(client))
            }
        }

    /** Section 3.3: a `WT-Protocol` that is no Structured Field String is ignored, as if absent. */
    @Test fun malformedWtProtocolIsIgnored() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val raw = RawPeer(s)
                raw.openControl(listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L) + wtClientSettings)
                val client = Http3Connection.client(c, wtOn)
                launch {
                    val st = withTimeout(5.seconds) { s.acceptBidi() }
                    readHeaders(st)
                    st.output.writeFully(raw.headers(st.id, listOf(":status" to "200", "wt-protocol" to "chat")))
                    st.output.flush()
                }
                assertNull(client.webTransport(wtReq(), listOf("chat")).protocol)
            }
        }

    /**
     * RFC 8941 section 4.2: "parsers MUST combine all field lines in the same section (header or trailer) that
     * case-insensitively match the field name into one comma-separated field-value". Two `WT-Protocol` lines make a value
     * that is no Item (section 3.3 defines the field as one), so the whole field is ignored, whichever protocols the lines
     * name: neither the first line nor the last is taken, and one that was not offered is no WT_ALPN_ERROR.
     */
    @Test fun negative_severalWtProtocolLinesAreIgnoredAsAWhole() =
        h3Test {
            val answers = listOf(listOf("a", "b"), listOf("a", "a"), listOf("other", "a"), listOf("a", "other"))
            for (lines in answers) {
                QuicPair.open(H3Fixtures.quic).useScoped { q ->
                    val (c, s) = q.connect(H3Fixtures.quic)
                    val raw = RawPeer(s)
                    raw.openControl(listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L) + wtClientSettings)
                    val client = Http3Connection.client(c, wtOn)
                    launch {
                        val st = withTimeout(5.seconds) { s.acceptBidi() }
                        readHeaders(st)
                        val fields = listOf(":status" to "200") + lines.map { "wt-protocol" to "\"$it\"" }
                        st.output.writeFully(raw.headers(st.id, fields))
                        st.output.flush()
                    }
                    assertNull(client.webTransport(wtReq(), listOf("a", "b")).protocol, "$lines")
                }
            }
        }

    /** The WebTransport token without our setting is an ordinary Extended CONNECT, left to the application. */
    @Test fun tokenWithoutSettingIsPlainConnect() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val server = Http3Connection.server(s, connectOnly)
                val raw = RawPeer(c)
                raw.openControl(wtClientSettings)
                val st = c.openBidi()
                st.output.writeFully(raw.wtConnect(st))
                st.output.flush()
                val r = withTimeout(5.seconds) { server.acceptRequest() }
                assertFalse(r.isWebTransport)
                assertFailsWith<IllegalStateException> { r.acceptWebTransport() }
            }
        }

    /**
     * RFC 9110 section 7.8: "recipients SHOULD use case-insensitive comparison when matching each protocol-name to
     * supported protocols"; `:protocol` carries such a name (RFC 8441 section 4). Before, only the exact spelling was a
     * WebTransport request.
     */
    @Test fun tokenMatchedCaseInsensitively() =
        h3Test {
            for (token in listOf("WebTransport-H3", "WEBTRANSPORT")) {
                QuicPair.open(H3Fixtures.quic).useScoped { q ->
                    val (c, s) = q.connect(H3Fixtures.quic)
                    val server = Http3Connection.server(s, wtOn)
                    val raw = RawPeer(c)
                    raw.openControl(wtClientSettings)
                    val st = c.openBidi()
                    st.output.writeFully(raw.wtConnect(st, token))
                    st.output.flush()
                    val r = withTimeout(5.seconds) { server.acceptRequest() }
                    assertTrue(r.isWebTransport, token)
                }
            }
        }

    /** A stream that came before its session's CONNECT was accepted waits, then reaches the session (section 4.6). */
    @Test fun bufferedStreamDeliveredOnAccept() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val server = Http3Connection.server(s, wtOn)
                val raw = RawPeer(c)
                raw.openControl(wtClientSettings)
                val connect = c.openBidi() // its id names the session; its HEADERS go out after the stream
                raw.uni(StreamType.WT_UNI, VarInt.encode(connect.id) + "early".encodeToByteArray(), fin = true)
                withTimeout(5.seconds) {
                    server.session.wt.bufferedCount
                        .awaitValue(1)
                }
                connect.output.writeFully(raw.wtConnect(connect))
                connect.output.flush()
                val session = server.acceptRequest().acceptWebTransport()
                val st = withTimeout(5.seconds) { session.acceptUni() }
                assertEquals("early", st.input.readAllBytes().decodeToString())
            }
        }

    /** RFC 9297 section 3.2: a CONNECT with content-type rules out capsules: 400, never 200 and then a reset. */
    @Test fun negative_capsuleIncompatibleRequestIs400() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val server = Http3Connection.server(s, wtOn)
                val raw = RawPeer(c)
                raw.openControl(wtClientSettings)
                val st = c.openBidi()
                st.output.writeFully(raw.wtConnect(st, WtTokens.H3, "content-type" to "text/plain"))
                st.output.flush()
                val r = withTimeout(5.seconds) { server.acceptRequest() }
                assertFailsWith<Http3Exception.MessageError> { r.acceptWebTransport() }
                assertEquals("400", readHeaders(st)[":status"])
                assertEquals(Http3ErrorCode.MESSAGE_ERROR, awaitOutputStopped(st)) // RFC 9114 section 4.1.2: the stream error
            }
        }

    /** Our own 200 with such a field is refused before anything of it is sent: the request can still be answered. */
    @Test fun negative_ownAcceptThatRulesOutCapsulesIsRefusedUnsent() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val server = Http3Connection.server(s, wtOn)
                val raw = RawPeer(c)
                raw.openControl(wtClientSettings)
                val st = c.openBidi()
                st.output.writeFully(raw.wtConnect(st))
                st.output.flush()
                val r = withTimeout(5.seconds) { server.acceptRequest() }
                for (name in listOf("content-type", "content-length", "transfer-encoding")) {
                    assertFailsWith<IllegalArgumentException>(name) { r.acceptWebTransport(Http3Headers.of(name to "5")) }
                }
                r.respond(403).finish()
                assertEquals("403", readHeaders(st)[":status"])
            }
        }

    /** The client's mirror: such a CONNECT is refused before a stream is opened for it, and takes no session's place. */
    @Test fun negative_ownRequestThatRulesOutCapsulesOpensNoStream() =
        h3Test {
            H3Pair.open(wtOn, wtOn).useScoped { p ->
                var opened = 0
                p.client.session.requestStreamOpenedForTest = { opened++ }
                for (name in listOf("content-type", "content-length", "transfer-encoding")) {
                    assertFailsWith<IllegalArgumentException>(name) {
                        withTimeout(5.seconds) { p.client.webTransport(wtReq("/wt", name to "5")) }
                    }
                }
                assertEquals(0, opened)
                assertEquals(0, sessions(p.client))
            }
        }
}

private suspend fun kotlinx.coroutines.flow.StateFlow<Int>.awaitValue(n: Int) {
    first { it == n }
}
