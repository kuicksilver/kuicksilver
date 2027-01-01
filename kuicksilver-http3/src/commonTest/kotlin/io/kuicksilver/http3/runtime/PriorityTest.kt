// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readFully
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.contentHandedToTransport
import io.kuicksilver.http3.frame.ControlFrames
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.SettingsId
import io.kuicksilver.http3.frame.StreamType
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

class PriorityTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private suspend fun RawPeer.priorityUpdate(
        id: Long,
        value: String,
    ) {
        control.output.writeFully(frame(FrameType.PRIORITY_UPDATE_REQUEST, ControlFrames.priorityUpdatePayload(id, value)))
        control.output.flush()
    }

    private suspend fun RawPeer.request(fields: List<Pair<String, String>> = GET): Long {
        val st = quic.openBidi()
        st.output.writeFully(headers(st.id, fields))
        st.output.flushAndClose()
        return st.id
    }

    private val u1 = StreamPriority(1, false)

    @Test fun headerAppliedOnServer() =
        h3Test {
            H3Pair.open().useScoped { p ->
                launch {
                    p.client.request(
                        http3Request("GET", "server.test", "/") {
                            priority = StreamPriority(1, true)
                        },
                    )
                }
                val r = p.server.acceptRequest()
                assertEquals(StreamPriority(1, true), r.priority.value)
                assertEquals(StreamPriority(1, true), (r as ServerRequestImpl).stream.priority)
                r.respond(200).finish()
            }
        }

    @Test fun priorityUpdateOverridesHeader() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                val id = raw.request(GET + ("priority" to "u=5"))
                val r = server.acceptRequest()
                assertEquals(StreamPriority(5), r.priority.value)
                raw.priorityUpdate(id, "u=1")
                withTimeout(5.seconds) { r.priority.first { it == u1 } }
                assertEquals(u1, (r as ServerRequestImpl).stream.priority)
            }
        }

    /**
     * RFC 8941 section 4.2: a Priority Field Value that is not a valid dictionary is ignored as a whole, so the frame
     * carries no parameter, and RFC 9218 section 7: "A PRIORITY_UPDATE frame communicates a complete set of all priority
     * parameters [...] Omitting a priority parameter is a signal to use its default value": the defaults, not the earlier
     * u=5. The connection stays open (the section 7 connection error is a MAY we do not take).
     */
    @Test fun invalidPriorityUpdateValueMeansDefaults() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                val id = raw.request(GET + ("priority" to "u=5"))
                val r = server.acceptRequest()
                assertEquals(StreamPriority(5), r.priority.value)
                raw.priorityUpdate(id, "u=1, i,")
                withTimeout(5.seconds) { r.priority.first { it == StreamPriority.Default } }
                assertFalse(server.closed.isCompleted)
            }
        }

    /** RFC 8941 section 4.2: field lines of the same name are combined (RFC 9110 section 5.3) before parsing. */
    @Test fun priorityFieldLinesAreCombined() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                raw.request(GET + ("priority" to "u=1") + ("priority" to "i"))
                assertEquals(StreamPriority(1, true), server.acceptRequest().priority.value)
                raw.request(GET + ("priority" to "u=1") + ("priority" to "i=?2"))
                assertEquals(StreamPriority.Default, server.acceptRequest().priority.value)
            }
        }

    @Test fun earlyPriorityUpdateRemembered() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                raw.priorityUpdate(8, "u=1")
                // the control stream is read before the request streams are sent: the update is early for stream 8
                awaitCondition("the early PRIORITY_UPDATE read") {
                    withContext(server.session.dispatcher) { server.session.priorityUpdatesForTest } == 1
                }
                repeat(3) { raw.request(GET + ("priority" to "u=6")) } // streams 0, 4, 8: the header of 8 is ignored, the early update wins
                val got = (0 until 3).map { server.acceptRequest() }.associate { it.streamId to it.priority.value }
                assertEquals(mapOf(0L to StreamPriority(6), 4L to StreamPriority(6), 8L to u1), got)
            }
        }

    @Test fun negative_priorityUpdateBufferCap() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                for (k in 1..40) raw.priorityUpdate(4L * k, "u=1") // 40 updates for streams not open yet: 32 are kept
                awaitCondition("the 40 early PRIORITY_UPDATE frames read") {
                    withContext(server.session.dispatcher) { server.session.priorityUpdatesForTest } == 40
                }
                repeat(41) { raw.request() }
                val got = (0 until 41).map { server.acceptRequest() }.associate { it.streamId to it.priority.value }
                assertEquals((1..32).map { 4L * it }.toSet(), got.filterValues { it == u1 }.keys)
                assertEquals(StreamPriority.Default, got[4L * 33])
            }
        }

    /** [n] requests, each served and signalled [updates] times after it was accepted, on a server whose glitch bucket is empty. */
    private suspend fun signalled(
        n: Int,
        updates: Int,
        after: suspend (io.kuicksilver.quic.QuicConnection, Http3Connection) -> Unit,
    ) = QuicPair.open().use { q ->
        val (c, s) = q.connect()
        val server = Http3Connection.server(s)
        server.session.glitchClock = { 0L } // no refill
        withContext(server.session.dispatcher) { repeat(1000) { server.session.glitch("spent by the test") } }
        val raw = RawPeer(c)
        raw.openControl()
        repeat(n) { k ->
            val id = raw.request()
            val r = server.acceptRequest()
            peerMayHaveClosed { repeat(updates) { raw.priorityUpdate(id, "u=1") } }
            if (updates <= H3Session.FREE_PRIORITY_UPDATES) {
                awaitCondition("the updates of request $k read") {
                    withContext(server.session.dispatcher) { server.session.priorityUpdatesForTest } == (k + 1) * updates
                }
                r.respond(200).finish()
            }
        }
        after(c, server)
    }

    /**
     * RFC 9218 section 7: a client may signal the priority of each request in a PRIORITY_UPDATE and change it later. With one glitch
     * token per frame, more than 33 requests a second ended a connection with H3_EXCESSIVE_LOAD once the bucket was empty.
     */
    @Test fun priorityUpdatesOfEveryRequestAreFree() =
        h3Test {
            signalled(30, H3Session.FREE_PRIORITY_UPDATES) { _, server -> assertFalse(server.closed.isCompleted) }
        }

    /** RFC 9114 section 10.5: beyond a few for each request they are a flood. */
    @Test fun negative_priorityUpdatesBeyondAFewPerRequestAreAFlood() =
        h3Test {
            signalled(1, H3Session.FREE_PRIORITY_UPDATES + 1) { c, _ -> assertEquals(Http3ErrorCode.EXCESSIVE_LOAD, peerSawClose(c)) }
        }

    /** What requests leave over is bounded: 1000 frames are free, the 1001st is not. */
    @Test fun negative_theFreePriorityUpdatesHeldAreBounded() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                withContext(server.session.dispatcher) {
                    server.session.freePriorityUpdates = H3Session.FREE_PRIORITY_UPDATES_HELD - 1
                }
                server.session.glitchClock = { 0L } // no refill
                withContext(server.session.dispatcher) { repeat(1000) { server.session.glitch("spent by the test") } }
                val id = raw.request()
                server.acceptRequest()
                repeat(H3Session.FREE_PRIORITY_UPDATES_HELD) { raw.priorityUpdate(id, "u=1") }
                awaitCondition("the 1000 free PRIORITY_UPDATE frames read") {
                    withContext(server.session.dispatcher) { server.session.priorityUpdatesForTest } == H3Session.FREE_PRIORITY_UPDATES_HELD
                }
                assertFalse(server.closed.isCompleted)
                peerMayHaveClosed { raw.priorityUpdate(id, "u=1") }
                assertEquals(Http3ErrorCode.EXCESSIVE_LOAD, peerSawClose(c))
            }
        }

    /**
     * Many requests at once: their PRIORITY_UPDATEs arrive on the control stream ahead of the HEADERS, more of them than the server
     * buffers. Those beyond the buffer are dropped and cost no more than the others.
     */
    @Test fun updatesBeyondTheEarlyBufferCostOneTokenEach() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                server.session.glitchClock = { 0L } // no refill
                withContext(server.session.dispatcher) { repeat(900) { server.session.glitch("spent by the test") } }
                val raw = RawPeer(c)
                raw.openControl()
                for (k in 0 until 100) raw.priorityUpdate(4L * k, "u=1") // the default limit of streams
                awaitCondition("the 100 early PRIORITY_UPDATE frames read") {
                    withContext(server.session.dispatcher) { server.session.priorityUpdatesForTest } == 100
                }
                assertFalse(server.closed.isCompleted)
                peerMayHaveClosed { raw.priorityUpdate(0, "u=1") }
                assertEquals(Http3ErrorCode.EXCESSIVE_LOAD, peerSawClose(c))
            }
        }

    /** A Priority Field Value of 300 bytes (an extension parameter, RFC 9218 section 4.3): above 256, applied like any other. */
    private val long = "u=1, x=\"" + "a".repeat(300) + "\""

    /** RFC 9218 section 7: "Servers SHOULD buffer the most recently received PRIORITY_UPDATE frame and apply it". */
    @Test fun longPriorityUpdateApplied() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                raw.request()
                val r = withTimeout(5.seconds) { server.acceptRequest() }
                raw.priorityUpdate(r.streamId, long)
                withTimeout(5.seconds) { r.priority.first { it == u1 } }
            }
        }

    /** RFC 9218 section 7.2: a PRIORITY_UPDATE for a non-request stream MUST be H3_ID_ERROR, however long its value. */
    @Test fun negative_longPriorityUpdateForNonRequestStreamIsIdError() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                peerMayHaveClosed { raw.priorityUpdate(2, long) }
                assertEquals(Http3ErrorCode.ID_ERROR, peerSawClose(c))
            }
        }

    /** RFC 9218 section 7.2: a stream beyond the limit we granted is H3_ID_ERROR, however long the value. */
    @Test fun negative_longPriorityUpdateBeyondStreamLimitIsIdError() =
        h3Test {
            QuicPair.open(serverQuic = quicConfig { maxBidiStreams = 10 }).use { q ->
                val (c, s) = q.connect()
                Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                peerMayHaveClosed { raw.priorityUpdate(40, long) }
                assertEquals(Http3ErrorCode.ID_ERROR, peerSawClose(c))
            }
        }

    @Test fun serverPriorityWins() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                val id = raw.request(GET + ("priority" to "u=5"))
                val r = server.acceptRequest()
                r.respond(200, priority = StreamPriority(0))
                raw.priorityUpdate(id, "u=6")
                withTimeout(5.seconds) { r.priority.first { it == StreamPriority(6) } }
                assertEquals(StreamPriority(0), (r as ServerRequestImpl).stream.priority)
            }
        }

    @Test fun clientRejectsPriorityUpdate() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                Http3Connection.client(c)
                val raw = RawPeer(s)
                raw.openControl()
                peerMayHaveClosed { raw.priorityUpdate(0, "u=1") }
                assertEquals(Http3ErrorCode.FRAME_UNEXPECTED, peerSawClose(s))
            }
        }

    @Test fun badElementIdIsIdError() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                peerMayHaveClosed { raw.priorityUpdate(2, "u=1") } // a unidirectional stream id
                assertEquals(Http3ErrorCode.ID_ERROR, peerSawClose(c))
            }
        }

    /**
     * RFC 9218 section 7: a PRIORITY_UPDATE for a request stream the transport opened (stream 8 arrived first, so 0 and
     * 4 exist) whose HEADERS have not come yet is kept and applied once they do, not taken for a finished request.
     */
    @Test fun earlyPriorityUpdateForReorderedStreamApplies() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                val streams = (0 until 3).map { c.openBidi() }
                streams[2].output.writeFully(raw.headers(streams[2].id, GET))
                streams[2].output.flushAndClose()
                val r8 = withTimeout(5.seconds) { server.acceptRequest() }
                assertEquals(8L, r8.streamId)
                raw.priorityUpdate(4, "u=0")
                raw.priorityUpdate(8, "u=1") // the control stream is read in order: once 8 has it, the update for 4 was seen
                withTimeout(5.seconds) { r8.priority.first { it == u1 } }
                streams[1].output.writeFully(raw.headers(streams[1].id, GET + ("priority" to "u=6")))
                streams[1].output.flushAndClose()
                val r4 = withTimeout(5.seconds) { server.acceptRequest() }
                assertEquals(4L, r4.streamId)
                assertEquals(StreamPriority(0), r4.priority.value)
            }
        }

    /** RFC 9218 section 7.2: a PRIORITY_UPDATE naming a stream beyond the limit we granted (MAX_STREAMS) is H3_ID_ERROR. */
    @Test fun priorityUpdateBeyondStreamLimitIsIdError() =
        h3Test {
            QuicPair.open(serverQuic = quicConfig { maxBidiStreams = 10 }).use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                raw.priorityUpdate(36, "u=1") // the tenth stream: within the limit, kept
                raw.request()
                withTimeout(5.seconds) { server.acceptRequest() }.respond(204).finish() // the connection lives on
                peerMayHaveClosed { raw.priorityUpdate(40, "u=1") } // the eleventh
                assertEquals(Http3ErrorCode.ID_ERROR, peerSawClose(c))
            }
        }

    @Test fun clientUpdatePriorityReachesServer() =
        virtualTest {
            H3Pair.open().useScoped { p ->
                val served = CompletableDeferred<Http3ServerRequest>()
                launch {
                    val r = p.server.acceptRequest()
                    served.complete(r)
                    r.respond(200).output.writeFully(ByteArray(10))
                }
                val resp = p.client.request(get())
                resp.updatePriority(StreamPriority(2, true))
                withTimeout(PROMPT) { served.await().priority.first { it == StreamPriority(2, true) } }
                resp.cancel()
            }
        }

    /** A `priority` field given as a header schedules the client's own stream too, and goes out once. */
    @Test fun headerFieldDrivesClientScheduling() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val seen = kotlinx.coroutines.CompletableDeferred<List<String>>()
                launch {
                    val r = p.server.acceptRequest()
                    seen.complete(r.headers.getAll("priority"))
                    r.respond(200).finish()
                }
                val resp =
                    p.client.request(
                        http3Request("GET", "server.test", "/") {
                            headers =
                                io.kuicksilver.http3.Http3Headers
                                    .of("priority" to "u=1, i")
                        },
                    )
                assertEquals(StreamPriority(1, true), (resp as ResponseImpl).stream.priority)
                assertEquals(listOf("u=1, i"), withTimeout(5.seconds) { seen.await() })
            }
        }

    /** RFC 9218 section 8: the response's `priority` field merges into the client's signal for our own scheduling. */
    @Test fun responseFieldMergesIntoServerScheduling() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                val id = raw.request(GET + ("priority" to "u=5, i"))
                val r = server.acceptRequest()
                r.respond(
                    200,
                    io.kuicksilver.http3.Http3Headers
                        .of("priority" to "u=1"),
                )
                assertEquals(StreamPriority(1, true), (r as ServerRequestImpl).stream.priority)
                raw.priorityUpdate(id, "u=6") // the server's choice stays, as with an explicit priority
                withTimeout(5.seconds) { r.priority.first { it == StreamPriority(6) } }
                assertEquals(StreamPriority(1, true), r.stream.priority)
                // an explicit argument is stronger than the field
                raw.request(GET + ("priority" to "u=5, i"))
                val r2 = server.acceptRequest()
                r2.respond(
                    200,
                    io.kuicksilver.http3.Http3Headers
                        .of("priority" to "u=1"),
                    priority = StreamPriority(4),
                )
                assertEquals(StreamPriority(4), (r2 as ServerRequestImpl).stream.priority)
            }
        }

    /**
     * RFC 8941 section 4.2: a field that fails to parse "MUST be ignored (i.e., treated as if the field were not present in
     * the section)". A response field with an uppercase key is no server choice: the client's later PRIORITY_UPDATEs still
     * reschedule the response.
     */
    @Test fun negative_garbledResponseFieldKeepsClientUpdates() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val raw = RawPeer(c)
                raw.openControl()
                val id = raw.request(GET + ("priority" to "u=5, i"))
                val r = server.acceptRequest()
                r.respond(200, Http3Headers.of("priority" to "U=1"))
                assertEquals(StreamPriority(5, true), (r as ServerRequestImpl).stream.priority)
                raw.priorityUpdate(id, "u=6")
                withTimeout(5.seconds) { r.priority.first { it == StreamPriority(6) } }
                assertEquals(StreamPriority(6), r.stream.priority)
            }
        }

    /** A CONNECT whose `priority` field fails to parse carries no signal: it gets RFC 9218's defaults on both sides. */
    @Test fun negative_garbledConnectFieldGetsTheDefaults() =
        h3Test {
            H3Pair.open(serverSettings = http3Settings { enableConnectProtocol = true }).useScoped { p ->
                val accepted = kotlinx.coroutines.CompletableDeferred<Http3ServerRequest>()
                launch {
                    val r = p.server.acceptRequest()
                    r.acceptConnect()
                    accepted.complete(r)
                }
                val garbled = http3Request("CONNECT", "server.test", "/chat") { headers = Http3Headers.of("priority" to "U=1") }
                val tunnel = p.client.connect(garbled, "echo")
                assertEquals(StreamPriority.Default, tunnel.priority)
                val r = withTimeout(5.seconds) { accepted.await() }
                assertEquals(StreamPriority.Default, r.priority.value)
                assertEquals(StreamPriority.Default, (r as ServerRequestImpl).stream.priority)
            }
        }

    /**
     * Our control and QPACK streams go before every request stream whatever the peer's signal: a client that asks u=0
     * (non-incremental, stream 0 has the lowest id) for a large response must not hold back the QPACK insert its trailers
     * need behind the whole body. The server's packets are held while the body and then the trailers are queued, so what
     * it sends first after that is the scheduler's choice alone.
     */
    @Test fun criticalStreamsGoBeforeAnUrgentResponse() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s, http3Settings { qpack { enableDynamicTable() } })
                val raw = RawPeer(c)
                raw.openControl(listOf(SettingsId.QPACK_MAX_TABLE_CAPACITY to 4096L, SettingsId.QPACK_BLOCKED_STREAMS to 16L))
                // encoder stream bytes so far
                val encoder = MutableStateFlow(0L)
                launch {
                    runCatching {
                        while (true) {
                            val st = c.acceptStream()
                            if (st.readVarInt() != StreamType.QPACK_ENCODER) continue
                            val b = ByteArray(256)
                            while (true) {
                                val n = st.input.readAvailable(b, 0, b.size)
                                if (n < 0) break
                                encoder.update { it + n }
                            }
                        }
                    }
                }
                raw.request(GET + ("priority" to "u=0"))
                val r = server.acceptRequest()
                withTimeout(5.seconds) { server.peerSettings.filterNotNull().first() }
                // Set Dynamic Table Capacity follows the client's SETTINGS: in before the test begins
                val capacitySent = withTimeout(5.seconds) { encoder.first { it > 0 } }
                val serverAddress = InetSocketAddress("10.0.0.2", 443)
                // the trailer's value, in the clear in the insert (null crypto; characters whose Huffman codes are longer than a
                // byte, so the encoder sends it as it is)
                val marker = "~{}~{}~{}~{}"
                val sent = SentBefore(serverAddress, marker.encodeToByteArray())
                q.net.tap = sent::see
                val held = Channel<Pair<InetSocketAddress, ByteArray>>(Channel.UNLIMITED)
                q.net.drop = { from, to, b -> from == serverAddress && held.trySend(to to b).isSuccess }
                val body = 384 * 1024 // within the client's stream and connection windows: nothing but the scheduler stops it
                val w = r.respond(200)
                w.output.writeFully(ByteArray(body))
                w.output.flush()
                w.finish(Http3Headers.of("x-probe" to marker)) // a new field: the encoder stream gets an insert
                q.net.drop = null
                held.close()
                for ((to, b) in held) q.net.deliver(serverAddress, to, b)
                withTimeout(10.seconds) { encoder.first { it > capacitySent } }
                val before = sent.before
                assertTrue(before in 0 until body / 2, "the server sent $before bytes before the QPACK insert")
            }
        }

    /**
     * RFC 9218 section 10.1: "servers SHOULD allocate some amount of bandwidths to streams acting as tunnels". A tunnel
     * the client put at u=7 still gets data through while a u=0 response has a large body queued. The server's packets are
     * held while both are queued, so what follows is the scheduler's choice alone (as in the test above).
     */
    @Test fun tunnelGetsShareBehindUrgentResponse() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val serverAsync = async { Http3Connection.server(s, http3Settings { enableConnectProtocol = true }) }
                val client = Http3Connection.client(c)
                val server = serverAsync.await()
                val tunnelOnServer = kotlinx.coroutines.CompletableDeferred<io.kuicksilver.http3.Http3Stream>()
                val urgent = kotlinx.coroutines.CompletableDeferred<Http3ServerRequest>()
                launch {
                    tunnelOnServer.complete(server.acceptRequest().acceptConnect())
                    urgent.complete(server.acceptRequest())
                }
                val u7 = http3Request("CONNECT", "server.test", "/chat") { headers = Http3Headers.of("priority" to "u=7") }
                val tunnel = client.connect(u7, "echo")
                val serverTunnel = withTimeout(5.seconds) { tunnelOnServer.await() }
                val u0 = http3Request("GET", "server.test", "/big") { headers = Http3Headers.of("priority" to "u=0") }
                val response = async { client.request(u0) }
                val r = withTimeout(5.seconds) { urgent.await() }
                val serverAddress = InetSocketAddress("10.0.0.2", 443)
                val marker = "tunnel-data-0001".encodeToByteArray() // in the clear in its packet (null crypto)
                val sent = SentBefore(serverAddress, marker)
                q.net.tap = sent::see
                val held = Channel<Pair<InetSocketAddress, ByteArray>>(Channel.UNLIMITED)
                q.net.drop = { from, to, b -> from == serverAddress && held.trySend(to to b).isSuccess }
                val body = 384 * 1024 // within the client's stream and connection windows: nothing but the scheduler stops it
                val w = r.respond(200)
                w.output.writeFully(ByteArray(body))
                w.finish() // the whole body is the transport's before the tunnel's data
                serverTunnel.output.writeFully(marker)
                serverTunnel.output.flush()
                // the flush hands the marker to the tunnel's pump, which hands it to the QUIC stream on the connection's
                // dispatcher later: released before that, the held packets' ACKs let the body go out while the marker is
                // not scheduled yet (android (24) in CI: 234 KB before it; the emulator: 29 KB, or 71 KB on a late pump)
                awaitCondition("the tunnel's data handed to the transport") {
                    serverTunnel.contentHandedToTransport == marker.size.toLong()
                }
                q.net.drop = null
                held.close()
                for ((to, b) in held) q.net.deliver(serverAddress, to, b)
                tunnel.input.readFully(ByteArray(marker.size))
                val before = sent.before
                assertTrue(before in 0 until body / 2, "the server sent $before bytes before the tunnel's data")
                response.cancel()
                client.close()
                server.close()
            }
        }

    /**
     * RFC 9218 section 4: a CONNECT without a signal gets the defaults on both sides, u=3 and "The default value of the
     * incremental parameter is false (0)" (section 4.2), like any request; its share behind more urgent streams (section
     * 10.1) is the scheduler's tunnel turn ([tunnelGetsShareBehindUrgentResponse]). A client opts into sharing with `i`
     * (section 11: "A client that issues multiple CONNECT requests can set the incremental parameter to true"), and a
     * `u=2` signal keeps i=?0.
     */
    @Test fun connectWithoutASignalGetsTheDefaults() =
        h3Test {
            H3Pair.open(serverSettings = io.kuicksilver.http3.http3Settings { enableConnectProtocol = true }).useScoped { p ->
                val plain = kotlinx.coroutines.CompletableDeferred<Http3ServerRequest>()
                val explicit = kotlinx.coroutines.CompletableDeferred<Http3ServerRequest>()
                val shared = kotlinx.coroutines.CompletableDeferred<Http3ServerRequest>()
                launch {
                    for (d in listOf(plain, explicit, shared)) {
                        val r = p.server.acceptRequest()
                        r.acceptConnect()
                        d.complete(r)
                    }
                }
                val tunnel = p.client.connect(connectReq(), "echo")
                assertEquals(StreamPriority.Default, tunnel.priority)
                val r = withTimeout(5.seconds) { plain.await() }
                assertEquals(StreamPriority.Default, r.priority.value)
                assertEquals(StreamPriority.Default, (r as ServerRequestImpl).stream.priority)
                val u2 =
                    p.client.connect(
                        http3Request("CONNECT", "server.test", "/chat") {
                            headers =
                                io.kuicksilver.http3.Http3Headers
                                    .of("priority" to "u=2")
                        },
                        "echo",
                    )
                assertEquals(StreamPriority(2, false), u2.priority)
                assertEquals(StreamPriority(2, false), (withTimeout(5.seconds) { explicit.await() } as ServerRequestImpl).stream.priority)
                val sharing =
                    p.client.connect(
                        http3Request("CONNECT", "server.test", "/chat") {
                            headers =
                                io.kuicksilver.http3.Http3Headers
                                    .of("priority" to "i")
                        },
                        "echo",
                    )
                assertEquals(StreamPriority(3, true), sharing.priority)
                assertEquals(StreamPriority(3, true), (withTimeout(5.seconds) { shared.await() } as ServerRequestImpl).stream.priority)
            }
        }

    /** A response field on an unsignalled tunnel merges into its local schedule (RFC 9218 section 8): `u=1` keeps i=?0. */
    @Test fun responseFieldMergesIntoTheTunnelsDefaults() =
        h3Test {
            H3Pair.open(serverSettings = io.kuicksilver.http3.http3Settings { enableConnectProtocol = true }).useScoped { p ->
                val accepted = kotlinx.coroutines.CompletableDeferred<Http3ServerRequest>()
                launch {
                    val r = p.server.acceptRequest()
                    r.acceptConnect(
                        io.kuicksilver.http3.Http3Headers
                            .of("priority" to "u=1"),
                    )
                    accepted.complete(r)
                }
                p.client.connect(connectReq(), "echo")
                val r = withTimeout(5.seconds) { accepted.await() }
                assertEquals(StreamPriority(1, false), (r as ServerRequestImpl).stream.priority)
            }
        }
}

/**
 * What a server sent before the scheduler let [marker] out: the bytes of its datagrams to the client, in the order it
 * sent them, up to the first that carries [marker] (null crypto: the payloads are in the clear). Counted as the server
 * sends (`MemoryNet.tap`, on its loop), so it is the scheduler's order alone, whenever the client gets to read: counting
 * at the client when its reader saw the data also counted whatever arrived while that reader waited for a thread (a
 * loaded linux/amd64 container counted 230 KB and more where the server had sent 29 KB before the tunnel's data). A
 * datagram the test holds and delivers later passes the tap again: it is counted once (the same array). The count is
 * one atomic state, as the server's loop and the test's thread both reach it.
 */
private class SentBefore(
    private val server: InetSocketAddress,
    private val marker: ByteArray,
) {
    /** [sent]: bytes counted; [before]: [sent] when [marker] went out, -1 until then; [seen]: the datagrams counted. */
    private data class Count(
        val sent: Long = 0,
        val before: Long = -1,
        val seen: Set<ByteArray> = emptySet(),
    )

    private val count = MutableStateFlow(Count())

    /** Bytes sent before the datagram that carries [marker]; -1 while it has not gone out. */
    val before: Long get() = count.value.before

    fun see(
        from: InetSocketAddress,
        @Suppress("UNUSED_PARAMETER") to: InetSocketAddress,
        b: ByteArray,
    ) {
        if (from != server) return
        val carries = contains(b, marker)
        count.update { c ->
            when {
                c.before >= 0 || b in c.seen -> c

                // a ByteArray is its own identity: a held datagram delivered again
                carries -> c.copy(before = c.sent)

                else -> c.copy(sent = c.sent + b.size, seen = c.seen + b)
            }
        }
    }

    private fun contains(
        b: ByteArray,
        m: ByteArray,
    ): Boolean {
        outer@ for (i in 0..b.size - m.size) {
            for (j in m.indices) if (b[i + j] != m[j]) continue@outer
            return true
        }
        return false
    }
}
