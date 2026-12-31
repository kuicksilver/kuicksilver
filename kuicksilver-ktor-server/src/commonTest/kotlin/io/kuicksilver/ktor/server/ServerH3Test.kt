// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.request.httpVersion
import io.ktor.server.request.receive
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.http3Request
import io.kuicksilver.ktor.network.bindTcp
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.awaitSendStopped
import io.kuicksilver.quic.quicConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.io.readByteArray
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * A QPACK field section for [fields] that needs no table (RFC 9204 section 4.5.6: literal field lines with literal names,
 * no Huffman), for requests the Kuicksilver client would refuse to send.
 */
internal fun rawFieldSection(fields: List<Pair<String, String>>): ByteArray {
    fun int(
        flags: Int,
        prefix: Int,
        v: Int,
        out: kotlinx.io.Buffer,
    ) {
        val max = (1 shl prefix) - 1
        if (v < max) {
            out.writeByte((flags or v).toByte())
            return
        }
        out.writeByte((flags or max).toByte())
        var r = v - max
        while (r >= 128) {
            out.writeByte(((r and 0x7f) or 0x80).toByte())
            r = r shr 7
        }
        out.writeByte(r.toByte())
    }
    val section = kotlinx.io.Buffer()
    section.writeByte(0)
    section.writeByte(0) // Required Insert Count 0, Base 0
    for ((n, v) in fields) {
        int(0x20, 3, n.length, section)
        section.write(n.encodeToByteArray())
        int(0x00, 7, v.length, section)
        section.write(v.encodeToByteArray())
    }
    return section.readByteArray()
}

/** A HEADERS frame (type 0x01) carrying [block], with a two-byte varint length. */
internal fun rawHeadersFrame(block: ByteArray): ByteArray {
    check(block.size < 16384)
    return byteArrayOf(0x01, (0x40 or (block.size shr 8)).toByte(), block.size.toByte()) + block
}

/**
 * Sends a request without content on this stream: HEADERS with [block], then the FIN. The server may be done with it before
 * the FIN leaves and stop reading (STOP_SENDING, RFC 9114: H3_NO_ERROR after a whole answer, section 4.1,
 * H3_REQUEST_CANCELLED after one it cut, section 4.1.1): what it answered is read from [QuicStream.input] all the same.
 */
internal suspend fun QuicStream.sendRawRequest(block: ByteArray) {
    try {
        output.writeFully(rawHeadersFrame(block))
        output.flushAndClose()
    } catch (e: Throwable) {
        val stop = generateSequence(e) { it.cause }.filterIsInstance<QuicException.StreamError.Stopped>().firstOrNull()
        val done = stop?.code == Http3ErrorCode.NO_ERROR || stop?.code == Http3ErrorCode.REQUEST_CANCELLED
        if (!done || stop.initiator != Initiator.Peer) throw e
    }
}

/**
 * Runs a raw client's write of wrong bytes, which the server answers by closing the connection with [code]: only that close
 * may end the write (a write sends by itself, so the flush after it can meet the close already).
 */
internal suspend fun serverCloses(
    code: Long,
    write: suspend () -> Unit,
) {
    try {
        write()
    } catch (e: Throwable) {
        val close = generateSequence(e) { it.cause }.filterIsInstance<QuicException.ConnectionLost.ApplicationClosed>().firstOrNull()
        if (close?.initiator != Initiator.Peer || close.code != code) throw e
    }
}

/** [serverCloses] for a write the server answers with STOP_SENDING [code] on its stream. */
internal suspend fun serverStops(
    code: Long,
    write: suspend () -> Unit,
) {
    try {
        write()
    } catch (e: Throwable) {
        val stop = generateSequence(e) { it.cause }.filterIsInstance<QuicException.StreamError.Stopped>().firstOrNull()
        if (stop?.initiator != Initiator.Peer || stop.code != code) throw e
    }
}

/** The frames of an HTTP/3 request stream's bytes, as (type, payload) pairs. */
internal fun rawFrames(bytes: ByteArray): List<Pair<Long, ByteArray>> {
    val frames = ArrayList<Pair<Long, ByteArray>>()
    var i = 0

    fun varint(): Long {
        val len = 1 shl ((bytes[i].toInt() and 0xc0) shr 6)
        var v = (bytes[i].toLong() and 0x3f)
        for (k in 1 until len) v = (v shl 8) or (bytes[i + k].toLong() and 0xff)
        i += len
        return v
    }
    while (i < bytes.size) {
        val type = varint()
        val len = varint().toInt()
        frames += type to bytes.copyOfRange(i, i + len)
        i += len
    }
    return frames
}

/**
 * An Extended CONNECT for [protocol] on [path], with [extra] fields, sent raw on a new stream of [quic]: no client-side
 * checks, so a request the Kuicksilver client refuses to send can reach the server. The stream stays open.
 *
 * The write sends the request itself (a stream's output flushes on every write). No flush follows: the server may already
 * have answered a malformed request with its 400 and a STOP_SENDING (H3_MESSAGE_ERROR), and a flush after that stop fails
 * with it although the request went out (seen on Windows in CI).
 */
internal suspend fun rawExtendedConnect(
    quic: io.kuicksilver.quic.QuicConnection,
    protocol: String,
    path: String,
    extra: List<Pair<String, String>>,
): io.kuicksilver.quic.QuicStream {
    val fields =
        listOf(
            ":method" to "CONNECT",
            ":protocol" to protocol,
            ":scheme" to "https",
            ":authority" to "server.test",
            ":path" to path,
        )
    val st = quic.openBidi()
    st.output.writeFully(rawHeadersFrame(rawFieldSection(fields + extra)))
    return st
}

/**
 * The code of the peer's STOP_SENDING for [st]: writes until the stop fails a write. Null when the writes failed for
 * another reason.
 */
internal suspend fun stopSendingCode(st: io.kuicksilver.quic.QuicStream): Long? {
    val failure =
        kotlin
            .runCatching {
                kotlinx.coroutines.withTimeout(5.seconds) {
                    while (true) {
                        st.output.writeFully(ByteArray(1024))
                        st.output.flush()
                    }
                }
            }.exceptionOrNull()
    return generateSequence(failure) { it.cause }
        .filterIsInstance<io.kuicksilver.quic.QuicException.StreamError.Stopped>()
        .firstOrNull()
        ?.code
}

internal suspend fun ByteReadChannel.readFullBody(): ByteArray {
    val out = kotlinx.io.Buffer()
    val b = ByteArray(16384)
    while (true) {
        val n = readAvailable(b, 0, b.size)
        if (n <
            0
        ) {
            break
        }
        out.write(b, 0, n)
    }
    closedCause?.let { throw it }
    return out.readByteArray()
}

/** HTTP/3 on the TLS connector's port, checked with the kuicksilver-http3 client. */
@OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
class ServerH3Test {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private suspend fun <T> h3(
        port: Int,
        block: suspend (Http3Connection) -> T,
    ): T {
        val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
        try {
            val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
            try {
                return block(c)
            } finally {
                c.close()
            }
        } finally {
            ep.close()
        }
    }

    private fun get(path: String = "/") = http3Request("GET", "server.test", path)

    @Test fun getOverH3() =
        h3ServerTest {
            val (server, port) =
                tlsServer {
                    routing {
                        get(
                            "/",
                        ) {
                            call.respondText(
                                "${call.request.httpVersion} ${call.request.local.scheme} ${call.request.local.method.value}",
                            )
                        }
                    }
                }
            try {
                h3(port) { c ->
                    val r = c.request(get())
                    assertEquals(200, r.status)
                    assertEquals("HTTP/3 https GET", r.body.readFullBody().decodeToString())
                    assertTrue(r.headers["content-type"]!!.startsWith("text/plain"))
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun postEchoLargeBody() =
        h3ServerTest {
            val payload = ByteArray(4 shl 20) { (it * 31).toByte() }
            val (server, port) = tlsServer { routing { post("/echo") { call.respondBytes(call.receive<ByteArray>()) } } }
            try {
                h3(port) { c ->
                    val r =
                        c.request(
                            http3Request("POST", "server.test", "/echo") {
                                body = ByteReadChannel(payload)
                            },
                        )
                    assertContentEquals(payload, r.body.readFullBody())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 9110 section 10.1.1 over HTTP/3: `Expect: 100-continue` with content gets an immediate interim 100 as the handler
     * starts, before it reads or answers. Before, HTTP/3 never sent it: the client held its content back until its own wait
     * ended.
     */
    @Test fun expectContinueGets100BeforeTheHandlerReads() =
        h3ServerTest {
            val answer = CompletableDeferred<Unit>()
            val (server, port) =
                tlsServer {
                    routing {
                        post("/deny") {
                            answer.await()
                            call.respondText("no", status = io.ktor.http.HttpStatusCode.Forbidden)
                        }
                    }
                }
            try {
                h3(port) { c ->
                    coroutineScope {
                        val interim = CompletableDeferred<Int>()
                        val content =
                            io.ktor.utils.io
                                .ByteChannel(autoFlush = true)
                        val response =
                            async {
                                c.request(
                                    http3Request("POST", "server.test", "/deny") {
                                        headers =
                                            io.kuicksilver.http3.Http3Headers
                                                .of("expect" to "100-continue", "content-length" to "2")
                                        body = content
                                        onInformational = { status, _ -> interim.complete(status) }
                                    },
                                )
                            }
                        assertEquals(100, kotlinx.coroutines.withTimeout(10.seconds) { interim.await() })
                        assertTrue(!answer.isCompleted, "the interim 100 before the handler answered")
                        content.writeFully("hi".encodeToByteArray())
                        content.flushAndClose()
                        answer.complete(Unit)
                        assertEquals(403, kotlinx.coroutines.withTimeout(10.seconds) { response.await() }.status)
                    }
                }
            } finally {
                answer.complete(Unit)
                server.stop(100, 500)
            }
        }

    @Test fun unknownLengthBodyOverH3HasNoTransferEncoding() =
        h3ServerTest {
            val (server, port) =
                tlsServer {
                    routing {
                        get(
                            "/",
                        ) { call.respondBytesWriter { repeat(100) { writeFully(ByteArray(30_000) { 7 }) } } }
                    }
                }
            try {
                h3(port) { c ->
                    val r = c.request(get())
                    assertNull(r.headers["transfer-encoding"])
                    assertNull(r.headers["connection"])
                    assertEquals(3_000_000, r.body.readFullBody().size)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** `te` is a request-only field (RFC 9110 section 10.1.4): the engine drops it from an HTTP/3 response like the other hop-by-hop fields. */
    @Test fun teStrippedFromH3Response() =
        h3ServerTest {
            val (server, port) =
                tlsServer {
                    routing {
                        get("/") {
                            call.response.header("TE", "trailers")
                            call.respondText("ok")
                        }
                    }
                }
            try {
                h3(port) { c ->
                    val r = c.request(get())
                    assertEquals(200, r.status)
                    assertNull(r.headers["te"])
                    assertEquals("ok", r.body.readFullBody().decodeToString())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 9110 section 10.1.1: `Expect: 100-continue` gets an interim 100 once the application reads the body, and the
     * client, which holds its content until then, completes; another expectation is answered 417.
     */
    @Test fun expectContinueGetsAnInterim100() =
        h3ServerTest {
            val (server, port) = tlsServer { routing { post("/") { call.respondText(call.receive<String>()) } } }
            try {
                h3(port) { c ->
                    val body =
                        io.ktor.utils.io
                            .ByteChannel()
                    val interim = ArrayList<Int>()
                    val r =
                        kotlinx.coroutines.withTimeout(10.seconds) {
                            c.request(
                                http3Request("POST", "server.test", "/") {
                                    headers =
                                        io.kuicksilver.http3.Http3Headers
                                            .of("expect" to "100-continue", "content-length" to "2")
                                    this.body = body
                                    onInformational = { status, _ ->
                                        interim += status
                                        // the content goes only after the 100
                                        body.writeFully("hi".encodeToByteArray())
                                        body.flushAndClose()
                                    }
                                },
                            )
                        }
                    assertEquals(listOf(100), interim)
                    assertEquals(200, r.status)
                    assertEquals("hi", r.body.readFullBody().decodeToString())
                    val other =
                        c.request(
                            http3Request("POST", "server.test", "/") {
                                headers =
                                    io.kuicksilver.http3.Http3Headers
                                        .of("expect" to "something-else", "content-length" to "2")
                                this.body = ByteReadChannel("hi")
                            },
                        )
                    assertEquals(417, other.status)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A request head over HTTP/3 that never completes is rejected (H3_REQUEST_REJECTED) at the engine's
     * `requestHeaderTimeout`, which bounds `Http3Settings.maxHeaderBlockTime` (10 s here, cut to 1 s), and the
     * connection still serves requests (RFC 9000 section 21.6, Slowloris).
     */
    @Test fun negative_unfinishedRequestHeadIsRejectedAtTheRequestHeadDeadline() =
        h3ServerTest {
            val (server, port) =
                tlsServer(configure = {
                    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                    requestHeaderTimeout = 1.seconds
                }) {
                    routing { get("/") { call.respondText("ok") } }
                }
            try {
                h3(port) { c ->
                    val st = c.quic.openBidi()
                    st.output.writeFully(byteArrayOf(0x01, 0x40, 0x64, 0x00, 0x00)) // HEADERS of 100 bytes, 2 of them sent
                    st.output.flush()
                    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                    val code = kotlinx.coroutines.withTimeout(10.seconds) { st.awaitSendStopped() }
                    assertEquals(io.kuicksilver.http3.Http3ErrorCode.REQUEST_REJECTED, code)
                    assertEquals(
                        "ok",
                        c
                            .request(get())
                            .body
                            .readFullBody()
                            .decodeToString(),
                    )
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 9110 section 8.6: a HEAD or 304 response MUST NOT carry a content-length other than the one a GET or a 200 would
     * have had. The application's value goes out alone, without Ktor's `content-length: 0` for the empty content.
     */
    @Test fun headAnd304KeepTheApplicationsLengthAlone() =
        h3ServerTest {
            val (server, port) =
                tlsServer {
                    routing {
                        route("/len", io.ktor.http.HttpMethod.Head) {
                            handle {
                                call.response.header("Content-Length", "1234")
                                call.respond(io.ktor.http.HttpStatusCode.OK)
                            }
                        }
                        get("/304") {
                            call.response.header("Content-Length", "1234")
                            call.respond(io.ktor.http.HttpStatusCode.NotModified)
                        }
                    }
                }
            try {
                fun lengths(h: io.kuicksilver.http3.Http3Headers): List<String> {
                    val out = ArrayList<String>()
                    for ((n, v) in h.fields) if (n == "content-length") out += v
                    return out
                }
                h3(port) { c ->
                    val head = c.request(http3Request("HEAD", "server.test", "/len"))
                    assertEquals(200, head.status)
                    assertEquals(listOf("1234"), lengths(head.headers))
                    val notModified = c.request(get("/304"))
                    assertEquals(304, notModified.status)
                    assertEquals(listOf("1234"), lengths(notModified.headers))
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** HEAD, 204 and 304 carry no content (RFC 9110 sections 9.3.2, 15.3.5, 15.4.5): no DATA frame leaves the server, HEAD keeps content-length. */
    @Test fun headAnd204And304SendNoData() =
        h3ServerTest {
            val (server, port) =
                tlsServer {
                    routing {
                        route("/h", io.ktor.http.HttpMethod.Head) { handle { call.respondText("body") } }
                        get("/204") { call.respondText("body", status = io.ktor.http.HttpStatusCode.NoContent) }
                        get("/304") { call.respondText("body", status = io.ktor.http.HttpStatusCode.NotModified) }
                    }
                }
            try {
                h3(port) { c ->
                    val head = c.request(http3Request("HEAD", "server.test", "/h"))
                    assertEquals(200, head.status)
                    assertEquals("4", head.headers["content-length"])
                    assertEquals(0, head.body.readFullBody().size)
                    for (status in listOf(204, 304)) {
                        val r = c.request(get("/$status"))
                        assertEquals(status, r.status)
                        assertEquals(0, r.body.readFullBody().size)
                        // RFC 9110 section 8.6: never on a 204; on a 304 only the length a 200 would have (here the body's)
                        assertEquals(if (status == 204) null else "4", r.headers["content-length"], "$status")
                    }
                    // the raw stream: HEADERS, then FIN, no DATA frame
                    for ((method, path) in listOf("HEAD" to "/h", "GET" to "/204", "GET" to "/304")) {
                        val types = rawFrameTypes(c.quic, method, path)
                        assertTrue(types.isNotEmpty() && 0L !in types, "$method $path sent frames $types")
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** Sends [method] [path] on a fresh bidirectional stream with a hand-made static-free QPACK section; returns the response's frame types. */
    private suspend fun rawFrameTypes(
        quic: io.kuicksilver.quic.QuicConnection,
        method: String,
        path: String,
    ): List<Long> {
        val block = rawFieldSection(listOf(":method" to method, ":scheme" to "https", ":authority" to "server.test", ":path" to path))
        val st = quic.openBidi()
        st.sendRawRequest(block)
        return rawFrames(st.input.readFullBody()).map { it.first }
    }

    /**
     * What a server on port 0 asked for, and the ports a test refuses it. The refusals are thrown by the test, not left to
     * what the host's ports look like; [why] shows them all, with the host's own.
     */
    private class PairBinds(
        val log: CapturedLog = CapturedLog(),
    ) {
        /** The numbers the server chose itself. */
        val chosen = ArrayList<Int>()

        /** The numbers asked for, by side; 0 where the OS picks. */
        val udp = ArrayList<Int>()
        val tcp = ArrayList<Int>()

        /** The endpoints bound with their number picked by the OS (UDP first). */
        val udpFirst = ArrayList<Http3Endpoint>()

        fun refuse(
            side: String,
            port: Int,
        ): Nothing = throw kotlinx.io.IOException("test: no $side twin")

        /** Binds as the server does unless [refuseUdp] or [refuseTcp] throws, both called with the number asked for. */
        fun install(
            to: KuicksilverApplicationEngine.Configuration,
            refuseUdp: suspend (Int) -> Unit = {},
            refuseTcp: suspend (Int) -> Unit = {},
        ) {
            val pick = to.pairPort
            to.pairPort = { pick().also { chosen += it } }
            val bindTcp = to.tcpBind
            to.tcpBind = { selector, host, port ->
                tcp += port
                refuseTcp(port)
                bindTcp(selector, host, port)
            }
            val bindUdp = to.http3Bind
            to.http3Bind = { a, c, s ->
                udp += a.port
                refuseUdp(a.port)
                bindUdp(a, c, s).also { if (a.port == 0) udpFirst += it }
            }
        }

        val why: String
            get() = "asked TCP $tcp, UDP $udp, chose $chosen; ${log.debugs.filter { "another TCP + UDP pair" in it }} ${log.lines}"
    }

    /** HTTP/1.1 on [port] names HTTP/3 on the same number, and HTTP/3 answers there. */
    private suspend fun assertServesHttp3(port: Int) {
        val resp = rawHttp(port, "GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n")
        assertTrue(resp.contains("Alt-Svc: h3=\":$port\""), resp)
        h3(port) { c -> assertEquals(200, c.request(get()).status) }
    }

    /**
     * `port = 0`: the UDP twin of the port the OS gave TCP may be taken. The hook occupies it before the first HTTP/3 bind,
     * so that bind fails for real; the server retries the pair and serves h3 and Alt-Svc on one new number. Other
     * processes hold UDP ports too (a parallel test run opens hundreds), so a later pair may also be refused: the contract
     * is "the taken port is skipped, within the budget", not an exact attempt count.
     */
    @Test fun ephemeralPortRetriesWhenUdpTwinIsTaken() =
        h3ServerTest {
            val binds = PairBinds()
            var held: DatagramIo? = null
            var taken = 0
            val (server, port) =
                tlsServer(configure = {
                    binds.install(this, refuseUdp = {
                        if (taken == 0) {
                            taken = it
                            // already held by another process: the bind that follows fails all the same
                            held = runCatching { DatagramIo.open(InetSocketAddress("127.0.0.1", it)) }.getOrNull()
                        }
                    })
                }, log = binds.log) { routing { get("/") { call.respondText("ok") } } }
            try {
                assertTrue(taken != 0 && binds.udp.first() == taken && binds.udp.getOrNull(1) == 0, binds.why)
                assertTrue(port != taken && binds.tcp.size <= EPHEMERAL_PAIR_ATTEMPTS, binds.why)
                assertServesHttp3(port)
            } finally {
                server.stop(100, 500)
                held?.close()
            }
        }

    /**
     * Every UDP twin of a port the OS gives TCP is taken: what the Windows runner did to a busy test run (CI 40645584772,
     * two ktor-client HTTP/3 tests timed out connecting to a server that served HTTP/1.1 only). Windows hands out TCP ports
     * one after the other, so each TCP-first retry lands on the next number, and a run of UDP ports held by other sockets
     * refuses them all. The server asks the OS for a UDP port next, and TCP takes that number; where the host refuses that
     * twin too, a later attempt serves.
     */
    @Test fun ephemeralPortServesHttp3WhenEveryTcpTwinIsTaken() =
        h3ServerTest {
            val binds = PairBinds()
            val (server, port) =
                tlsServer(configure = {
                    binds.install(this, refuseUdp = { if (it != 0 && it !in binds.chosen) binds.refuse("UDP", it) })
                }, log = binds.log) { routing { get("/") { call.respondText("ok") } } }
            try {
                assertEquals(0, binds.udp[1], binds.why)
                assertEquals(
                    listOf(
                        0,
                        binds.udpFirst
                            .first()
                            .localAddress.port,
                    ),
                    binds.tcp.take(2),
                    binds.why,
                )
                assertTrue(
                    port in binds.chosen || port ==
                        binds.udpFirst
                            .last()
                            .localAddress.port,
                    binds.why,
                )
                assertServesHttp3(port)
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The twins of every number the OS picks are refused, TCP's and UDP's, all through the budget: the Windows runner again
     * (run 52735821066), where it handed out both kinds one after the other and all sixteen attempts failed. The server
     * then serves on a number it chose itself, the first that the test lets through: the fourth.
     */
    @Test fun ephemeralPortServesHttp3WhenEveryNumberTheOsPicksIsRefused() =
        h3ServerTest {
            val binds = PairBinds()
            val refuse = { side: String, port: Int ->
                if (port != 0 && (port !in binds.chosen || binds.chosen.size < 4)) binds.refuse(side, port)
            }
            val (server, port) =
                tlsServer(configure = {
                    // the first two chosen numbers are refused for TCP, the third for UDP
                    binds.install(
                        this,
                        refuseUdp = { refuse("UDP", it) },
                        refuseTcp = { if (it !in binds.chosen || binds.chosen.size < 3) refuse("TCP", it) },
                    )
                }, log = binds.log) { routing { get("/") { call.respondText("ok") } } }
            try {
                assertTrue(port in binds.chosen && binds.chosen.size >= 4, "serving $port; ${binds.why}")
                assertTrue(binds.chosen.all { it in PAIR_PORTS }, binds.why)
                // the pairs that failed are gone: closed and joined, so joining again does not wait
                for (e in binds.udpFirst) assertTrue(isReleased(e), "UDP ${e.localAddress.port} is not released; ${binds.why}")
                assertServesHttp3(port)
            } finally {
                server.stop(100, 500)
            }
        }

    /** Whether [endpoint] is closed and its sockets released: its closeAndJoin then returns without suspending. */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun isReleased(endpoint: Http3Endpoint): Boolean =
        coroutineScope {
            launch(start = CoroutineStart.UNDISPATCHED) { endpoint.closeAndJoin() }.isCompleted
        }

    /**
     * The UDP-first pair loses its TCP twin: the engine closes that endpoint and waits until its socket is released before
     * the next attempt, and a later pair serves h3. The first UDP twin and the TCP twin are refused by the test.
     *
     * The release is read from the endpoint itself when the next attempt begins (its TCP bind): its `closeAndJoin` returns
     * without suspending only when the engine already closed it and its loops released their sockets. The port is then bound
     * once at that same moment, as the end-to-end proof that the OS freed it: nothing of the engine or of this test bound a
     * port since the release, so no number the OS hands out at random can be this one yet.
     */
    @Test fun ephemeralPortUdpFirstPairWhoseTcpTwinIsTakenIsReleased() =
        h3ServerTest {
            val binds = PairBinds()
            var releasedBeforeNextPair: Boolean? = null
            var rebound: Result<Unit>? = null
            val (server, port) =
                tlsServer(configure = {
                    binds.install(
                        this,
                        refuseUdp = { if (binds.udp.size == 1) binds.refuse("UDP", it) },
                        refuseTcp = {
                            when (binds.tcp.size) {
                                2 -> {
                                    binds.refuse("TCP", it)
                                }

                                3 -> {
                                    val failed = binds.udpFirst.single()
                                    releasedBeforeNextPair = isReleased(failed)
                                    rebound = runCatching { DatagramIo.open(failed.localAddress).close() }
                                }
                            }
                        },
                    )
                }, log = binds.log) { routing { get("/") { call.respondText("ok") } } }
            try {
                val failed =
                    binds.udpFirst
                        .first()
                        .localAddress.port
                assertEquals(listOf(0, failed), binds.tcp.take(2), binds.why)
                val warnings =
                    binds.log.lines
                        .filter { it.level == "WARN" }
                        .map { it.message }
                assertTrue(warnings.none { "was not released" in it }, "the release of UDP $failed timed out: $warnings")
                assertEquals(true, releasedBeforeNextPair, "UDP $failed not released when the next pair was tried; ${binds.why}")
                val again = assertNotNull(rebound, binds.why)
                assertTrue(
                    again.isSuccess,
                    "UDP $failed not bindable when the next pair was tried: ${again.exceptionOrNull()}; ${binds.why}",
                )
                assertServesHttp3(port)
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * With port 0 and several endpoint loops on the port (`http3 { endpoint { loops = 2 } }`: a socket per loop with SO_REUSEPORT on Linux
     * and Android, one shared socket elsewhere), a UDP twin in use is retried like any taken port and HTTP/3 is still served
     * (review of 19e3f88b: ksl's refused bind was a KslException, which the engine now takes for a configuration error, so
     * such a start failed). Every platform with a QUIC server serves it since 0.3.0.
     */
    @Test fun ephemeralPortWithSeveralUdpSocketsRetriesATakenTwin() =
        h3ServerTest {
            val selector = SelectorManager(kotlinx.coroutines.Dispatchers.IO)
            val held = ArrayList<io.ktor.network.sockets.BoundDatagramSocket>()
            val tried = ArrayList<Int>()
            val log = CapturedLog()
            try {
                val (server, port) =
                    tlsServer(configure = {
                        http3 { endpoint { loops = 2 } }
                        http3Bind = { a, c, st ->
                            tried += a.port
                            if (tried.size ==
                                1
                            ) {
                                held +=
                                    io.ktor.network.sockets
                                        .aSocket(selector)
                                        .udp()
                                        .bind(InetSocketAddress("127.0.0.1", a.port))
                            }
                            Http3Endpoint.bind(a, c, st)
                        }
                    }, log = log) { routing { get("/") { call.respondText("ok") } } }
                try {
                    val resp = rawHttp(port, "GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n")
                    val noReusePort = log.lines.any { "SO_REUSEPORT" in it.message || "accelerated transport" in it.message }
                    assertTrue(!noReusePort, "several loops refused: ${log.lines}")
                    assertTrue(tried.size >= 2, "tried $tried")
                    assertTrue(resp.contains("Alt-Svc: h3=\":$port\""), "no HTTP/3 after a taken twin: $resp")
                } finally {
                    server.stop(100, 500)
                }
            } finally {
                held.forEach { it.close() }
                selector.close()
            }
        }

    /**
     * No free twin within [EPHEMERAL_PAIR_ATTEMPTS] pairs: exactly that many tries, by all three ways to pick a number, then
     * HTTP/1.1 alone, no Alt-Svc, and a warning that names the refused numbers and the error of each.
     */
    @Test fun ephemeralPortGivesUpHttp3AfterTheBudget() =
        h3ServerTest {
            val binds = PairBinds()
            val (server, port) =
                tlsServer(configure = {
                    binds.install(
                        this,
                        refuseUdp = { if (it != 0) binds.refuse("UDP", it) },
                        refuseTcp = { if (it != 0) binds.refuse("TCP", it) },
                    )
                }, log = binds.log) { routing { get("/") { call.respondText("ok") } } }
            try {
                assertEquals(EPHEMERAL_PAIR_ATTEMPTS + 1, binds.tcp.size, "one TCP bind a pair, and the last; ${binds.why}")
                assertEquals(listOf(6, 5, 5), listOf(binds.udp.count { it != 0 }, binds.udpFirst.size, binds.chosen.size), binds.why)
                binds.log.assertLogged("WARN", "HTTP/3 is not served: no TCP + UDP pair free on one port number")
                val warning =
                    binds.log.lines
                        .single { "no TCP + UDP pair" in it.message }
                        .message
                val refused = mapOf("UDP" to binds.udp.filter { it != 0 }, "TCP" to binds.tcp.filter { it != 0 })
                assertEquals(EPHEMERAL_PAIR_ATTEMPTS, refused.values.sumOf { it.size }, binds.why)
                for ((side, ports) in refused) {
                    val named = Regex("$side ([0-9, ]+): \\S*IOException: test: no $side twin").find(warning)
                    assertEquals(ports.joinToString(), named?.groupValues?.get(1), "$side is not told of in: $warning")
                }
                for (e in binds.udpFirst) assertTrue(isReleased(e), "UDP ${e.localAddress.port} is not released; ${binds.why}")
                val resp = rawHttp(port, "GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n")
                assertTrue(resp.endsWith("ok") && !resp.contains("Alt-Svc"), resp)
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * With `port = 0` only a failure to bind is a reason to try another pair (review 2026-10-28 last3 R2): an HTTP/3
     * configuration the endpoint refuses fails the start at the first attempt, as with a fixed port, instead of being
     * tried [EPHEMERAL_PAIR_ATTEMPTS] times and then dropped for HTTP/1.1 with a warning.
     */
    @Test fun negative_ephemeralPortDoesNotRetryAConfigurationError() =
        h3ServerTest {
            val refusals: List<() -> Throwable> =
                listOf(
                    { IllegalArgumentException("the server TLS configuration must offer ALPN \"h3\"") },
                    // a native-layer failure (loading, ABI, OpenSSL internals) is no taken port either (review NIT)
                    {
                        io.kuicksilver.native.KslException
                            .Internal(0, 0, "ksl: the context refused the identity")
                    },
                )
            for (refusal in refusals) {
                val tried = ArrayList<Int>()
                val failure =
                    assertFails {
                        tlsServer(configure = {
                            http3Bind = { a, _, _ ->
                                tried += a.port
                                throw refusal()
                            }
                        }) { routing { get("/") { call.respondText("ok") } } }.first.stop(100, 500)
                    }
                assertEquals(1, tried.size, "tried $tried ($failure)")
                val expected = refusal()::class
                assertTrue(
                    generateSequence(failure) { it.cause }.any { expected.isInstance(it) },
                    "the start failed with $failure, not with the configuration error",
                )
            }
        }

    @Test fun altSvcOnH1Responses() =
        h3ServerTest {
            val (server, port) = tlsServer { routing { get("/") { call.respondText("ok") } } }
            try {
                val resp = rawHttp(port, "GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n")
                assertTrue(resp.contains("Alt-Svc: h3=\":$port\"; ma=86400"), resp)
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun altSvcDisabled() =
        h3ServerTest {
            val (server, port) = tlsServer(configure = { http3 { altSvc = false } }) { routing { get("/") { call.respondText("ok") } } }
            try {
                val resp = rawHttp(port, "GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n")
                assertTrue(!resp.contains("Alt-Svc"), resp)
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun appAltSvcNotOverwritten() =
        h3ServerTest {
            val (server, port) =
                tlsServer {
                    routing {
                        get("/") {
                            call.response.header("Alt-Svc", "clear")
                            call.respondText("ok")
                        }
                    }
                }
            try {
                val resp = rawHttp(port, "GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n")
                assertTrue(resp.contains("Alt-Svc: clear") && !resp.contains("h3="), resp)
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun hundredRequestsOneConnection() =
        h3ServerTest {
            val (server, port) = tlsServer { routing { get("/{n}") { call.respondText("n=${call.parameters["n"]}") } } }
            try {
                h3(port) { c ->
                    val bodies =
                        coroutineScope {
                            (0 until 100)
                                .map { i ->
                                    async {
                                        c
                                            .request(get("/$i"))
                                            .body
                                            .readFullBody()
                                            .decodeToString()
                                    }
                                }.awaitAll()
                        }
                    assertEquals(
                        (
                            0 until
                                100
                        ).map { "n=$it" },
                        bodies,
                    )
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun h3ResponseHeadersAreLowercase() =
        h3ServerTest {
            val (server, port) =
                tlsServer {
                    routing {
                        get("/") {
                            call.response.header("X-Custom-Header", "v")
                            call.respondText("ok")
                        }
                    }
                }
            try {
                h3(port) { c -> assertEquals("v", c.request(get()).headers["x-custom-header"]) }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * `stop(grace, timeout)` is honoured for HTTP/3 too: the call in flight (held until the client saw GOAWAY) finishes,
     * and the stop returns once it is done, within 10 s of its end against a grace period of 30 s.
     */
    @Test fun stopWaitsForInFlightH3Call() =
        h3ServerTest {
            val arrived = CompletableDeferred<Unit>()
            val release = CompletableDeferred<Unit>()
            val (server, port) =
                tlsServer {
                    routing {
                        get("/slow") {
                            arrived.complete(Unit)
                            release.await()
                            call.respondText("done")
                        }
                    }
                }
            val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
            try {
                val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                try {
                    coroutineScope {
                        val response = async { c.request(get("/slow")) }
                        kotlinx.coroutines.withTimeout(10.seconds) { arrived.await() }
                        val stop = async { server.stopSuspend(30_000, 40_000) }
                        // the stop began: the client got GOAWAY, and the stop cannot have returned with the call held
                        kotlinx.coroutines.withTimeout(10.seconds) { c.goAwayReceived.first { it != null } }
                        assertFalse(stop.isCompleted, "the stop returned with a call in flight")
                        release.complete(Unit)
                        val r = response.await()
                        assertEquals(200, r.status)
                        assertEquals("done", r.body.readFullBody().decodeToString())
                        val t0 =
                            kotlin.time.TimeSource.Monotonic
                                .markNow()
                        kotlinx.coroutines.withTimeout(40.seconds) { stop.await() }
                        assertTrue(t0.elapsedNow() < 10.seconds, "the stop returned ${t0.elapsedNow()} after the call's end")
                    }
                } finally {
                    c.close()
                }
            } finally {
                ep.close()
                runCatching { server.stop(100, 500) }
            }
        }

    /** GOAWAY reaches every connection at once, not one per 2×RTT; the in-flight calls all finish within the grace period. */
    @Test fun stopSendsGoAwayToAllConnectionsAtOnce() =
        h3ServerTest {
            val clients = 100
            val arrived = kotlin.concurrent.atomics.AtomicInt(0)
            val (server, port) =
                tlsServer {
                    routing {
                        get("/slow") {
                            arrived.addAndFetch(1)
                            kotlinx.coroutines.delay(600)
                            call.respondText("done")
                        }
                    }
                }
            val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
            val conns = ArrayList<Http3Connection>()
            try {
                repeat(clients) { conns += ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3"))) }
                coroutineScope {
                    val responses =
                        conns.map { c ->
                            async {
                                c.request(get("/slow")).let { r ->
                                    r.status to
                                        r.body.readFullBody().decodeToString()
                                }
                            }
                        }
                    kotlinx.coroutines.withTimeout(20.seconds) { while (arrived.load() < clients) kotlinx.coroutines.delay(10) }
                    val t0 =
                        kotlin.time.TimeSource.Monotonic
                            .markNow()
                    // the grace period covers the calls' 600 ms, the server's 50 ms between its two GOAWAYs and the ~200 ms it
                    // gives the last responses before closing; on a coarse timer that is over 1 s (seen 1.02-1.25 s on a loaded
                    // macOS host, every run), and the deadline then cuts responses still in flight
                    val stop = async(kotlinx.coroutines.Dispatchers.Default) { server.stop(5000, 8000) }
                    kotlinx.coroutines.withTimeout(
                        20.seconds,
                    ) { while (conns.any { it.goAwayReceived.value == null }) kotlinx.coroutines.delay(5) }
                    val allSawGoAway = t0.elapsedNow()
                    assertEquals(List(clients) { 200 to "done" }, responses.awaitAll())
                    stop.await()
                    // at once is one round of the server's 50 ms wait between its two GOAWAYs (~200 ms on a coarse timer, up to
                    // 406 ms seen); one connection after another would be 100 such rounds, 5 s even on an idle host
                    assertTrue(allSawGoAway < 2_500.milliseconds, "every client saw GOAWAY after $allSawGoAway")
                }
            } finally {
                conns.forEach { it.close() }
                ep.close()
                runCatching { server.stop(100, 500) }
            }
        }

    /**
     * A server and a QUIC connection to it with ALPN h3 that sends nothing and never closes (an idle browser connection),
     * returned once the server registered it (its `connectionOpened`, which follows the registration a stop reads).
     */
    private suspend fun serverWithAnIdleH3Client(endpoint: QuicEndpoint): Triple<Server, Int, io.kuicksilver.quic.QuicConnection> {
        val opened = CompletableDeferred<Unit>()
        val (server, port) =
            tlsServer({
                observability {
                    eventListener =
                        object : KuicksilverServerEventListener() {
                            override fun connectionOpened(
                                protocol: io.ktor.http.HttpProtocolVersion,
                                remote: InetSocketAddress?,
                            ) {
                                if (protocol == io.ktor.http.HttpProtocolVersion.HTTP_3_0) opened.complete(Unit)
                            }
                        }
                }
            }) { routing { get("/") { call.respondText("ok") } } }
        val c =
            endpoint.connect(
                InetSocketAddress("127.0.0.1", port),
                QuicClientConfig.Builder(ServerFixtures.clientTls(alpn = listOf("h3"))).build(),
            )
        kotlinx.coroutines.withTimeout(10.seconds) { opened.await() }
        return Triple(server, port, c)
    }

    /**
     * A client that keeps its idle HTTP/3 connection open after the stop's GOAWAY (a browser, curl; a Kuicksilver client
     * closes it) was closed by the server only three seconds after the final GOAWAY, so a stop with a shorter grace period
     * (Ktor's `stop(500, 500)`, `stop(1000, 2000)`) always ran out its grace and cut every connection left instead of
     * draining it. The wait the stop hands each connection is now a quarter of the grace period: checked on what the stop
     * passes, not on how long a loaded host takes to stop (a Windows VM ran out a 2.5 s grace period with it).
     */
    @Test fun aStopGivesAnIdleClientAQuarterOfTheGracePeriod() =
        h3ServerTest {
            val idle = QuicEndpoint.bind(InetSocketAddress("127.0.0.1", 0))
            val (server, _, _) = serverWithAnIdleH3Client(idle)
            val fallbacks = kotlinx.coroutines.flow.MutableStateFlow(emptyList<kotlin.time.Duration>())
            server.engine.stopGoAwayFallbackForTest = { d -> fallbacks.update { it + d } }
            try {
                server.engine.stopSuspend(2500, 4000)
                assertEquals(listOf(625.milliseconds), fallbacks.value)
            } finally {
                server.engine.stopGoAwayFallbackForTest = null
                idle.close()
                runCatching { server.stop(100, 500) }
            }
        }

    /**
     * With that wait the stop ends gracefully with an idle client: the server closes the connection itself, with
     * H3_NO_ERROR, before the grace period ran out. The grace period (10 s, a 2.5 s wait) leaves a slow host room.
     */
    @Test fun aStopEndsGracefullyWithAnIdleClient() =
        h3ServerTest {
            val idle = QuicEndpoint.bind(InetSocketAddress("127.0.0.1", 0))
            val (server, _, c) = serverWithAnIdleH3Client(idle)
            try {
                server.engine.stopSuspend(10_000, 12_000)
                assertFalse(server.engine.stopWasForcedForTest, "the stop ran out its grace period")
                val closed = kotlinx.coroutines.withTimeout(10.seconds) { c.closed.await() }
                val end = assertIs<QuicException.ConnectionLost.ApplicationClosed>(closed)
                assertEquals(io.kuicksilver.quic.Initiator.Peer, end.initiator)
                assertEquals(0x100L, end.code) // H3_NO_ERROR
            } finally {
                idle.close()
                runCatching { server.stop(100, 500) }
            }
        }

    /**
     * A client whose transport parameters allow fewer than the three unidirectional streams HTTP/3 needs (RFC 9114 section
     * 6.2), connected and silent, held the HTTP/3 accept loop: no later client was served (0.2.1 review).
     */
    @Test fun negative_clientWithoutUniStreamCreditDoesNotStopAccepting() =
        h3ServerTest {
            val (server, port) = tlsServer { routing { get("/") { call.respondText("ok") } } }
            val stuck = QuicEndpoint.bind(InetSocketAddress("127.0.0.1", 0))
            try {
                stuck.connect(
                    InetSocketAddress("127.0.0.1", port),
                    QuicClientConfig
                        .Builder(ServerFixtures.clientTls(alpn = listOf("h3")))
                        .apply { quic = quicConfig { expert { maxUniStreams = 2 } } }
                        .build(),
                )
                kotlinx.coroutines.withTimeout(15.seconds) {
                    h3(port) { c ->
                        val r = c.request(get())
                        assertEquals(200, r.status)
                        assertEquals("ok", r.body.readFullBody().decodeToString())
                    }
                }
            } finally {
                stuck.close()
                server.stop(100, 500)
            }
        }

    /**
     * Without `:authority` (allowed for a scheme without a mandatory authority, RFC 9114 section 4.3.1) `serverHost` is the
     * local address as an authority writes it: an IPv6 literal in brackets (RFC 3986 section 3.2.2).
     */
    @Test fun serverHostWithoutAuthorityIsBracketedIpv6() =
        h3ServerTest {
            // the host is asked, not the server: its start failing is this test's failure
            if (!ipv6LoopbackAvailable(udp = true)) {
                return@h3ServerTest io.kuicksilver.ktor.server.contract
                    .skipTest("needs an IPv6 loopback")
            }
            val (server, port) =
                tlsServer(connector = { host = "::1" }) {
                    routing {
                        get("/") {
                            val l = call.request.local
                            call.respondText("${l.serverHost}|${l.localHost}|${l.remoteHost}")
                        }
                    }
                }
            try {
                val ep = Http3Endpoint.bind(InetSocketAddress("::1", 0))
                try {
                    val c = ep.connect(InetSocketAddress("::1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                    try {
                        val r = c.request(http3Request("GET", null, "/") { scheme = "foo" })
                        assertEquals(200, r.status)
                        assertEquals("[::1]|::1|::1", r.body.readFullBody().decodeToString())
                    } finally {
                        c.close()
                    }
                } finally {
                    ep.close()
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * `call.request.local.scheme` is the request's `:scheme`, and `serverPort` without a port in `:authority` is that
     * scheme's default port: an `http` request over HTTP/3 (RFC 9114 section 3.1.2, a gateway or an origin that is
     * authoritative for it) was reported as `https` on port 443.
     */
    @Test fun schemeAndDefaultPortFollowTheRequest() =
        h3ServerTest {
            val (server, port) =
                tlsServer {
                    routing { get("/") { call.respondText("${call.request.local.scheme} ${call.request.local.serverPort}") } }
                }
            try {
                h3(port) { c ->
                    // a scheme is case-insensitive and reaches the application lowercase (RFC 3986 sections 3.1, 6.2.2.1)
                    for ((scheme, expected) in listOf(
                        "http" to "http 80",
                        "https" to "https 443",
                        "HTTP" to "http 80",
                        "hTtPs" to "https 443",
                    )) {
                        val r = c.request(http3Request("GET", "server.test", "/") { this.scheme = scheme })
                        assertEquals(expected, r.body.readFullBody().decodeToString())
                    }
                    val r = c.request(http3Request("GET", "server.test:8443", "/") { this.scheme = "http" })
                    assertEquals("http 8443", r.body.readFullBody().decodeToString())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The `Host` the application sees is `uri-host [ ":" port ]` (RFC 9110 section 7.2): the userinfo a scheme other than
     * http and https lets `:authority` carry is not part of it, and http and https in any case refuse it (RFC 9114 section
     * 4.3.1, RFC 3986 section 3.1), the client already.
     */
    @Test fun negative_noUserinfoReachesTheApplicationsHost() =
        h3ServerTest {
            val (server, port) =
                tlsServer {
                    routing {
                        get(
                            "/",
                        ) {
                            call.respondText(
                                "${call.request.headers["Host"]}|${call.request.local.serverHost}|${call.request.local.scheme}",
                            )
                        }
                    }
                }
            try {
                h3(port) { c ->
                    val r = c.request(http3Request("GET", "u:p@server.test", "/") { scheme = "ftp" })
                    assertEquals("server.test|server.test|ftp", r.body.readFullBody().decodeToString())
                    val port8443 = c.request(http3Request("GET", "u@server.test:8443", "/") { scheme = "FTP" })
                    assertEquals("server.test:8443|server.test|ftp", port8443.body.readFullBody().decodeToString())
                    for (s in listOf("HTTPS", "Http", "hTtPs")) {
                        assertFailsWith<IllegalArgumentException>(s) {
                            c.request(http3Request("GET", "user:pw@server.test", "/") { scheme = s })
                        }
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** Split `cookie` fields are one header for the application (RFC 9114 section 4.2.1). */
    @Test fun cookieCrumbsAreJoined() =
        h3ServerTest {
            val (server, port) =
                tlsServer {
                    routing { get("/") { call.respondText("${call.request.headers["Cookie"]}|${call.request.cookies["b"]}") } }
                }
            try {
                h3(port) { c ->
                    val r =
                        c.request(
                            http3Request("GET", "server.test", "/") {
                                headers =
                                    io.kuicksilver.http3.Http3Headers
                                        .of("cookie" to "a=1", "cookie" to "b=2")
                            },
                        )
                    assertEquals("a=1; b=2|2", r.body.readFullBody().decodeToString())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** Ktor allows optional whitespace around a header value; HTTP/3 does not carry it. The value is trimmed instead of hanging the stream. */
    @Test fun headerWithTrailingSpaceDoesNotHang() =
        h3ServerTest {
            val (server, port) =
                tlsServer {
                    routing {
                        get("/") {
                            call.response.header("X-A", "v ")
                            call.respondText("ok")
                        }
                    }
                }
            try {
                h3(port) { c ->
                    val r = kotlinx.coroutines.withTimeout(5.seconds) { c.request(get()) }
                    assertEquals(200, r.status)
                    assertEquals("v", r.headers["x-a"])
                    assertEquals("ok", r.body.readFullBody().decodeToString())
                }
            } finally {
                server.stop(100, 500)
            }
        }
}
