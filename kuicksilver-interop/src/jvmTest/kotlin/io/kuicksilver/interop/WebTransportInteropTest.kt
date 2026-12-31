// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.interop

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.WebTransportException
import io.kuicksilver.http3.WebTransportSession
import io.kuicksilver.http3.acceptWebTransport
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.webTransport
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.tls.TlsIdentity
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.tlsConfig
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.nio.file.Files
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** The runner's `webtransport` suite over loopback, our server against our client: each case as the runner hands it to the two sides. */
class WebTransportInteropTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()
    private fun identity() = TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())
    private fun dir(name: String): File = Files.createTempDirectory(name).toFile()

    /** The two sides' folders, as the runner mounts them. */
    private inner class Sides { val serverWww = dir("swww"); val serverDownloads = dir("sdl"); val clientWww = dir("cwww"); val clientDownloads = dir("cdl") }

    /** Runs a case: [server] and [client] are the names the runner gives each side; `<endpoint>/<file>` paths in [requests] go to the side that asks. */
    private suspend fun run(sides: Sides, server: String, client: String, requests: List<String>, serverProtocols: String = "proto", clientProtocols: String = "proto"): Int {
        val send = server.startsWith("transfer-")
        val srv = WebTransportInteropServer.start(identity(), 0, assertNotNull(WebTransportCase.of(server, WebTransportCase.Role.Server)), WebTransportCase.words(serverProtocols),
            if (send) requests else emptyList(), sides.serverWww.path, sides.serverDownloads.path, host = "127.0.0.1")
        return assertNotNull(srv).use {
            val urls = (if (send) requests.map { r -> r.substringBefore('/') }.distinct() else requests).joinToString(" ") { r -> "https://127.0.0.1:${srv.port}/$r" }
            val code = Interop.run(mapOf("ROLE" to "client", "TESTCASE" to client, "PROTOCOLS" to clientProtocols, "REQUESTS" to urls, "WWW" to sides.clientWww.path, "DOWNLOADS" to sides.clientDownloads.path))
            if (send && code == 0) withTimeout(20.seconds) { srv.finished.await() } // the server's process may end then
            assertEquals(1, srv.connectionsAccepted, "one QUIC handshake")
            code
        }
    }
    private fun files(root: File, endpoint: String, sizes: List<Int>): Map<String, ByteArray> {
        val d = File(root, endpoint).also { it.mkdirs() }
        return sizes.withIndex().associate { (i, size) -> "file-$i.bin" to ByteArray(size) { b -> (b * 31 + i).toByte() } }.onEach { (n, b) -> File(d, n).writeBytes(b) }
    }
    private fun transfer(by: String, sizes: List<Int>) = runBlocking {
        for (direction in listOf("receive", "send")) {
            val sides = Sides(); val receive = direction == "receive"
            val files = files(if (receive) sides.serverWww else sides.clientWww, "some-endpoint", sizes)
            val name = "transfer-$by-$direction"
            assertEquals(0, run(sides, if (receive) "transfer" else name, if (receive) name else "transfer", files.keys.map { "some-endpoint/$it" }), name)
            val got = File(if (receive) sides.clientDownloads else sides.serverDownloads, "some-endpoint")
            assertEquals(files.keys, got.list()!!.toSet(), name)
            for ((n, b) in files) assertContentEquals(b, File(got, n).readBytes(), "$name $n")
        }
    }
    // the runner's sizes: together above the session's first data credit
    private val streamSizes = listOf(100 shl 10, 500 shl 10, 250 shl 10, 1 shl 20, 2 shl 20)
    @Test fun unidirectionalTransfersBothWays() = transfer("unidirectional", streamSizes)
    @Test fun bidirectionalTransfersBothWays() = transfer("bidirectional", streamSizes + 0)
    @Test fun datagramTransfersBothWays() = transfer("datagram", List(200) { 600 + 2 * it })

    /** The 200 requests of the runner may all be here before the session is read. */
    @Test fun aSessionHoldsTheRunnersRequests() = assertTrue(WebTransportCase.quic.datagramReceiveQueue >= 200)

    @Test fun handshakeCaseSavesTheClientsFirstSharedProtocolOnBothSides() = runBlocking {
        val sides = Sides()
        assertEquals(0, run(sides, "handshake", "handshake", listOf("ep"), serverProtocols = "s1 shared-b s2 shared-a", clientProtocols = "c1 shared-a c2 shared-b"))
        assertEquals("shared-a", File(sides.clientDownloads, "negotiated_protocol.txt").readText()); assertEquals("shared-a", File(sides.serverDownloads, "negotiated_protocol.txt").readText())
    }
    @Test fun negative_handshakeWithoutASharedProtocolFails() = runBlocking {
        val sides = Sides()
        assertEquals(1, run(sides, "handshake", "handshake", listOf("ep"), serverProtocols = "a", clientProtocols = "b"))
        assertEquals("", File(sides.clientDownloads, "negotiated_protocol.txt").readText())
    }
    @Test fun aSessionForEachEndpointOnOneConnection() = runBlocking {
        for (by in listOf("unidirectional", "bidirectional", "datagram")) {
            val sides = Sides(); val one = files(sides.serverWww, "ep1", listOf(700, 800)); val two = files(sides.serverWww, "ep2", listOf(900))
            assertEquals(0, run(sides, "transfer", "transfer-$by-receive", one.keys.map { "ep1/$it" } + "ep2/file-0.bin"), by)
            for ((n, b) in one) assertContentEquals(b, File(sides.clientDownloads, "ep1/$n").readBytes()); assertContentEquals(two.values.single(), File(sides.clientDownloads, "ep2/file-0.bin").readBytes())
        }
    }
    @Test fun negative_aMissingFileFailsTheStreamCase() = runBlocking {
        val sides = Sides(); files(sides.serverWww, "ep", listOf(10))
        assertEquals(1, run(sides, "transfer", "transfer-bidirectional-receive", listOf("ep/file-0.bin", "ep/none.bin")))
        assertEquals(listOf("file-0.bin"), File(sides.clientDownloads, "ep").list()!!.toList())
    }

    /** A request or its answer may be lost like any datagram: a request without an answer is sent again. The peer here answers only the second one. */
    @Test fun aDatagramRequestWithoutAnAnswerIsSentAgain() = runBlocking {
        val tls = tlsConfig(TlsRole.Server) { alpn = listOf(Http3Endpoint.H3); this.identity = identity() }
        val config = QuicEndpointConfig.Builder().apply { server = QuicServerConfig.Builder(tls).apply { quic = WebTransportCase.quic }.build() }.build()
        val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0), config, WebTransportCase.settings)
        try {
            val asked = ArrayList<String>()
            val peer = launch(Dispatchers.Default) {
                val session = ep.accept().acceptRequest().acceptWebTransport()
                try { while (true) { asked += session.receiveDatagram().decodeToString(); if (asked.size == 2) session.sendDatagram("PUSH f\nhello".encodeToByteArray()) } } catch (_: WebTransportException.SessionClosed) { }
            }
            val downloads = dir("dl")
            assertEquals(0, Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "transfer-datagram-receive", "PROTOCOLS" to "p", "REQUESTS" to "https://127.0.0.1:${ep.localAddress.port}/e/f", "DOWNLOADS" to downloads.path)))
            assertEquals("hello", File(downloads, "e/f").readText()); peer.join(); assertEquals(listOf("GET f", "GET f"), asked)
        } finally { ep.close() }
    }

    /** Our client asks a server of the test's for the file `f` of the endpoint `e`, as [testcase]; [peer] is that server's side of the session. The client's exit code and what it printed. */
    private suspend fun againstPeer(testcase: String, peer: suspend (WebTransportSession) -> Unit): Pair<Int, String> = coroutineScope {
        val tls = tlsConfig(TlsRole.Server) { alpn = listOf(Http3Endpoint.H3); this.identity = identity() }
        val config = QuicEndpointConfig.Builder().apply { server = QuicServerConfig.Builder(tls).apply { quic = WebTransportCase.quic }.build() }.build()
        val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0), config, WebTransportCase.settings)
        val out = java.io.ByteArrayOutputStream(); val stdout = System.out
        try {
            val serving = launch(Dispatchers.Default) { try { peer(ep.accept().acceptRequest().acceptWebTransport()) } catch (_: java.io.IOException) { } }
            System.setOut(java.io.PrintStream(out, true))
            val code = Interop.run(mapOf("ROLE" to "client", "TESTCASE" to testcase, "PROTOCOLS" to "p", "REQUESTS" to "https://127.0.0.1:${ep.localAddress.port}/e/f", "DOWNLOADS" to dir("dl").path))
            serving.cancel(); code to out.toString()
        } finally { System.setOut(stdout); ep.close() }
    }
    private suspend fun answer(session: WebTransportSession, content: ByteArray) { val st = session.openUni().output; st.writeFully("PUSH f\n".encodeToByteArray() + content); st.flushAndClose() }

    @Test fun theDatagramRequestsSentAgainAreTold() = runBlocking {
        val (code, out) = againstPeer("transfer-datagram-receive") { s -> repeat(3) { s.receiveDatagram() }; s.sendDatagram("PUSH f\nhello".encodeToByteArray()); s.closed.await() }
        assertEquals(0, code); assertTrue("datagram requests: 1 files, 2 sent again" in out, out)
    }
    @Test fun negative_anAnswerOverAnotherTransportFailsTheCase() = runBlocking {
        val (datagram, why) = againstPeer("transfer-datagram-receive") { s -> s.receiveDatagram(); answer(s, "hello".encodeToByteArray()); s.closed.await() }
        assertEquals(1, datagram, why); assertTrue("asked for by Datagram, came by Unidirectional" in why, why)
        val (stream, whyStream) = againstPeer("transfer-unidirectional-receive") { s -> s.acceptUni(); s.sendDatagram("PUSH f\nhello".encodeToByteArray()); s.closed.await() }
        assertEquals(1, stream, whyStream); assertTrue("asked for by Unidirectional, came by Datagram" in whyStream, whyStream)
        assertEquals(0, againstPeer("transfer-unidirectional-receive") { s -> s.acceptUni(); answer(s, "hello".encodeToByteArray()); s.closed.await() }.first)
    }
    @Test fun negative_aStreamWithoutEndIsNotKeptInMemory() = runBlocking {
        val (code, out) = againstPeer("transfer-bidirectional-receive") { s ->
            val st = s.acceptBidi(); val chunk = ByteArray(1 shl 20)
            repeat(WebTransportFiles.MAX_FILE / chunk.size + 1) { st.output.writeFully(chunk) }; st.output.flushAndClose(); s.closed.await()
        }
        assertEquals(1, code, out); assertTrue("more than ${WebTransportFiles.MAX_FILE} bytes" in out, out)
    }

    /** Opens the client's side of a session for each of [endpoints], one after the other, on one connection to [port]; each answers from [www] until the server closes it. */
    private suspend fun sessions(port: Int, www: File, endpoints: List<String>) {
        val client = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
        try {
            val conn = client.connect(InetSocketAddress("127.0.0.1", port), tlsConfig(TlsRole.Client) { alpn = listOf(Http3Endpoint.H3); serverName = "127.0.0.1"; trust = InteropTrust.config(emptyMap()) }, WebTransportCase.quic, WebTransportCase.settings)
            for (e in endpoints) WebTransportFiles(conn.webTransport(http3Request("CONNECT", "127.0.0.1:$port", "/$e"), listOf("p")), "${www.path}/$e", dir("none").path, emptyList()).serve()
        } finally { client.closeAndJoin() }
    }
    private suspend fun sendServer(requests: List<String>) = assertNotNull(WebTransportInteropServer.start(identity(), 0, assertNotNull(WebTransportCase.of("transfer-bidirectional-send", WebTransportCase.Role.Server)), listOf("p"), requests, dir("w").path, dir("d").path, host = "127.0.0.1"))

    @Test fun aSecondSessionOfOneEndpointDoesNotEndTheServer() = runBlocking {
        val www = dir("cw"); files(www, "a", listOf(5)); files(www, "b", listOf(6))
        sendServer(listOf("a/file-0.bin", "b/file-0.bin")).use { srv ->
            sessions(srv.port, www, listOf("a", "a"))
            assertNull(withTimeoutOrNull(300.milliseconds) { srv.finished.await() }, "the endpoint b had no session")
            sessions(srv.port, www, listOf("b")); withTimeout(20.seconds) { srv.finished.await() }
        }
    }
    @Test fun negative_aServerStoppedWithoutItsFilesExits1() = runBlocking {
        assertEquals(1, serveWebTransport(sendServer(listOf("a/file-0.bin")), asks = true, stop = CompletableDeferred(Unit)))
        assertEquals(0, serveWebTransport(sendServer(emptyList()), asks = false, stop = CompletableDeferred(Unit)))
        val www = dir("cw"); files(www, "a", listOf(5)); val srv = sendServer(listOf("a/file-0.bin"))
        val client = launch(Dispatchers.Default) { sessions(srv.port, www, listOf("a")) }
        assertEquals(0, withTimeout(20.seconds) { serveWebTransport(srv, asks = true, stop = CompletableDeferred()) }); client.join()
    }

    // ---- which suite, which side
    @Test fun aCaseBelongsToTheSideThatAsks() {
        for (by in listOf("unidirectional", "bidirectional", "datagram")) {
            assertNotNull(WebTransportCase.of("transfer-$by-receive", WebTransportCase.Role.Client)); assertNull(WebTransportCase.of("transfer-$by-receive", WebTransportCase.Role.Server))
            assertNotNull(WebTransportCase.of("transfer-$by-send", WebTransportCase.Role.Server)); assertNull(WebTransportCase.of("transfer-$by-send", WebTransportCase.Role.Client))
        }
        for (role in listOf("client", "server")) {
            // the QUIC suite's cases are none of this one, and the other way round; the runner's own probe of an image is a random name
            for (case in listOf("retry", "http3", "some-slug")) assertEquals(127, Interop.run(mapOf("ROLE" to role, "TESTCASE" to case, "PROTOCOLS" to "p", "REQUESTS" to "")), "$role $case")
            assertEquals(127, Interop.run(mapOf("ROLE" to role, "TESTCASE" to "transfer-datagram-send", "PROTOCOLS" to "", "REQUESTS" to "")), role)
        }
    }
    @Test fun negative_namesThatLeaveTheFoldersAreRefused() {
        assertEquals(mapOf("a" to listOf("x", "y"), "b" to emptyList()), WebTransportCase.files(listOf("a/x", "/a/y", "b")))
        for (p in listOf("", "../x", "a/..", "a/b/c", "a/x y")) assertNull(WebTransportCase.files(listOf(p)), p)
        assertTrue(!WebTransportCase.isName("..") && !WebTransportCase.isName(".") && !WebTransportCase.isName("a/b") && WebTransportCase.isName("happy-slug.txt"))
    }
}
