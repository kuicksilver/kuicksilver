// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class)

package io.kuicksilver.interop

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.WebTransportException
import io.kuicksilver.http3.acceptWebTransport
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.tls.TlsIdentity
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.tlsConfig
import io.ktor.network.sockets.InetSocketAddress
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.io.File
import java.nio.file.Files
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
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
