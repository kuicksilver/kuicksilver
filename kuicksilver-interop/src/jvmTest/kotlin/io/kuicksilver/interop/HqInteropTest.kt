// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.interop

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.ConnectionAdmission
import io.kuicksilver.tls.CipherSuites
import io.kuicksilver.tls.EarlyDataState
import io.kuicksilver.tls.TlsIdentity
import io.kuicksilver.quic.PathEvent
import io.kuicksilver.quic.PreferredAddress
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.tlsConfig
import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.io.File
import java.nio.file.Files
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

class HqInteropTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()
    private fun identity() = TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())
    private fun www(vararg files: Pair<String, ByteArray>): File { val d = Files.createTempDirectory("www").toFile(); for ((n, b) in files) File(d, n).writeBytes(b); return d }

    @Test fun serverServesFileOverHqInterop() = runBlocking {
        val data = ByteArray(3 shl 20) { (it * 11).toByte() }; val root = www("big.bin" to data); val downloads = Files.createTempDirectory("dl").toFile()
        HqInteropServer.start(identity(), port = 0, host = "127.0.0.1", www = root.path, versions = Interop.v1).use { srv ->
            val code = Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "transfer", "REQUESTS" to "https://127.0.0.1:${srv.port}/big.bin", "DOWNLOADS" to downloads.path))
            assertEquals(0, code); assertContentEquals(data, File(downloads, "big.bin").readBytes())
        }
    }
    @Test fun clientDownloadsAllRequestsOnOneConnection() = runBlocking {
        val files = (1..5).map { "f$it" to ByteArray(10_000 * it) { (it + 3).toByte() } }; val root = www(*files.toTypedArray()); val downloads = Files.createTempDirectory("dl").toFile()
        HqInteropServer.start(identity(), port = 0, host = "127.0.0.1", www = root.path, versions = Interop.v1).use { srv ->
            val code = Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "transfer", "REQUESTS" to files.joinToString(" ") { "https://127.0.0.1:${srv.port}/${it.first}" }, "DOWNLOADS" to downloads.path))
            assertEquals(0, code); for ((n, b) in files) assertContentEquals(b, File(downloads, n).readBytes()); assertEquals(1, srv.connectionsAccepted, "one connection for all requests")
        }
    }
    @Test @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    fun bbrModeTransfersAFile() = runBlocking {
        // KSL_CC=bbr: the endpoint mode the interop agent runs the runner's goodput and crosstraffic measurements with
        val data = ByteArray(2 shl 20) { (it * 13).toByte() }; val root = www("bbr.bin" to data); val downloads = Files.createTempDirectory("dl").toFile()
        HqInteropServer.start(identity(), port = 0, host = "127.0.0.1", www = root.path, versions = Interop.v1, congestionController = { io.kuicksilver.quic.Bbr() }).use { srv ->
            val code = Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "transfer", "KSL_CC" to "bbr", "REQUESTS" to "https://127.0.0.1:${srv.port}/bbr.bin", "DOWNLOADS" to downloads.path))
            assertEquals(0, code); assertContentEquals(data, File(downloads, "bbr.bin").readBytes())
        }
        assertTrue(Testcases.client("transfer", Testcases.congestionController("bbr")!!)!!.quic.congestionController() is io.kuicksilver.quic.Bbr)
        assertTrue(Testcases.client("transfer", Testcases.congestionController(null)!!)!!.quic.congestionController() is io.kuicksilver.quic.Cubic)
        assertEquals(127, Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "transfer", "KSL_CC" to "vegas", "REQUESTS" to "")))
    }
    @Test @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    fun clientExits1WhenTheConnectionIsLost() = runBlocking {
        // a lost connection (here the server's CONNECTION_CLOSE; in the runner the idle timeout of ngtcp2->kuicksilver-native:rebind-addr)
        // ends the client with exit 1 on the JVM and on Native alike, not with an uncaught exception (Kotlin/Native: exit 133)
        val tls = tlsConfig(TlsRole.Server) { alpn = listOf("hq-interop"); this.identity = identity() }
        val config = QuicEndpointConfig.Builder().apply { server = QuicServerConfig.Builder(tls).apply { quic = quicConfig { versions = Interop.v1 } }.build() }.build()
        val ep = QuicEndpoint.bind(InetSocketAddress("127.0.0.1", 0), config)
        try {
            val closer = launch(Dispatchers.Default) { ep.accept().close(0x101, "go away") }
            val downloads = Files.createTempDirectory("dl").toFile()
            val code = Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "transfer", "REQUESTS" to "https://127.0.0.1:${ep.localAddress.port}/f", "DOWNLOADS" to downloads.path))
            assertEquals(1, code); closer.join()
        } finally { ep.close() }
    }
    /**
     * The close that lands between openBidi and the request's write: the stream's output reports it as a
     * ClosedWriteChannelException whose cause is the ConnectionLost, and that is exit 1 too, not an uncaught exception
     * (clientExits1WhenTheConnectionIsLost hit this order on the Linux arm64 Docker JVM, 2026-10-23, and 3 times in 1000 macOS runs under CPU load).
     */
    @Test @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    fun clientExits1WhenTheConnectionIsLostBeforeTheRequestIsWritten() = runBlocking {
        val tls = tlsConfig(TlsRole.Server) { alpn = listOf("hq-interop"); this.identity = identity() }
        val config = QuicEndpointConfig.Builder().apply { server = QuicServerConfig.Builder(tls).apply { quic = quicConfig { versions = Interop.v1 } }.build() }.build()
        val ep = QuicEndpoint.bind(InetSocketAddress("127.0.0.1", 0), config)
        val lostAt = CompletableDeferred<Unit>()
        val afterOpenBidi = CompletableDeferred<Unit>()
        HqInteropClient.beforeRequest = { conn -> afterOpenBidi.complete(Unit); conn.closed.await(); lostAt.complete(Unit) }
        try {
            // the close waits for the client to be past openBidi: closing at accept could land before it (exit 1 too, but not the order under test)
            val closer = launch(Dispatchers.Default) { val c = ep.accept(); afterOpenBidi.await(); c.close(0x101, "go away") }
            val downloads = Files.createTempDirectory("dl").toFile()
            val code = Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "transfer", "REQUESTS" to "https://127.0.0.1:${ep.localAddress.port}/f", "DOWNLOADS" to downloads.path))
            assertEquals(1, code); closer.join()
            assertTrue(lostAt.isCompleted, "the connection ended after openBidi, before the request was written")
        } finally { HqInteropClient.beforeRequest = {}; ep.close() }
    }
    @Test fun lostConnectionIsFoundInTheCauseChain() {
        val lost = QuicException.ConnectionLost.ApplicationClosed(0x101, "go away", Initiator.Peer)
        assertSame(lost, Interop.connectionLost(io.ktor.utils.io.ClosedWriteChannelException(io.ktor.utils.io.ClosedWriteChannelException(lost))))
        assertSame(lost, Interop.connectionLost(lost))
        assertEquals(null, Interop.connectionLost(io.ktor.utils.io.ClosedWriteChannelException(QuicException.StreamError.Reset(0, 1, Initiator.Peer))))
    }
    @Test fun unknownTestcaseExits127() { assertEquals(127, Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "versionnegotiation", "REQUESTS" to ""))); assertEquals(127, Interop.run(mapOf("ROLE" to "server", "TESTCASE" to "foo"))) }
    @Test fun keylogWrittenWhenEnvSet() = runBlocking {
        val root = www("k" to ByteArray(100)); val downloads = Files.createTempDirectory("dl").toFile(); val keylog = File(downloads, "keys.log")
        HqInteropServer.start(identity(), port = 0, host = "127.0.0.1", www = root.path, versions = Interop.v1).use { srv ->
            assertEquals(0, Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "handshake", "REQUESTS" to "https://127.0.0.1:${srv.port}/k", "DOWNLOADS" to downloads.path, "SSLKEYLOGFILE" to keylog.path)))
            assertTrue(keylog.readText().contains("CLIENT_TRAFFIC_SECRET_0"), keylog.readText().take(200))
        }
    }

    @Test fun keyupdateTestcaseInitiatesUpdate() = runBlocking {
        val data = ByteArray(3 shl 20) { (it * 13).toByte() }; val root = www("big.bin" to data); val downloads = Files.createTempDirectory("dl").toFile()
        HqInteropServer.start(identity(), port = 0, host = "127.0.0.1", www = root.path, versions = Interop.v1).use { srv ->
            val code = Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "keyupdate", "REQUESTS" to "https://127.0.0.1:${srv.port}/big.bin", "DOWNLOADS" to downloads.path))
            assertEquals(0, code); assertContentEquals(data, File(downloads, "big.bin").readBytes())
            assertTrue(srv.keyUpdatesSeen >= 1, "the server followed the client's key update: ${srv.keyUpdatesSeen}")
        }
    }

    // ---- the full test case list of the runner ----
    @Test fun everySupportedTestcaseConfigures() {
        for (t in Testcases.supported) { assertNotNull(Testcases.client(t), "client plan for $t"); assertNotNull(Testcases.server(t), "server plan for $t") }
        assertTrue(setOf("handshake", "transfer", "chacha20", "multiconnect", "keyupdate", "retry", "v2", "ecn").all { it in Testcases.supported })
        assertEquals(127, Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "versionnegotiation", "REQUESTS" to "")))
    }
    @Test fun serverPlanWaitsLongerThanTheDefaultForAmplificationLimitedClients() {
        // amplificationlimit: after six dropped datagrams a client's PTO backoff reaches the server after 8-14 s (ngtcp2), beyond the library's 10 s default
        for (t in Testcases.supported) assertEquals(30.seconds, Testcases.server(t)!!.handshakeTimeout, "server plan for $t")
        // handshakecorruption: a two-datagram ClientHello (ML-KEM key share) under 30 % corruption can need more than four PTO rounds (1+2+4+8 s)
        for (t in Testcases.supported) assertEquals(30.seconds, Testcases.client(t)!!.quic.handshakeTimeout, "client plan for $t")
    }

    @Test fun retryCaseServerSendsRetry() { assertSame(ConnectionAdmission.AlwaysRetry, Testcases.server("retry")!!.admission); assertTrue(Testcases.server("transfer")!!.admission !== ConnectionAdmission.AlwaysRetry) }
    @Test fun chacha20CaseRestrictsSuites() {
        assertEquals(listOf(CipherSuites.CHACHA20_POLY1305), Testcases.client("chacha20")!!.cipherSuites.suites); assertEquals(listOf(CipherSuites.CHACHA20_POLY1305), Testcases.server("chacha20")!!.cipherSuites.suites)
        assertEquals(CipherSuites.Default.suites, Testcases.client("transfer")!!.cipherSuites.suites)
    }
    @Test fun multiconnectUsesOneConnectionPerRequest() = runBlocking {
        val files = (1..3).map { "m$it" to ByteArray(1000) { it.toByte() } }; val root = www(*files.toTypedArray()); val downloads = Files.createTempDirectory("dl").toFile()
        HqInteropServer.start(identity(), port = 0, host = "127.0.0.1", www = root.path, versions = Interop.v1).use { srv ->
            val code = Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "multiconnect", "REQUESTS" to files.joinToString(" ") { "https://127.0.0.1:${srv.port}/${it.first}" }, "DOWNLOADS" to downloads.path))
            assertEquals(0, code); for ((n, b) in files) assertContentEquals(b, File(downloads, n).readBytes()); assertEquals(3, srv.connectionsAccepted, "one connection per request")
        }
    }
    /** Files.stream's boundaries: an empty file (no write, just the FIN) and a file of exactly one [io.kuicksilver.interop.Files.CHUNK] (and one byte more). */
    @Test fun serverStreamsEmptyAndExactlyOneChunkFiles() = runBlocking {
        val files = listOf("empty" to ByteArray(0), "chunk" to ByteArray(io.kuicksilver.interop.Files.CHUNK) { (it * 31).toByte() }, "chunk1" to ByteArray(io.kuicksilver.interop.Files.CHUNK + 1) { (it * 7).toByte() })
        val root = www(*files.toTypedArray()); val downloads = Files.createTempDirectory("dl").toFile()
        HqInteropServer.start(identity(), port = 0, host = "127.0.0.1", www = root.path, versions = Interop.v1).use { srv ->
            val code = Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "multiconnect", "REQUESTS" to files.joinToString(" ") { "https://127.0.0.1:${srv.port}/${it.first}" }, "DOWNLOADS" to downloads.path))
            assertEquals(0, code); for ((n, b) in files) assertContentEquals(b, File(downloads, n).readBytes(), n)
        }
    }
    /**
     * The server forgets a connection once it ended: it kept every accepted connection in a list it copied on each accept, so a
     * handshake benchmark (12 000 connections, tools/bench/handshakes.sh) paid a growing copy per accept and a growing heap to mark.
     */
    @Test fun serverForgetsEndedConnections() = runBlocking {
        val root = www("f" to ByteArray(32) { it.toByte() }); val downloads = Files.createTempDirectory("dl").toFile()
        HqInteropServer.start(identity(), port = 0, host = "127.0.0.1", www = root.path, versions = Interop.v1).use { srv ->
            val code = Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "multiconnect", "REQUESTS" to List(5) { "https://127.0.0.1:${srv.port}/f" }.joinToString(" "), "DOWNLOADS" to downloads.path))
            assertEquals(0, code); assertEquals(5, srv.connectionsAccepted)
            val deadline = System.nanoTime() + 5_000_000_000L
            while (srv.connectionsTracked > 0 && System.nanoTime() < deadline) kotlinx.coroutines.delay(20)
            assertEquals(0, srv.connectionsTracked, "connections the client closed are no longer tracked")
        }
    }
    /**
     * Linux only: on macOS the JVM's dual-stack `[::]` socket next to the `0.0.0.0` socket of the same port answers a `[::1]` client from
     * `127.0.0.1`, and a client now discards datagrams from an address that is not the server's (RFC 9000 section 9).
     * The runner's `ipv6` case runs in Linux containers, where the two sockets are separate (IPV6_V6ONLY) and the answer comes from `::1`.
     */
    @Test fun ipv6CaseBindsDualStack() = runBlocking {
        if (!System.getProperty("os.name").lowercase().contains("linux")) { println("ipv6CaseBindsDualStack: Linux only (dual-stack loopback answers from the wrong family on macOS)"); return@runBlocking }
        val data = ByteArray(20_000) { (it * 7).toByte() }; val root = www("six.bin" to data); val downloads = Files.createTempDirectory("dl").toFile()
        HqInteropServer.start(identity(), port = 0, host = "127.0.0.1", www = root.path, versions = Interop.v1).use { srv ->
            val p6 = srv.port6; if (p6 == null) { println("no IPv6 on this host; v4 only"); return@use }
            assertEquals(0, Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "transfer", "REQUESTS" to "https://[::1]:$p6/six.bin", "DOWNLOADS" to downloads.path, "KSL_INTEROP_EXPECTED_NAME" to "server.test")))
            assertContentEquals(data, File(downloads, "six.bin").readBytes())
            assertEquals(0, Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "transfer", "REQUESTS" to "https://127.0.0.1:${srv.port}/six.bin", "DOWNLOADS" to downloads.path)))
        }
    }
    @Test fun unsupportedCasesExit127() { for (t in listOf("versionnegotiation", "foo")) { assertEquals(127, Interop.run(mapOf("ROLE" to "client", "TESTCASE" to t, "REQUESTS" to "")), t); assertEquals(127, Interop.run(mapOf("ROLE" to "server", "TESTCASE" to t)), t) } }

    // ---- the runner's `http3` case (an H3 transaction per file, one connection, ALPN h3)
    @Test fun http3CaseDownloadsOverH3() = runBlocking {
        val files = listOf("a.bin" to ByteArray(5_000) { (it * 3).toByte() }, "b.bin" to ByteArray(500_000) { (it * 5).toByte() }); val root = www(*files.toTypedArray()); val downloads = Files.createTempDirectory("dl").toFile()
        H3InteropServer.start(identity(), port = 0, host = "127.0.0.1", www = root.path, versions = Interop.v1).use { srv ->
            val code = Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "http3", "REQUESTS" to files.joinToString(" ") { "https://127.0.0.1:${srv.port}/${it.first}" }, "DOWNLOADS" to downloads.path))
            assertEquals(0, code); for ((n, b) in files) assertContentEquals(b, File(downloads, n).readBytes()); assertEquals(1, srv.connectionsAccepted, "one connection for all requests")
            assertEquals(1, Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "http3", "REQUESTS" to "https://127.0.0.1:${srv.port}/missing.bin", "DOWNLOADS" to downloads.path)), "a missing file fails the case")
            assertEquals(404, srv.lastStatusFor("missing.bin"), "a missing file is a 404, not a reset")
        }
    }
    // the runner's endpoint exits right after the download (exitWith): a trace the endpoint closes only after that (QuicEndpoint.close
    // starts the close on the loop and returns) never reached its file, which buffers until it is closed (empty client qlogs in the
    // int37 interop runs). The trace's close is held until the test saw it begin while the download had not returned yet: a client
    // that returns without waiting for the close is caught by either check
    private class HeldClosingSink : io.kuicksilver.quic.QlogSink {
        val opened = java.util.concurrent.atomic.AtomicInteger(); val closed = java.util.concurrent.atomic.AtomicInteger()
        val closing = java.util.concurrent.CountDownLatch(1); val release = java.util.concurrent.CountDownLatch(1)
        override fun open(odcidHex: String, role: TlsRole): io.kuicksilver.quic.QlogTrace {
            opened.incrementAndGet()
            return object : io.kuicksilver.quic.QlogTrace {
                override fun write(record: String) {}
                override fun close() { closing.countDown(); release.await(30, java.util.concurrent.TimeUnit.SECONDS); closed.incrementAndGet() }
            }
        }
    }
    private suspend fun assertClosesItsTracesBeforeReturning(download: suspend (HeldClosingSink) -> Boolean) = coroutineScope {
        val sink = HeldClosingSink()
        val result = async(Dispatchers.Default) { download(sink).also { assertTrue(it, "downloaded") }; sink.closed.get() }
        assertTrue(runInterruptible(Dispatchers.IO) { sink.closing.await(30, java.util.concurrent.TimeUnit.SECONDS) }, "the trace's close began")
        assertTrue(!result.isCompleted, "the client returned while its trace was still being closed")
        sink.release.countDown()
        assertEquals(1, result.await(), "the trace is closed (its file complete) when the client returns")
        assertEquals(1, sink.opened.get())
    }
    @Test fun clientClosesEveryQlogTraceBeforeItReturns() = runBlocking {
        val root = www("q.bin" to ByteArray(2_000) { it.toByte() }); val downloads = Files.createTempDirectory("dl").toFile()
        HqInteropServer.start(identity(), port = 0, host = "127.0.0.1", www = root.path, versions = Interop.v1).use { srv ->
            assertClosesItsTracesBeforeReturning { sink -> HqInteropClient.download(listOf("https://127.0.0.1:${srv.port}/q.bin"), downloads.path, Testcases.client("transfer")!!, InteropTrust.config(emptyMap()), null, sink) }
        }
    }
    @Test fun http3ClientClosesEveryQlogTraceBeforeItReturns() = runBlocking {
        val root = www("q3.bin" to ByteArray(2_000) { it.toByte() }); val downloads = Files.createTempDirectory("dl").toFile()
        H3InteropServer.start(identity(), port = 0, host = "127.0.0.1", www = root.path, versions = Interop.v1).use { srv ->
            assertClosesItsTracesBeforeReturning { sink -> H3InteropClient.download(listOf("https://127.0.0.1:${srv.port}/q3.bin"), downloads.path, Testcases.client("http3")!!, InteropTrust.config(emptyMap()), null, sink) }
        }
    }
    // the runner stops the server container with SIGTERM (installStopSignal): the server then closes and joins its endpoints, so the
    // qlog traces of its connections are closed and written; before, the process ended with them open and the files were empty
    @Test fun aStoppedServerWritesItsQlogTraces() = runBlocking {
        val root = www("s.bin" to ByteArray(2_000) { it.toByte() }); val downloads = Files.createTempDirectory("dl").toFile()
        val qlogDir = Files.createTempDirectory("qlog").toFile()
        val srv = HqInteropServer.start(identity(), port = 0, host = "127.0.0.1", www = root.path, versions = Interop.v1, qlog = io.kuicksilver.quic.qlog.DirectoryQlogSink(qlogDir.path))
        val stop = CompletableDeferred<Unit>()
        val serving = async { serveUntilStopped(srv, stop) }
        assertTrue(HqInteropClient.download(listOf("https://127.0.0.1:${srv.port}/s.bin"), downloads.path, Testcases.client("transfer")!!, InteropTrust.config(emptyMap()), null, null))
        stop.complete(Unit)
        assertTrue(serving.await(), "the endpoints closed within the grace period")
        val traces = qlogDir.listFiles()!!.filter { it.name.contains("_server_") }
        assertEquals(1, traces.size, "one server trace: ${qlogDir.list()!!.toList()}")
        assertTrue(traces.single().length() > 0, "the server's trace was written")
    }
    @Test fun negative_aStuckCloseDoesNotHoldTheStop() = runBlocking {
        var closed = false
        val stuck = object : InteropServer { override suspend fun closeAndJoin() { kotlinx.coroutines.awaitCancellation() }; override fun close() { closed = true } }
        var joined = true
        val took = kotlin.time.measureTime { joined = serveUntilStopped(stuck, CompletableDeferred(Unit), grace = 200.milliseconds) }
        assertTrue(!joined, "a close that never ends is abandoned")
        assertTrue(took < 2.seconds, "within the grace period: $took")
        assertTrue(closed, "the endpoints are still closed, without waiting")
    }
    @Test fun http3IsASupportedTestcase() { assertTrue("http3" in Testcases.supported); assertTrue(Testcases.client("http3")!!.http3); assertTrue(Testcases.server("http3")!!.http3); assertTrue(!Testcases.client("transfer")!!.http3) }

    // ---- the runner's `connectionmigration` case: the server offers a preferred address, the client (which gets `transfer`) moves there
    @Test fun onlyTheConnectionMigrationServerOffersAPreferredAddress() {
        for (t in Testcases.supported - "connectionmigration") assertEquals(null, Testcases.server(t)!!.preferredAddress, t)
        val offered = assertNotNull(Testcases.server("connectionmigration")!!.preferredAddress)
        // the server's own addresses in the runner's network, as literals, on a port that is not the endpoint's 443
        assertEquals(InetSocketAddress("193.167.100.100", 4433), offered.ipv4); assertEquals(InetSocketAddress("fd00:cafe:cafe:100::100", 4433), offered.ipv6)
    }
    @Test fun connectionMigrationCaseMovesTheTransferToThePreferredAddress() = runBlocking {
        val data = ByteArray(2 shl 20) { (it * 17).toByte() }; val root = www("cm.bin" to data); val downloads = Files.createTempDirectory("dl").toFile()
        val qlogDir = Files.createTempDirectory("qlog").toFile(); val plan = Testcases.server("connectionmigration")!!
        // the plan's server with a loopback address in place of the runner's; a port the kernel just gave out and took back
        val preferred = InetSocketAddress("127.0.0.1", java.net.DatagramSocket(0, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort })
        val srv = HqInteropServer.start(identity(), port = 0, host = "127.0.0.1", www = root.path, versions = plan.versions, handshakeTimeout = plan.handshakeTimeout,
            qlog = io.kuicksilver.quic.qlog.DirectoryQlogSink(qlogDir.path), preferredAddress = PreferredAddress(preferred, null))
        try {
            // on loopback the whole file could arrive before the client moved: the request waits for the move, so the file must come from there
            HqInteropClient.beforeRequest = { conn ->
                withTimeout(20.seconds) {
                    // subscribed before the count is read: the events are not replayed. The count and not info.paths, which still
                    // shows the old path for a moment after the event
                    val moved = async(start = CoroutineStart.UNDISPATCHED) { conn.pathEvents.first { it is PathEvent.Changed } as PathEvent.Changed }
                    if (conn.info!!.pathChanges > 0) moved.cancel() else assertEquals(preferred.port, moved.await().new.remoteAddress.port)
                }
                assertEquals(1, conn.info!!.pathChanges); assertTrue(conn.paths.any { it.remoteAddress.port == preferred.port })
            }
            val code = Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "transfer", "REQUESTS" to "https://127.0.0.1:${srv.port}/cm.bin", "DOWNLOADS" to downloads.path))
            assertEquals(0, code); assertContentEquals(data, File(downloads, "cm.bin").readBytes()); assertEquals(1, srv.connectionsAccepted)
        } finally { HqInteropClient.beforeRequest = {}; srv.closeAndJoin() }
        // the runner fails the case unless the server's first packet on the new path carries a PATH_CHALLENGE: the one that answers the
        // client's challenge, the first the server may send there, has the server's own beside it
        val sent = qlogDir.listFiles()!!.single { it.name.contains("_server_") }.readLines().filter { "packet_sent" in it }
        val first = assertNotNull(sent.firstOrNull { "path_response" in it }, "the server answered the client's probe of the preferred address")
        assertTrue("path_challenge" in first, first)
        assertTrue(sent.takeWhile { it !== first }.none { "path_challenge" in it }, "no earlier challenge")
    }

    // ---- the runner's `amplificationlimit` case fails a server whose handshake data is under 7500 bytes: its long chain is not compressed
    @Test fun aLongCertificateChainIsNotCompressed() = runBlocking {
        val root = www("k" to ByteArray(100))
        for ((length, compressed) in listOf(4 to true, 9 to false)) {
            val chain = TlsIdentity.fromDer(List(length) { TestCerts.server }, TestCerts.serverKey.copyOf())
            val srv = HqInteropServer.start(chain, port = 0, host = "127.0.0.1", www = root.path, versions = Interop.v1); var seen: Any? = null
            HqInteropClient.beforeRequest = { conn -> seen = conn.peerCertificateCompression }
            try {
                val dl = Files.createTempDirectory("dl").toFile()
                assertEquals(0, Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "handshake", "REQUESTS" to "https://127.0.0.1:${srv.port}/k", "DOWNLOADS" to dl.path)))
                assertEquals(compressed, seen != null, "$length certificates: $seen")
            } finally { HqInteropClient.beforeRequest = {}; srv.closeAndJoin() }
        }
    }

    // ---- 0.2.0: the runner's `resumption` and `zerortt` cases (ADR-0015; 0-RTT is opt-in, so only these two plans turn it on)
    @Test fun onlyResumptionAndZeroRttPlansEnableEarlyData() {
        for (t in listOf("resumption", "zerortt")) { assertTrue(t in Testcases.supported, t); assertTrue(Testcases.server(t)!!.earlyData, t); assertEquals(EarlyDataState.Allowed, Testcases.client(t)!!.earlyData, t) }
        for (t in Testcases.supported - setOf("resumption", "zerortt")) { assertTrue(!Testcases.server(t)!!.earlyData, t); assertEquals(EarlyDataState.Disabled, Testcases.client(t)!!.earlyData, t) }
        assertTrue(Testcases.client("zerortt")!!.zeroRtt); assertTrue(!Testcases.client("resumption")!!.zeroRtt)
    }
    @Test fun resumptionCaseResumesTheFirstConnectionsTicket() = runBlocking {
        val files = listOf("r1.bin" to ByteArray(5_000) { (it * 3).toByte() }, "r2.bin" to ByteArray(10_000) { (it * 5).toByte() }); val root = www(*files.toTypedArray()); val downloads = Files.createTempDirectory("dl").toFile()
        val plan = Testcases.server("resumption")!!
        HqInteropServer.start(identity(), port = 0, host = "127.0.0.1", www = root.path, versions = plan.versions, earlyData = plan.earlyData).use { srv ->
            val code = Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "resumption", "REQUESTS" to files.joinToString(" ") { "https://127.0.0.1:${srv.port}/${it.first}" }, "DOWNLOADS" to downloads.path))
            assertEquals(0, code); for ((n, b) in files) assertContentEquals(b, File(downloads, n).readBytes())
            assertEquals(2, srv.connectionsAccepted, "the first file on one connection, the rest on a second")
            assertEquals(1, srv.earlyAcceptedConnections, "the second connection resumed the first one's ticket (a server accepts early data only on a PSK resumption)")
            assertEquals(0, srv.earlyStreams, "resumption sends no request in 0-RTT")
        }
    }
    @Test fun zerorttCaseSendsTheRemainingRequestsIn0Rtt() = runBlocking {
        val files = (1..6).map { "z$it-" + "x".repeat(200) to ByteArray(32) { b -> (b + it).toByte() } }; val root = www(*files.toTypedArray()); val downloads = Files.createTempDirectory("dl").toFile(); val keylog = File(downloads, "keys.log")
        val plan = Testcases.server("zerortt")!!
        HqInteropServer.start(identity(), port = 0, host = "127.0.0.1", www = root.path, versions = plan.versions, earlyData = plan.earlyData).use { srv ->
            // on loopback the server answers the ClientHello within a millisecond, so whether the requests left before the client
            // had the 1-RTT keys was scheduling (1 failure in 6 runs, 2026-10-21); the relay holds the server's answer on the 0-RTT
            // connection until the requests arrived, as the runner's 30 ms round trip does, and the client is made to write only
            // once that answer exists, the order that used to send them in 1-RTT
            HandshakeHoldRelay(srv.port).use { relay ->
                srv.onEarlyStream = { n -> if (n == files.size - 1) relay.release() }
                HqInteropClient.beforeZeroRttRequests = { relay.answerSettled.await() }
                try {
                    val code = Interop.run(mapOf("ROLE" to "client", "TESTCASE" to "zerortt", "REQUESTS" to files.joinToString(" ") { "https://127.0.0.1:${relay.port}/${it.first}" }, "DOWNLOADS" to downloads.path, "SSLKEYLOGFILE" to keylog.path))
                    assertEquals(0, code); for ((n, b) in files) assertContentEquals(b, File(downloads, n).readBytes())
                    assertEquals(2, srv.connectionsAccepted); assertEquals(1, srv.earlyAcceptedConnections)
                    assertEquals(files.size - 1, srv.earlyStreams, "every request after the first arrived in 0-RTT")
                    assertTrue(keylog.readText().contains("CLIENT_EARLY_TRAFFIC_SECRET"), "the runner decrypts 0-RTT with the client's key log")
                } finally { HqInteropClient.beforeZeroRttRequests = {}; srv.onEarlyStream = null }
            }
        }
    }
}
