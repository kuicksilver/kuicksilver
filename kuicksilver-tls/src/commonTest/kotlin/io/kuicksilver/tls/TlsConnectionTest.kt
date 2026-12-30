// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    DelicateKuicksilverApi::class,
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
    kotlinx.coroutines.ExperimentalCoroutinesApi::class,
)

package io.kuicksilver.tls

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.discard
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.Ksl
import io.kuicksilver.native.KslConst
import io.kuicksilver.native.KslException
import io.kuicksilver.native.KslLoader
import io.kuicksilver.testkit.VirtualTestScope
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import kotlinx.io.IOException
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/** Two crossed in-memory channels: what the client writes, the server reads, and the other way round. */
internal open class ChannelPair {
    private val c2s = ByteChannel(autoFlush = true)
    private val s2c = ByteChannel(autoFlush = true)
    open val clientIn: ByteReadChannel get() = s2c
    open val clientOut: ByteWriteChannel get() = c2s
    open val serverIn: ByteReadChannel get() = c2s
    open val serverOut: ByteWriteChannel get() = s2c

    /** Simulates a transport that ends without close_notify in the client's receive direction. */
    fun killServerToClient() {
        s2c.close()
    }
}

/** [ChannelPair] over [BoundedPipe]s: each direction holds a few KiB, so a side that stops reading stops its peer's writes. */
internal class BoundedChannelPair : ChannelPair() {
    private val c2s = BoundedPipe()
    private val s2c = BoundedPipe()
    override val clientIn: ByteReadChannel get() = s2c.read
    override val clientOut: ByteWriteChannel get() = c2s.write
    override val serverIn: ByteReadChannel get() = c2s.read
    override val serverOut: ByteWriteChannel get() = s2c.write
}

internal suspend fun ByteReadChannel.readExactly(n: Int): ByteArray {
    val out = ByteArray(n)
    var off = 0
    while (off <
        n
    ) {
        val r = readAvailable(out, off, n - off)
        if (r <
            0
        ) {
            throw closedCause ?: IllegalStateException("EOF after $off of $n")
        }
        off += r
    }
    return out
}

private val testScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

/** Starts both handshakes concurrently; failures stay inside the Deferreds so tests can assert on them. */
internal fun connect(
    client: TlsConfig,
    server: TlsConfig,
    pair: ChannelPair = ChannelPair(),
    clientCache: SessionCache = SessionCache.Default,
): Pair<Deferred<TlsConnection>, Deferred<TlsConnection>> {
    val c = testScope.async { TlsConnection.client(pair.clientIn, pair.clientOut, client, EmptyCoroutineContext, clientCache) }
    val s = testScope.async { TlsConnection.server(pair.serverIn, pair.serverOut, server) }
    return c to s
}

/** [connect] in virtual time: both handshakes, the pumps and the release of the native sessions run on the test's dispatcher. */
internal fun VirtualTestScope.connectInVirtualTime(
    client: TlsConfig,
    server: TlsConfig,
    clientCache: SessionCache,
    pair: ChannelPair = ChannelPair(),
    clientJob: Job = Job(),
    serverJob: Job = Job(),
): Pair<Deferred<TlsConnection>, Deferred<TlsConnection>> {
    val scope = CoroutineScope(SupervisorJob() + seams.dispatcher + seams)
    val c = scope.async { TlsConnection.client(pair.clientIn, pair.clientOut, client, seams + clientJob, clientCache) }
    val s = scope.async { TlsConnection.server(pair.serverIn, pair.serverOut, server, seams + serverJob) }
    return c to s
}

/**
 * The side of a handshake a test expects to fail on the other side: closed if it was made (a TLS 1.3 client finishes before
 * the server refuses its certificate), so its native session goes; whatever it ended with is ignored.
 */
internal suspend fun Deferred<TlsConnection>.closeIfMade() {
    runCatching { withTimeout(10.seconds) { await() } }.getOrNull()?.close()
}

/**
 * The session caches a test makes for its own handshakes: [close] (in `@AfterTest`) closes them, which releases their native
 * sessions and every ticket that arrives later. Any thread may make one.
 */
@OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
internal class TestCaches {
    private val made = kotlin.concurrent.atomics.AtomicReference<List<SessionCache>>(emptyList())

    fun new(): SessionCache {
        val c = SessionCache()
        while (true) {
            val l = made.load()
            if (made.compareAndSet(l, l + c)) return c
        }
    }

    fun close() = runBlocking { for (c in made.exchange(emptyList())) c.close() }
}

internal object TcpFixtures {
    fun client(block: TlsConfig.Builder.() -> Unit = {}): TlsConfig =
        tlsConfig(TlsRole.Client) {
            alpn = listOf("x1")
            serverName =
                "server.test"
            trust = TrustConfig.AnchoredCa(listOf(Fixtures.testCa))
            block()
        }

    fun server(block: TlsConfig.Builder.() -> Unit = {}): TlsConfig =
        tlsConfig(TlsRole.Server) {
            alpn = listOf("x1")
            identity =
                TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())
            block()
        }
}

class TlsConnectionTest {
    /**
     * The client cache of [both]: this test's own. A connection's reader stores the server's tickets after the handshake, and
     * a test that closed its client right away (close does not wait for the reader) may leave a ticket on its way to
     * [SessionCache.Default] after the next test's [load] cleared it; that ticket made the next full handshake a resumption,
     * which reports the earlier server's chain (a 61-certificate one, echoOneMegabyteTls13 on macosArm64, 2026-11-19).
     */
    private val caches = TestCaches()
    private val cache = caches.new()

    @BeforeTest fun load() {
        KslLoader.ensureLoaded()
        runBlocking { SessionCache.Default.clear() }
    }

    @AfterTest fun closeCaches() = caches.close()

    /**
     * A server flight larger than ksl's BIO pair holds (about 17 KiB: a long chain, a large stapled OCSP response) goes out
     * whole: OpenSSL stops writing when the pair is full and asks to be driven again once it was drained, which the handshake
     * loop must do before it waits for the peer, or both sides wait for each other until the handshake deadline.
     */

    /** The same for the client's flight: a client certificate chain larger than the BIO pair, sent under ClientAuth.Required. */
    @Test fun clientFlightLargerThanTheBioPairCompletes(): Unit =
        runBlocking {
            for (copies in listOf(45, 60)) { // about 20 KiB and 26 KiB of certificates
                val client =
                    TcpFixtures.client {
                        identity =
                            TlsIdentity.fromDer(listOf(TestCerts.client) + List(copies) { TestCerts.testCa }, TestCerts.clientKey.copyOf())
                        certificateCompression = false // the repeated certificates compress to almost nothing (RFC 8879)
                    }
                val server =
                    TcpFixtures.server {
                        clientAuth = ClientAuth.Required
                        trust = TrustConfig.AnchoredCa(listOf(Fixtures.testCa))
                    }
                val (cd, sd) = connect(client, server)
                withTimeout(20.seconds) { cd.await().closeAndAwaitPumps() } // its tickets land within this test
                val s = withTimeout(20.seconds) { sd.await() }
                assertEquals(Certificate(TestCerts.client), s.peerCertificates[0])
                s.close()
            }
        }

    @Test fun serverFlightLargerThanTheBioPairCompletes(): Unit =
        runBlocking {
            for (copies in listOf(45, 60)) { // about 20 KiB and 26 KiB of certificates (RevocationTest staples 64 KiB)
                val server =
                    TcpFixtures.server {
                        identity =
                            TlsIdentity.fromDer(listOf(TestCerts.server) + List(copies) { TestCerts.testCa }, TestCerts.serverKey.copyOf())
                        certificateCompression = false // the repeated certificates compress to almost nothing (RFC 8879)
                    }
                val (cd, sd) = connect(TcpFixtures.client(), server)
                withTimeout(20.seconds) { cd.await().closeAndAwaitPumps() } // its tickets land within this test
                withTimeout(20.seconds) { sd.await() }.close()
            }
        }

    private fun both(
        client: TlsConfig = TcpFixtures.client(),
        server: TlsConfig = TcpFixtures.server(),
        pair: ChannelPair = ChannelPair(),
    ): Pair<TlsConnection, TlsConnection> =
        runBlocking {
            val pair2 = connect(client, server, pair, cache)
            withTimeout(20.seconds) { pair2.first.await() to pair2.second.await() }
        }

    /**
     * A ticket another server issued under the same cache key, stored in [SessionCache.Default] after this test began (a late
     * ticket of an earlier test), does not turn [both]'s handshake into a resumption: the client reports the chain its own
     * server presented, one certificate, and not the cached 61.
     */
    @Test fun aLateTicketInTheDefaultCacheLeavesBothAFullHandshake(): Unit =
        runBlocking {
            val longChain =
                TcpFixtures.server {
                    identity = TlsIdentity.fromDer(listOf(TestCerts.server) + List(60) { TestCerts.testCa }, TestCerts.serverKey.copyOf())
                }
            val client = TcpFixtures.client()
            val (cd, sd) = connect(client, longChain)
            val first = withTimeout(20.seconds) { cd.await() }
            val longServer = withTimeout(20.seconds) { sd.await() }
            assertEquals(61, first.peerCertificates.size)
            // the server's tickets precede its first byte, and the reader caches a ticket before it hands on what followed it
            longServer.output.writeFully(byteArrayOf(1), 0, 1)
            longServer.output.flush()
            withTimeout(10.seconds) { first.input.readExactly(1) }
            val key = SessionCache.key(client.serverName, "server.test", client.trust, client.identity)
            assertTrue(SessionCache.Default.peek(key), "the long chain's ticket is in the default cache")
            first.closeAndAwaitPumps()
            longServer.close()
            val (c, s) = both()
            try {
                assertEquals(false, c.sessionReused, "a full handshake")
                assertEquals(1, c.peerCertificates.size)
            } finally {
                c.close()
                s.close()
                SessionCache.Default.clear()
            }
        }

    @Test fun echoOneMegabyteTls13(): Unit =
        runBlocking {
            val (c, s) = both()
            try {
                assertEquals("x1", c.negotiatedAlpn)
                assertEquals(TlsVersion.Tls13, c.protocolVersion)
                assertEquals(1, c.peerCertificates.size)
                val data = ByteArray(1 shl 20) { (it * 7).toByte() }
                val echo =
                    async {
                        val got = s.input.readExactly(data.size)
                        s.output.writeFully(got, 0, got.size)
                        s.output.flush()
                    }
                c.output.writeFully(data, 0, data.size)
                c.output.flush()
                val back = withTimeout(30.seconds) { c.input.readExactly(data.size) }
                echo.await()
                assertContentEquals(data, back)
                assertContentEquals(c.exportKeyingMaterial("l", null, 16), s.exportKeyingMaterial("l", null, 16))
                assertContentEquals(c.channelBinding(), s.channelBinding())
            } finally {
                c.close()
                s.close()
            }
        }

    @Test fun fullDuplexKeepsRecordOrder(): Unit =
        runBlocking(Dispatchers.Default) {
            // both pumps drain ciphertext to the transport: the reader after each read, the writer after each write. Two drains
            // racing reordered records on the wire (the peer answered bad_record_mac; found by the soak)
            repeat(4) { round ->
                val (c, s) = both()
                try {
                    val size = 4 shl 20
                    val up = ByteArray(size) { (it * 7 + round).toByte() }
                    val down = ByteArray(size) { (it * 13 + round).toByte() }
                    withTimeout(60.seconds) {
                        val sw =
                            async {
                                s.output.writeFully(down, 0, size)
                                s.output.flush()
                            }
                        val cw =
                            async {
                                c.output.writeFully(up, 0, size)
                                c.output.flush()
                            }
                        val sr = async { s.input.readExactly(size) }
                        val cr = async { c.input.readExactly(size) }
                        assertContentEquals(up, sr.await(), "client to server, round $round")
                        assertContentEquals(down, cr.await(), "server to client, round $round")
                        sw.await()
                        cw.await()
                    }
                } finally {
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun fullDuplexOverFullTransportsNeverStalls(): Unit =
        runBlocking(Dispatchers.Default) {
            // both applications write and read at once over transports that hold a few KiB: a reader pump that writes the
            // writer's ciphertext and waits for room on its full transport stops reading, and when both peers' reader pumps
            // do, neither transport empties again
            repeat(4) { round ->
                val (c, s) = both(pair = BoundedChannelPair())
                try {
                    val size = 2 shl 20
                    val up = ByteArray(size) { (it * 7 + round).toByte() }
                    val down = ByteArray(size) { (it * 13 + round).toByte() }
                    val done =
                        withTimeoutOrNull(30.seconds) {
                            val sw = async { s.output.writeFully(down, 0, size).also { s.output.flush() } }
                            val cw = async { c.output.writeFully(up, 0, size).also { c.output.flush() } }
                            val sr = async { s.input.readExactly(size) }
                            val cr = async { c.input.readExactly(size) }
                            assertContentEquals(up, sr.await(), "client to server, round $round")
                            assertContentEquals(down, cr.await(), "server to client, round $round")
                            sw.await()
                            cw.await()
                        }
                    assertTrue(done != null, "full-duplex transfer over full transports stalled, round $round")
                } finally {
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun shutdownDeliversEofToPeer(): Unit =
        virtualTest {
            val (cd, sd) = connectInVirtualTime(TcpFixtures.client(), TcpFixtures.server(), cache)
            val c = cd.await()
            val s = sd.await()
            try {
                c.output.writeFully("bye".encodeToByteArray(), 0, 3)
                val from = elapsed
                c.shutdown()
                assertEquals(
                    TlsConnection.SHUTDOWN_TIMEOUT,
                    elapsed - from,
                    "the server ends nothing: the wait for it is over at its bound",
                )
                assertContentEquals("bye".encodeToByteArray(), s.input.readExactly(3))
                val tail = ByteArray(8)
                assertEquals(-1, withTimeout(5.seconds) { s.input.readAvailable(tail, 0, 8) }, "clean EOF after close_notify")
                assertNull(s.input.closedCause)
            } finally {
                c.close()
                s.close()
            }
        }

    /**
     * RFC 9846 section 6.1: a side sends close_notify before it closes, also when a KeyUpdate is queued and nothing was
     * written after it. The byte each way first leaves the reader pumps waiting, so nothing else sends the update.
     */
    @Test fun aCloseAfterAKeyUpdateIsCleanForThePeer(): Unit =
        runBlocking {
            for (server in listOf(false, true)) {
                for (requestPeer in listOf(false, true)) {
                    val (c, s) = both()
                    try {
                        for ((from, to) in listOf(c to s, s to c)) {
                            from.output.writeFully(byteArrayOf(5), 0, 1)
                            from.output.flush()
                            assertContentEquals(byteArrayOf(5), withTimeout(5.seconds) { to.input.readExactly(1) })
                        }
                        val (me, peer) = if (server) s to c else c to s
                        me.keyUpdate(requestPeer)
                        me.output.flushAndClose()
                        val end = withTimeout(5.seconds) { peer.input.readAvailable(ByteArray(8), 0, 8) }
                        assertEquals(-1, end, "clean EOF, server $server, requestPeer $requestPeer")
                        // noted once the transport has taken it: the peer may have read it by then
                        withTimeout(5.seconds) { while (!me.closeNotifySent) yield() }
                    } finally {
                        c.close()
                        s.close()
                    }
                }
            }
        }

    /**
     * An output the application failed (cancelled with a cause, a body cut mid-stream) on a side that has no error alert to
     * send, a TLS 1.3 client: what had been encrypted goes out, then close_notify (RFC 9846 section 6.1), although the writer
     * pump is busy on a full transport when the failure comes; the peer, reading to the end, is told of no truncation.
     */
    @Test fun negative_aClientsFailedOutputEndsWithCloseNotify(): Unit =
        runBlocking {
            val (c, s) = both(pair = BoundedChannelPair())
            try {
                // more than the server takes while its application does not read (its plaintext buffer, about 1 MiB, and
                // the few KiB of the transport): the writer pump is still on this data, not waiting for more, when the
                // failure comes
                c.output.writeFully(ByteArray(3 shl 19), 0, 3 shl 19)
                c.output.flush()
                c.output.cancel(IOException("the application's stream failed"))
                val ended =
                    async {
                        c.abortOutput(IOException("the owner ends it")).also { c.closeTransportOutput() }
                    }
                val got = withTimeout(20.seconds) { readToCleanEnd(s) }
                assertTrue(got < 3 shl 19, "the peer read all $got bytes of a stream that was cut")
                assertTrue(ended.await(), "close_notify left")
                assertTrue(c.closeNotifySent && c.mayEndTransport && !c.alertSent)
            } finally {
                c.close()
                s.close()
            }
        }

    /** What [c] reads until its input ends; fails with the cause of an end that is not clean. */
    private suspend fun readToCleanEnd(c: TlsConnection): Long {
        val buf = ByteArray(8192)
        var got = 0L
        while (true) {
            val n = c.input.readAvailable(buf, 0, buf.size)
            if (n < 0) break
            got += n
        }
        c.input.closedCause?.let { throw it }
        return got
    }

    /**
     * RFC 9846 section 6.1: "Each party MUST send a 'close_notify' alert before closing its write side of the connection,
     * unless it has already sent some error alert". A TLS 1.3 server whose application's stream failed ends with
     * internal_error (80) after what it had sent: the client reads that, then fails with the alert, never a clean end.
     */
    @Test fun negative_aFailedServerOutputSendsInternalError(): Unit =
        runBlocking {
            val (c, s) = both()
            try {
                s.output.writeFully(byteArrayOf(1, 2, 3), 0, 3)
                s.output.flush()
                assertContentEquals(byteArrayOf(1, 2, 3), withTimeout(10.seconds) { c.input.readExactly(3) })
                assertTrue(s.abortOutput(IOException("the application's stream failed")), "the server sent no alert")
                val seen =
                    runCatching {
                        withTimeout(10.seconds) {
                            val buf = ByteArray(64)
                            while (c.input.readAvailable(buf, 0, buf.size) >= 0) continue
                            c.input.closedCause?.let { throw it }
                        }
                    }
                var cause = seen.exceptionOrNull()
                while (cause != null && cause !is TlsException.AlertReceived) cause = cause.cause
                assertEquals(80, cause?.code, "the client saw $seen, not internal_error")
            } finally {
                c.close()
                s.close()
            }
        }

    /**
     * A TLS 1.3 client has no way to send an alert through OpenSSL: its stream ends with close_notify, which
     * [TlsConnection.abortOutput] answers as it does an alert. Its own input ends with the failure all the same, and an abort
     * that comes again changes nothing.
     */
    @Test fun negative_aFailedClientOutputIsAnsweredWithCloseNotify(): Unit =
        runBlocking {
            val (c, s) = both()
            try {
                c.output.writeFully(byteArrayOf(1, 2, 3), 0, 3)
                c.output.flush()
                assertContentEquals(byteArrayOf(1, 2, 3), withTimeout(10.seconds) { s.input.readExactly(3) })
                repeat(2) { assertTrue(c.abortOutput(IOException("the application's stream failed")), "close_notify did not leave") }
                assertEquals(0L, withTimeout(10.seconds) { readToCleanEnd(s) })
                val end = assertFails { withTimeout(10.seconds) { readToCleanEnd(c) } }
                assertTrue("the application's stream failed" in end.stackTraceToString(), "$end")
            } finally {
                c.close()
                s.close()
            }
        }

    /**
     * The peer stops reading: once its transport and its plaintext buffer are full the writer pump waits on the transport for
     * good, and shutdown() must still return at its bound (the KDoc says bounded) instead of waiting for the writer forever.
     * Its close_notify never left: [TlsConnection.closeNotifySent] stays false, so the owner resets the transport instead
     * of a FIN (RFC 9846 section 6.1).
     */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    @Test
    fun negative_shutdownIsBoundedWhenThePeerStopsReading() {
        val (c, s) = both(pair = BoundedChannelPair())
        try {
            runTest(timeout = 30.seconds) {
                // more than the server's plaintext buffer (about 1 MiB, its application never reads) and the few KiB of the
                // transport take, less than the client's own output buffer also holds: the write returns, the rest stays queued
                val data = ByteArray(3 shl 19)
                c.output.writeFully(data, 0, data.size)
                c.output.flush()
                c.shutdown()
                assertEquals(
                    TlsConnection.SHUTDOWN_TIMEOUT.inWholeMilliseconds,
                    testScheduler.currentTime,
                    "shutdown waits its bound, then closes",
                )
                assertEquals(false, c.closeNotifySent, "the bound passed before close_notify left")
            }
        } finally {
            c.close()
            s.close()
        }
    }

    /**
     * shutdown(drainTimeout = null), the server side of an engine that bounds the connection itself: sending what is queued
     * has no bound (the peer reads late, nothing is dropped), and only the wait for the peer's close_notify after it is bounded
     * by SHUTDOWN_TIMEOUT.
     */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    @Test
    fun unboundedDrainStillBoundsTheCloseNotifyWait() {
        val (c, s) = both(pair = BoundedChannelPair())
        try {
            runTest(timeout = 30.seconds) {
                val data = ByteArray(3 shl 19) { it.toByte() } // more than the server's buffers take while it does not read
                c.output.writeFully(data, 0, data.size)
                c.output.flush()
                val done = launch { c.shutdown(drainTimeout = null) }
                advanceTimeBy(10 * TlsConnection.SHUTDOWN_TIMEOUT.inWholeMilliseconds)
                runCurrent()
                assertTrue(done.isActive, "the drain has no bound: after 10 x SHUTDOWN_TIMEOUT it still waits for the reader")
                val drainedAt = testScheduler.currentTime
                // the server reads it all now; it never answers with close_notify, so the client waits out SHUTDOWN_TIMEOUT
                val got = withContext(Dispatchers.Default) { s.input.readExactly(data.size) }
                assertContentEquals(data, got, "nothing queued was dropped")
                done.join()
                assertEquals(
                    drainedAt + TlsConnection.SHUTDOWN_TIMEOUT.inWholeMilliseconds,
                    testScheduler.currentTime,
                    "after the drain, the wait for the peer's close_notify is bounded",
                )
                assertEquals(true, c.closeNotifySent, "close_notify left after the drain")
            }
        } finally {
            c.close()
            s.close()
        }
    }

    @Test fun negative_truncatedTlsStreamIsError(): Unit =
        runBlocking {
            val pair = ChannelPair()
            val (c, s) = both(pair = pair)
            try {
                pair.killServerToClient()
                val e =
                    assertFailsWith<Exception> {
                        withTimeout(5.seconds) { c.input.readExactly(1) }
                    } // ktor wraps the close cause in ClosedByteChannelException
                val tls = generateSequence<Throwable>(e) { it.cause }.filterIsInstance<TlsException>().firstOrNull()
                assertTrue(
                    (tls is TlsException.Protocol && tls.message!!.contains("truncation")) || e.message!!.contains("truncation"),
                    "got $e / cause ${e.cause}",
                )
            } finally {
                c.close()
                s.close()
            }
        }

    /**
     * Bytes the peer sent before the transport ended without close_notify are still delivered; only then does the input
     * fail with the truncation (an HTTP/2 GOAWAY or the last bytes of an HTTP/1.1 response written just before a peer's
     * abortive close were lost with the failure). The truncation itself stays an error (negative_truncatedTlsStreamIsError).
     */
    @Test fun negative_bytesBeforeATruncationAreReadableThenItFails(): Unit =
        runBlocking {
            val pair = ChannelPair()
            val (c, s) = both(pair = pair)
            try {
                s.output.writeFully("before".encodeToByteArray())
                s.output.flush()
                // the bytes are decrypted and waiting in the client's input, unread (awaitContent does not consume them)
                assertTrue(withTimeout(5.seconds) { c.input.awaitContent(6) })
                pair.killServerToClient()
                // waiting for one byte more than were sent ends when the pump met the end of the transport: then it fails
                // with the truncation, without taking the 6 bytes, which are still to be read
                assertFailsWith<Exception> { withTimeout(5.seconds) { c.input.awaitContent(7) } }
                assertTrue(c.input.closedCause != null, "the input knows the failure")
                assertEquals("before", withTimeout(5.seconds) { c.input.readExactly(6) }.decodeToString())
                val e = assertFailsWith<Exception> { withTimeout(5.seconds) { c.input.readExactly(1) } }
                val tls = generateSequence<Throwable>(e) { it.cause }.filterIsInstance<TlsException>().firstOrNull()
                assertTrue(tls is TlsException.Protocol && tls.message!!.contains("truncation"), "got $e / cause ${e.cause}")
                assertEquals(false, c.input.isClosedForRead, "a truncated stream never looks complete")
            } finally {
                c.close()
                s.close()
            }
        }

    @Test fun keyUpdateBothDirections(): Unit =
        runBlocking {
            val (c, s) = both()
            try {
                c.keyUpdate(requestPeer = true)
                roundTrip(c, s, 3000)
                s.keyUpdate()
                roundTrip(c, s, 3000)
            } finally {
                c.close()
                s.close()
            }
        }

    private suspend fun roundTrip(
        c: TlsConnection,
        s: TlsConnection,
        n: Int,
    ) {
        val data = ByteArray(n) { it.toByte() }
        c.output.writeFully(data, 0, n)
        c.output.flush()
        val got = withTimeout(5.seconds) { s.input.readExactly(n) }
        assertContentEquals(data, got)
        s.output.writeFully(got, 0, n)
        s.output.flush()
        assertContentEquals(data, withTimeout(5.seconds) { c.input.readExactly(n) })
    }

    @Test fun negative_alpnMismatchClosesConnection() {
        val pair = ChannelPair()
        val (cd, sd) = connect(TcpFixtures.client { alpn = listOf("other") }, TcpFixtures.server(), pair)
        runBlocking {
            val e = assertFailsWith<TlsException.AlertReceived> { withTimeout(10.seconds) { cd.await() } }
            assertEquals(120, e.code)
            assertFailsWith<TlsException> { withTimeout(10.seconds) { sd.await() } }
        }
    }

    /**
     * Tls12And13 on both sides still negotiates TLS 1.3. The negative control for a TLS 1.2 peer without EMS (threat model
     * section 5) lives in the C suite (`tcp_tls12_profile_and_ems`) and in `ServerTls12JdkClientTest`
     * (`negative_jdkTls12ClientWithoutEmsRefused`): the Kotlin API cannot build a peer without extended master secret.
     */
    @Test fun tls12And13PeersNegotiateTls13() {
        val (c, s) =
            both(
                TcpFixtures.client {
                    versions = TlsVersions.Tls12And13
                    cipherSuites =
                        CipherSuites(listOf("TLS_AES_128_GCM_SHA256"))
                },
                TcpFixtures.server { versions = TlsVersions.Tls12And13 },
            )
        runBlocking {
            try {
                assertEquals(TlsVersion.Tls13, c.protocolVersion)
            } finally {
                c.close()
                s.close()
            }
        }
    }

    @Test fun handshakeTimeout() =
        virtualTest {
            val pair = ChannelPair()
            val e =
                assertFailsWith<TlsException.Protocol> {
                    TlsConnection.client(pair.clientIn, pair.clientOut, TcpFixtures.client { handshakeTimeout = 1.seconds }, seams, cache)
                }
            assertTrue(e.message!!.contains("timed out"), e.message)
            assertEquals(1.seconds, elapsed, "the handshake ends as its timeout is over")
        }

    /** A connection that fails while it is built (here: no reference identifier) frees its SSL* and its context. */
    @Test fun aConnectionThatCannotStartLeaksNoNativeObject() {
        val pair = ChannelPair()
        runBlocking {
            val before = Ksl.liveObjects()
            repeat(50) {
                assertFailsWith<TlsException.Config> {
                    TlsConnection.client(pair.clientIn, pair.clientOut, TcpFixtures.client { serverName = null })
                }
            }
            val after = Ksl.liveObjects()
            // other tests' connections free theirs asynchronously, so a count may drop meanwhile but never grow by 50
            assertTrue(after[KslConst.LIVE_SSL] <= before[KslConst.LIVE_SSL], "SSL objects ${before.toList()} -> ${after.toList()}")
            assertTrue(after[KslConst.LIVE_CTX] <= before[KslConst.LIVE_CTX], "contexts ${before.toList()} -> ${after.toList()}")
        }
    }

    /**
     * Cancelling the job the connection was started in ends it as a close does (the documented contract): the channels fail
     * and the native session is freed, although nobody called close(). It was freed only by close(), so an owner that ended
     * the connection through its job (or never got it: a handshake result dropped by a timeout) leaked the SSL object.
     */
    @Test fun cancellingTheCallersJobFreesTheNativeSession(): Unit =
        virtualTest {
            val clientJob = Job()
            val serverJob = Job()
            val (cd, sd) =
                connectInVirtualTime(TcpFixtures.client(), TcpFixtures.server(), cache, clientJob = clientJob, serverJob = serverJob)
            val c = cd.await()
            val s = sd.await()
            assertTrue(!c.nativeFreedForTest && !s.nativeFreedForTest)
            clientJob.cancel()
            serverJob.cancel()
            pass(Duration.ZERO) // whatever can run has run
            assertTrue(c.nativeFreedForTest && s.nativeFreedForTest, "both native sessions are freed, and no time passed for it")
            assertFailsWith<Exception> { withTimeout(5.seconds) { c.input.readExactly(1) } }
        }

    /**
     * The input of a connection whose job was cancelled fails with a cause ktor keeps on every runtime, never as a clean end.
     * The reader pump cancelled it with the job's own cancellation, a JobCancellationException, which is a CopyableThrowable
     * on the JVM and Android: ktor re-creates such a cause through createCopy() wherever it hands it on, and outside the
     * coroutines debug mode (Android and a JVM without -ea; Kotlin/Native is not affected, its JobCancellationException is
     * not copyable) createCopy() is null, so the input read as ended cleanly, a cancellation as the peer's close_notify (a TlsSocket's relay then ended the application's channel cleanly instead of with its
     * LocalClose). The JVM tests run in debug mode, where the copy survives: the cause's type is what tells.
     */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    @Test
    fun negative_aCancelledJobFailsTheInputWithACauseEveryRuntimeKeeps(): Unit =
        runBlocking {
            val pair = ChannelPair()
            val clientJob = kotlinx.coroutines.Job()
            val (c, s) =
                withTimeout(20.seconds) {
                    val c =
                        async(Dispatchers.Default) { TlsConnection.client(pair.clientIn, pair.clientOut, TcpFixtures.client(), clientJob) }
                    val s = async(Dispatchers.Default) { TlsConnection.server(pair.serverIn, pair.serverOut, TcpFixtures.server()) }
                    c.await() to s.await()
                }
            try {
                clientJob.cancel()
                withTimeout(10.seconds) { while (!c.input.isClosedForRead) runCatching { c.input.awaitContent() } }
                val cause = c.input.closedCause
                assertIs<kotlinx.coroutines.CancellationException>(cause, "the cancelled input's cause")
                assertTrue(
                    cause !is kotlinx.coroutines.CopyableThrowable<*>,
                    "the input's cause is re-created through createCopy(), which is null outside the debug mode: $cause",
                )
            } finally {
                c.close()
                s.close()
            }
        }

    /**
     * A connection whose job is cancelled before its reader pump first ran (the pumps start as the handshake returns; a slow
     * device schedules them late): the pump never reaches its own catch, and the end of the connection's job fails the
     * channels. They fail with the cancellation, as [TlsConnection.input] promises, kept on every runtime, never with a
     * TlsException ("connection closed"), which reads as the peer's or the transport's end.
     */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    @Test
    fun negative_aJobCancelledBeforeTheReaderPumpRanFailsTheChannelsWithTheCancellation(): Unit =
        runBlocking {
            val pair = ChannelPair()
            val clientJob = kotlinx.coroutines.Job()
            val held = CompletableDeferred<Unit>()
            TlsConnection.readerPumpStartForTest = { c ->
                if (c.contextForTest.config.role == TlsRole.Client) {
                    held.complete(Unit)
                    kotlinx.coroutines.awaitCancellation()
                }
            }
            try {
                val (c, s) =
                    withTimeout(20.seconds) {
                        val c =
                            async(
                                Dispatchers.Default,
                            ) { TlsConnection.client(pair.clientIn, pair.clientOut, TcpFixtures.client(), clientJob) }
                        val s = async(Dispatchers.Default) { TlsConnection.server(pair.serverIn, pair.serverOut, TcpFixtures.server()) }
                        c.await() to s.await()
                    }
                try {
                    withTimeout(10.seconds) { held.await() }
                    clientJob.cancel()
                    withTimeout(10.seconds) { while (!c.input.isClosedForRead) runCatching { c.input.awaitContent() } }
                    // the job's end fails the input, then the output, on the thread that completed the job: an input seen
                    // closed says nothing of the output yet (an iOS simulator read the output's cause between the two)
                    withTimeout(10.seconds) { while (!c.output.isClosedForWrite) kotlinx.coroutines.yield() }
                    for ((name, cause) in listOf("input" to c.input.closedCause, "output" to c.output.closedCause)) {
                        assertIs<kotlinx.coroutines.CancellationException>(cause, "the cancelled $name's cause")
                        assertTrue(
                            cause !is kotlinx.coroutines.CopyableThrowable<*>,
                            "the $name's cause is re-created through createCopy(), null outside the debug mode: $cause",
                        )
                    }
                } finally {
                    c.close()
                    s.close()
                }
            } finally {
                TlsConnection.readerPumpStartForTest = null
            }
        }

    /**
     * The handshake reads the peer's chain and the negotiated parameters from ksl outside the session lock: a job cancelled
     * as the handshake completes (an HTTP client call cancelled, a hard stop) must not free the native session under it.
     * Freed at once from the job's end, it was gone while the handshake still used it (a use after free, and a cached
     * session or SNI context assigned after the free was never released). It is freed once the handshake is over, and the
     * handshake fails as a closed connection, not with ksl's "connection closed" state error.
     */
    @Test fun aJobCancelledAsTheHandshakeCompletesDoesNotFreeTheSessionUnderIt(): Unit =
        virtualTest {
            val clientJob = Job()
            var client: TlsConnection? = null
            var freedUnderTheHandshake: Boolean? = null
            TlsConnection.handshakeCompletedForTest = { c ->
                if (c.contextForTest.config.role == TlsRole.Client) {
                    client = c
                    clientJob.cancel()
                    // time passes once nothing else can run: the free, had it been launched, has run by now; the end of the
                    // job ends every other wait of the handshake
                    withContext(NonCancellable) { delay(1.seconds) }
                    freedUnderTheHandshake = c.nativeFreedForTest
                }
            }
            try {
                val (cd, s) = connectInVirtualTime(TcpFixtures.client(), TcpFixtures.server(), cache, clientJob = clientJob)
                val e = assertFailsWith<TlsException.Protocol> { cd.await() }
                assertTrue(e.message!!.contains("connection closed"), e.message)
                assertEquals(false, freedUnderTheHandshake, "the native session was freed while the handshake used it")
                val c = assertNotNull(client)
                pass(Duration.ZERO)
                assertTrue(c.nativeFreedForTest, "and freed once the handshake was over")
                runCatching { s.await() }.getOrNull()?.close()
            } finally {
                TlsConnection.handshakeCompletedForTest = null
            }
        }

    /**
     * A context cancelled at each turn of the handshake, one after the other, until one comes as the handshake completed: every
     * earlier one ends it with a [TlsException], and that last one ends a connection, whose native session is freed.
     */
    @Test fun aContextCancelledAtAnyTurnOfTheHandshakeEndsItCleanly(): Unit =
        virtualTest {
            var turns = 0
            while (true) {
                val pair = ChannelPair()
                val clientJob = Job()
                val (cd, sd) = connectInVirtualTime(TcpFixtures.client(), TcpFixtures.server(), caches.new(), pair, clientJob)
                repeat(turns) { yield() }
                clientJob.cancel()
                val outcome = runCatching { cd.await() }
                pair.killServerToClient()
                runCatching { sd.await() }.getOrNull()?.close()
                val made = outcome.getOrNull()
                if (made != null) {
                    pass(Duration.ZERO)
                    assertTrue(made.nativeFreedForTest, "the cancellation ended the connection made after $turns turns")
                    break
                }
                assertIs<TlsException>(outcome.exceptionOrNull(), "cancelled after $turns turns: $outcome")
                turns++
            }
            assertTrue(turns >= 2, "the handshake was over after $turns turns") // before it starts, and between its flights
        }

    /**
     * Contexts cancelled at any moment of the handshake: never ksl's state error, never a crash (Native would abort). On real
     * threads and in real time, as it is about a cancellation that comes while another thread is inside the handshake.
     */
    @Test fun contextsCancelledDuringTheHandshakeEndItCleanly(): Unit =
        runBlocking {
            repeat(40) { i ->
                val pair = ChannelPair()
                val clientJob = kotlinx.coroutines.Job()
                val s = testScope.async { TlsConnection.server(pair.serverIn, pair.serverOut, TcpFixtures.server()) }
                val c = testScope.async { TlsConnection.client(pair.clientIn, pair.clientOut, TcpFixtures.client(), clientJob) }
                delay((i % 10).toLong())
                clientJob.cancel()
                val outcome = runCatching { withTimeout(20.seconds) { c.await() } }
                outcome.exceptionOrNull()?.let { assertIs<TlsException>(it, "attempt $i: $it") }
                outcome.getOrNull()?.close()
                pair.killServerToClient()
                runCatching { withTimeout(5.seconds) { s.await() } }.getOrNull()?.close()
            }
        }

    /** A transport that failed (a reset) during the handshake is the cause of the handshake's failure, not dropped. */
    @Test fun aFailedTransportIsTheCauseOfAHandshakeFailure(): Unit =
        runBlocking {
            val clientIn = ByteChannel(autoFlush = true)
            val marker = IOException("connection reset (marker)")
            clientIn.cancel(marker)
            val e =
                assertFailsWith<TlsException.Protocol> {
                    withTimeout(10.seconds) { TlsConnection.client(clientIn, ByteChannel(autoFlush = true), TcpFixtures.client()) }
                }
            assertTrue(e.message!!.contains("transport closed"), e.message)
            assertTrue(generateSequence(e.cause) { it.cause }.any { it === marker }, "cause chain of $e: ${e.cause}")
        }

    /** A transport that fails on an established connection is the cause of the input's truncation failure. */
    @Test fun aFailedTransportIsTheCauseOfATruncation(): Unit =
        runBlocking {
            val c2s = ByteChannel(autoFlush = true)
            val s2c = ByteChannel(autoFlush = true)
            val (c, s) =
                withTimeout(20.seconds) {
                    val c = async(Dispatchers.Default) { TlsConnection.client(s2c, c2s, TcpFixtures.client()) }
                    val s = async(Dispatchers.Default) { TlsConnection.server(c2s, s2c, TcpFixtures.server()) }
                    c.await() to s.await()
                }
            try {
                // a round trip first: the server's post-handshake records (TLS 1.3 NewSessionTicket) are fed before its
                // first data, so the hook below meets the record of the byte under test, not a late ticket (on a slow host
                // the ticket could still be on its way and the transport failed before that byte was ever read)
                s.output.writeFully(byteArrayOf(0))
                s.output.flush()
                assertEquals(1, withTimeout(5.seconds) { c.input.readExactly(1) }.size)
                // the transport fails while the client's reader pump is busy with a record, not waiting on it: its next read
                // then answers -1 (ktor-io reads a channel failed with a cause as one that ended); a reader already waiting
                // gets the failure thrown instead
                val marker = IOException("connection reset (marker)")
                var armed = true
                c.refuseFeedForTest = {
                    if (armed) {
                        armed = false
                        s2c.cancel(marker)
                    }
                    false
                }
                s.output.writeFully(byteArrayOf(1))
                s.output.flush()
                assertEquals(1, withTimeout(5.seconds) { c.input.readExactly(1) }.size)
                val e = assertFailsWith<Exception> { withTimeout(5.seconds) { c.input.readExactly(1) } }
                val tls = generateSequence<Throwable>(e) { it.cause }.filterIsInstance<TlsException.Protocol>().first()
                assertTrue(tls.message!!.contains("truncation"), tls.message)
                assertTrue(generateSequence(tls.cause) { it.cause }.any { it === marker }, "cause chain of $tls: ${tls.cause}")
            } finally {
                c.close()
                s.close()
            }
        }

    @Test fun cancellationNotWrapped() =
        virtualTest {
            val pair = ChannelPair()
            assertFailsWith<TimeoutCancellationException> {
                withTimeout(1.seconds) {
                    TlsConnection.client(pair.clientIn, pair.clientOut, TcpFixtures.client { handshakeTimeout = 30.seconds }, seams, cache)
                }
            }
            assertEquals(1.seconds, elapsed, "the caller's timeout ends the handshake at once")
        }
}

class TlsServerTest {
    private val caches = TestCaches()

    @BeforeTest fun load() {
        KslLoader.ensureLoaded()
        runBlocking { SessionCache.Default.clear() }
    }

    @AfterTest fun closeCaches() = caches.close()

    private val proxyIdentity get() = TlsIdentity.fromDer(listOf(TestCerts.proxy), TestCerts.proxyKey.copyOf())
    private val serverIdentity get() = TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())

    @Test fun sniSelectorOverridesIdentity(): Unit =
        runBlocking {
            val seen = CompletableDeferred<ClientHelloInfo>()
            val server =
                TcpFixtures.server {
                    identity = proxyIdentity
                    sniSelector =
                        { info ->
                            seen.complete(info)
                            if (info.serverName == "server.test") ServerTlsOverride(serverIdentity) else null
                        }
                }
            val (cd, sd) = connect(TcpFixtures.client(), server)
            val c = withTimeout(10.seconds) { cd.await() }
            val s = withTimeout(10.seconds) { sd.await() }
            try {
                assertEquals("server.test", seen.await().serverName)
                assertEquals(listOf("x1"), seen.await().alpn)
                assertTrue(seen.await().signatureSchemes.isNotEmpty())
                assertEquals(Certificate(TestCerts.server), c.peerCertificates[0])
            } finally {
                c.close()
                s.close()
            }
        }

    @Test fun negative_unrecognizedSniFatal() {
        val server =
            TcpFixtures.server {
                identity = proxyIdentity
                sniSelector = { null }
            }
        val (cd, _) = connect(TcpFixtures.client(), server)
        runBlocking {
            val e = assertFailsWith<TlsException.AlertReceived> { withTimeout(10.seconds) { cd.await() } }
            assertEquals(112, e.code)
        }
    }

    /**
     * RFC 9114 section 3.1: `h3` identifies HTTP/3 over QUIC, so TLS over TCP never negotiates it from an override's list,
     * even listed first (the server's order decides, RFC 7301 section 3.2); the connection reports the answer's list as set.
     */
    @Test fun negative_anOverrideNeverNegotiatesH3OverTcp(): Unit =
        runBlocking {
            val server = TcpFixtures.server { sniSelector = { ServerTlsOverride(serverIdentity, alpn = listOf("h3", "h3", "x1")) } }
            val (cd, sd) = connect(TcpFixtures.client { alpn = listOf("h3", "x1") }, server)
            val c = withTimeout(10.seconds) { cd.await() }
            val s = withTimeout(10.seconds) { sd.await() }
            try {
                assertEquals("x1", c.negotiatedAlpn)
                assertEquals("x1", s.negotiatedAlpn)
                assertEquals(listOf("h3", "h3", "x1"), s.sniSelectedAlpn)
            } finally {
                c.close()
                s.close()
            }
        }

    /** An override of `h3` alone serves its name over QUIC only: over TCP the handshake ends with `no_application_protocol`. */
    @Test fun negative_anH3OnlyOverrideEndsATcpHandshakeWithNoApplicationProtocol() {
        for (offer in listOf(listOf("h3"), listOf("x1"), emptyList())) {
            val server = TcpFixtures.server { sniSelector = { ServerTlsOverride(serverIdentity, alpn = listOf("h3")) } }
            val (cd, sd) = connect(TcpFixtures.client { alpn = offer }, server)
            runBlocking {
                val e = assertFailsWith<TlsException.AlertReceived>("offer $offer") { withTimeout(10.seconds) { cd.await() } }
                assertEquals(120, e.code, "offer $offer")
                assertFailsWith<TlsException>("offer $offer") { withTimeout(10.seconds) { sd.await() } }
            }
        }
    }

    /**
     * The ALPN a client without the extension gets from a server with [TlsConfig.alpnFallback] `fb` (null: it connected
     * without ALPN), or the alert that ended its handshake: [base] is the server's list, [answer] its selector's, if any.
     */
    @OptIn(ExperimentalKuicksilverApi::class)
    private fun withoutAlpn(
        base: List<String>,
        answer: List<String>? = null,
        selector: Boolean = answer != null,
        offer: List<String> = emptyList(),
        fb: String? = "fb",
    ): String =
        runBlocking {
            val server =
                TcpFixtures.server {
                    alpn = base
                    expert { alpnFallback = fb }
                    if (selector) sniSelector = { ServerTlsOverride(serverIdentity, alpn = answer) }
                }
            val (cd, sd) = connect(TcpFixtures.client { alpn = offer }, server)
            val c = runCatching { withTimeout(10.seconds) { cd.await() } }
            val s = runCatching { withTimeout(10.seconds) { sd.await() } }
            try {
                c.exceptionOrNull()?.let { e ->
                    assertTrue(s.isFailure, "the server completed a handshake its client saw fail: $e")
                    return@runBlocking "alert ${(e as? TlsException.AlertReceived)?.code ?: e}"
                }
                assertEquals(c.getOrThrow().negotiatedAlpn, s.getOrThrow().negotiatedAlpn)
                c.getOrThrow().negotiatedAlpn ?: "none"
            } finally {
                c.getOrNull()?.close()
                s.getOrNull()?.close()
            }
        }

    /**
     * RFC 9113 section 3.3: "HTTP/2 connections over TLS MUST use protocol negotiation in TLS", so a client without ALPN speaks
     * the fallback protocol; where the protocols in effect leave it out, the handshake ends with `no_application_protocol`
     * (120, as RFC 9001 section 8.1 for a QUIC client that negotiated none), on the base configuration and an override alike.
     */
    @Test fun negative_aClientWithoutAlpnIsRefusedWhereTheFallbackIsNotOffered() {
        assertEquals("alert 120", withoutAlpn(base = listOf("x1")), "the base configuration, no selector")
        assertEquals("alert 120", withoutAlpn(base = listOf("x1"), selector = true), "a selector answer without alpn: the base list")
        assertEquals("alert 120", withoutAlpn(base = listOf("x1", "fb"), answer = listOf("x1")), "the answer's list")
        assertEquals("alert 120", withoutAlpn(base = listOf("x1", "fb"), answer = listOf("h3")), "h3 alone stays 120")
        assertEquals("alert 120", withoutAlpn(base = listOf("x1", "fb"), answer = listOf("h3", "x1")), "h3 dropped first")
    }

    /**
     * A server's own list over TCP goes without `h3` too, as an answer's does: `h3` listed first is never selected, and a list
     * of `h3` alone refuses every client (RFC 9114 section 3.1, RFC 7301 section 3.2).
     */
    @Test fun negative_aServersOwnH3IsNeverSelectedOverTcp() {
        assertEquals("x1", withoutAlpn(base = listOf("h3", "x1"), offer = listOf("h3", "x1"), fb = null))
        assertEquals("alert 120", withoutAlpn(base = listOf("h3"), offer = listOf("h3"), fb = null))
        assertEquals("alert 120", withoutAlpn(base = listOf("h3"), fb = null), "a client without ALPN too")
        assertEquals("alert 120", withoutAlpn(base = listOf("h3", "fb"), offer = listOf("h3"), fb = "fb"), "only h3 offered")
        assertEquals("none", withoutAlpn(base = listOf("h3", "fb"), fb = "fb"), "the fallback is listed beside h3")
    }

    /** The controls: the fallback offered, an empty list (no ALPN), a client with ALPN, and no fallback (OpenSSL's default). */
    @Test fun aClientWithoutAlpnConnectsWhereTheFallbackIsOfferedOrNoneIsSet() {
        assertEquals("none", withoutAlpn(base = listOf("x1", "fb")))
        assertEquals("none", withoutAlpn(base = listOf("x1"), answer = listOf("fb", "x1")))
        assertEquals("none", withoutAlpn(base = listOf("x1", "fb"), selector = true))
        assertEquals("none", withoutAlpn(base = listOf("x1"), answer = emptyList()), "an empty answer: no ALPN")
        assertEquals("none", withoutAlpn(base = emptyList()), "a server without ALPN")
        assertEquals("none", withoutAlpn(base = listOf("x1"), fb = null), "no fallback: completes without ALPN")
        assertEquals("none", withoutAlpn(base = listOf("x1"), answer = listOf("x1"), fb = null))
        assertEquals("x1", withoutAlpn(base = listOf("x1"), offer = listOf("x1")), "a client with ALPN is not concerned")
        assertEquals("x1", withoutAlpn(base = listOf("x1", "fb"), answer = listOf("x1"), offer = listOf("x1")))
        assertEquals("alert 120", withoutAlpn(base = listOf("x1"), offer = listOf("fb")), "an offer without overlap stays 120")
    }

    /** A client without ALPN over TCP never speaks HTTP/3, which is QUIC only (RFC 9114 section 3.1): `h3` is no fallback. */
    @OptIn(ExperimentalKuicksilverApi::class)
    @Test
    fun negative_alpnFallbackIsForServersAndANameOfOneToTwoHundredFiftyFiveBytes() {
        assertFailsWith<TlsException.Config> { TcpFixtures.server { expert { alpnFallback = "h3" } } }
        assertFailsWith<TlsException.Config> { TcpFixtures.client { expert { alpnFallback = "http/1.1" } } }
        assertFailsWith<TlsException.Config> { TcpFixtures.server { expert { alpnFallback = "" } } }
        assertFailsWith<TlsException.Config> { TcpFixtures.server { expert { alpnFallback = "x".repeat(256) } } }
    }

    /** An empty override list keeps meaning "no ALPN" over TCP, as an empty [TlsConfig.alpn] does. */
    @Test fun anEmptyOverrideListNegotiatesNoAlpnOverTcp(): Unit =
        runBlocking {
            val server = TcpFixtures.server { sniSelector = { ServerTlsOverride(serverIdentity, alpn = emptyList()) } }
            val (cd, sd) = connect(TcpFixtures.client(), server)
            val c = withTimeout(10.seconds) { cd.await() }
            val s = withTimeout(10.seconds) { sd.await() }
            try {
                assertEquals(null, c.negotiatedAlpn)
                assertEquals(null, s.negotiatedAlpn)
            } finally {
                c.close()
                s.close()
            }
        }

    /**
     * RFC 9846 section 9.2: "Servers requiring this extension SHOULD respond to a ClientHello lacking a "server_name" extension
     * by terminating the connection with a "missing_extension" alert": a server with only an sniSelector, whose selector has
     * nothing for a ClientHello without SNI, has no identity to answer it with.
     */
    @Test fun negative_noSniWithoutDefaultIdentityEndsWithMissingExtension() {
        val server =
            tlsConfig(TlsRole.Server) {
                alpn = listOf("x1")
                sniSelector = { info -> if (info.serverName == "server.test") ServerTlsOverride(serverIdentity) else null }
            }
        val client =
            tlsConfig(TlsRole.Client) {
                alpn = listOf("x1")
                serverName = "127.0.0.1" // IP literal: no SNI
                trust = TrustConfig.AnchoredCa(listOf(Fixtures.testCa))
            }
        val (cd, _) = connect(client, server)
        runBlocking {
            val e = assertFailsWith<TlsException.AlertReceived> { withTimeout(10.seconds) { cd.await() } }
            assertEquals(109, e.code)
        }
    }

    @Test fun noSniUsesDefaultIdentity(): Unit =
        runBlocking {
            val seen = CompletableDeferred<String?>()
            val server =
                TcpFixtures.server {
                    sniSelector = { info ->
                        seen.complete(info.serverName)
                        null
                    }
                }
            val client =
                tlsConfig(TlsRole.Client) {
                    alpn = listOf("x1")
                    serverName = "127.0.0.1"
                    trust =
                        TrustConfig.AnchoredCa(listOf(Fixtures.testCa))
                } // IP literal: no SNI
            val (cd, sd) = connect(client, server)
            val c = withTimeout(10.seconds) { cd.await() }
            val s = withTimeout(10.seconds) { sd.await() }
            try {
                assertNull(seen.await(), "no SNI for an IP literal")
                assertEquals(1, c.peerCertificates.size)
            } finally {
                c.close()
                s.close()
            }
        }

    /** RFC 6066 section 3 ( literal IP addresses are not permitted in server_name): an IP serverName is never sent as SNI, also when ExpectedName supplies a DNS reference. */
    @Test fun ipServerNameNeverSentAsSni(): Unit =
        runBlocking {
            val seen = CompletableDeferred<String?>()
            val server =
                TcpFixtures.server {
                    sniSelector = { info ->
                        seen.complete(info.serverName)
                        null
                    }
                }
            val client =
                tlsConfig(TlsRole.Client) {
                    alpn = listOf("x1")
                    serverName = "127.0.0.1"
                    trust =
                        TrustConfig.ExpectedName("server.test", base = TrustConfig.AnchoredCa(listOf(Fixtures.testCa)))
                }
            val (cd, sd) = connect(client, server)
            val c = withTimeout(10.seconds) { cd.await() }
            val s = withTimeout(10.seconds) { sd.await() }
            try {
                assertNull(withTimeout(5.seconds) { seen.await() }, "no SNI for an IP literal")
            } finally {
                c.close()
                s.close()
            }
        }

    /** ClientAuth.Optional + Pinned (review T3): a client without a certificate is accepted (TlsConfig.clientAuth KDoc), a presented one must match a pin. */
    @Test fun clientAuthOptionalPinnedAcceptsClientWithoutCertificate(): Unit =
        runBlocking {
            val ca = TrustConfig.AnchoredCa(listOf(Fixtures.testCa))
            val server =
                TcpFixtures.server {
                    clientAuth = ClientAuth.Optional
                    trust = TrustConfig.Pinned(setOf(Certificate(TestCerts.proxy).spkiSha256), base = ca)
                }
            val (c, s) = both(TcpFixtures.client(), server)
            try {
                assertTrue(s.peerCertificates.isEmpty(), "no client certificate")
            } finally {
                c.close()
                s.close()
            }
            val (cd, sd) =
                connect(
                    TcpFixtures.client {
                        identity =
                            TlsIdentity.fromDer(listOf(TestCerts.client), TestCerts.clientKey.copyOf())
                    },
                    server,
                )
            assertIs<VerifyReason.PinMismatch>(assertFailsWith<TlsException.Verify> { withTimeout(10.seconds) { sd.await() } }.reason)
            cd.closeIfMade()
        }

    @Test fun clientAuthRequiredAnchoredCaAndPinned(): Unit =
        runBlocking {
            val ca = TrustConfig.AnchoredCa(listOf(Fixtures.testCa))
            val ok =
                both(
                    TcpFixtures.client { identity = TlsIdentity.fromDer(listOf(TestCerts.client), TestCerts.clientKey.copyOf()) },
                    TcpFixtures.server {
                        clientAuth =
                            ClientAuth.Required
                        ; trust = ca
                    },
                )
            try {
                assertEquals(Certificate(TestCerts.client), ok.second.peerCertificates[0])
            } finally {
                ok.first.close()
                ok.second.close()
            }
            val (badClient, bad) =
                connect(
                    TcpFixtures.client {
                        identity =
                            TlsIdentity.fromDer(listOf(TestCerts.clientOtherCa), TestCerts.clientOtherCaKey.copyOf())
                    },
                    TcpFixtures.server {
                        clientAuth =
                            ClientAuth.Required
                        ; trust = ca
                    },
                )
            assertFailsWith<TlsException.Verify> { withTimeout(10.seconds) { bad.await() } }
            badClient.closeIfMade()
            val pinned = TrustConfig.Pinned(setOf(Certificate(TestCerts.proxy).spkiSha256), base = ca)
            val (pinBadClient, pinBad) =
                connect(
                    TcpFixtures.client {
                        identity =
                            TlsIdentity.fromDer(listOf(TestCerts.client), TestCerts.clientKey.copyOf())
                    },
                    TcpFixtures.server {
                        clientAuth =
                            ClientAuth.Required
                        ; trust = pinned
                    },
                )
            val e = assertFailsWith<TlsException.Verify> { withTimeout(10.seconds) { pinBad.await() } }
            assertIs<VerifyReason.PinMismatch>(e.reason)
            // refused after the client's handshake completed: its connection ends with the alert (RFC 9846 section 6.2)
            val refused = withTimeout(10.seconds) { pinBadClient.await() }
            try {
                refused.assertRefusedWith(42)
            } finally {
                refused.close()
            }
        }

    /**
     * Threat model 5, item 2: a server pinning client certificates issues no ticket before its pin verdict. TLS 1.3: the
     * ticket is explicit, after the verdict, so a rejected client caches nothing. TLS 1.2 (a raw ksl client, TlsConfig cannot cap a peer
     * at 1.2): the pins are judged with the certificate, before any ticket, so the client's handshake fails and leaves no session.
     */
    @Test fun negative_serverTicketBeforePinVerdict(): Unit =
        runBlocking {
            val ca = TrustConfig.AnchoredCa(listOf(Fixtures.testCa))
            // the client's certificate does not match
            val pinned = TrustConfig.Pinned(setOf(Certificate(TestCerts.proxy).spkiSha256), base = ca)
            val server =
                TcpFixtures.server {
                    versions = TlsVersions.Tls12And13
                    clientAuth = ClientAuth.Required
                    trust = pinned
                }
            val cache = caches.new() // of this test alone: a late ticket of another test's connection is no ticket of this server
            val (cd, sd) =
                connect(
                    TcpFixtures.client {
                        identity = TlsIdentity.fromDer(listOf(TestCerts.client), TestCerts.clientKey.copyOf())
                    },
                    server,
                    clientCache = cache,
                )
            assertIs<VerifyReason.PinMismatch>(assertFailsWith<TlsException.Verify> { withTimeout(10.seconds) { sd.await() } }.reason)
            // the client reads to the end of what the server sent (its alert): a ticket sent before the verdict would have
            // been read, and stored, by then; closing at once could close ahead of it
            runCatching {
                withTimeout(10.seconds) {
                    val c = cd.await()
                    try {
                        c.input.discard()
                    } finally {
                        c.close()
                    }
                }
            }
            assertEquals(0, cache.size(), "TLS 1.3: no ticket reached the rejected client")

            val pair = ChannelPair()
            val sd2 = testScope.async { TlsConnection.server(pair.serverIn, pair.serverOut, server) }
            val ctx = Ksl.ctxNew(KslConst.CLIENT)
            try {
                Ksl.ctxSetAlpn(ctx, byteArrayOf(2, 'x'.code.toByte(), '1'.code.toByte()))
                Ksl.ctxSetIdentity(ctx, listOf(TestCerts.client), TestCerts.clientKey.copyOf())
                Ksl.ctxSetOption(ctx, KslConst.OPT_MIN_VERSION, KslConst.TLS1_2)
                Ksl.ctxSetOption(ctx, KslConst.OPT_MAX_VERSION, KslConst.TLS1_2)
                Ksl.ctxSetOption(ctx, KslConst.OPT_VERIFY_MODE, KslConst.VERIFY_NONE)
                Ksl.ctxFreeze(ctx)
                val ssl = Ksl.sslNew(ctx, KslConst.MODE_TCP)
                try {
                    val refused =
                        assertFailsWith<KslException.Internal> {
                            withTimeout(10.seconds) { rawHandshake(ssl, pair.clientIn, pair.clientOut) }
                        }
                    assertEquals(0x100 or 42, refused.alert, "the server's bad_certificate")
                    assertIs<VerifyReason.PinMismatch>(
                        assertFailsWith<TlsException.Verify> { withTimeout(10.seconds) { sd2.await() } }.reason,
                    )
                    assertEquals(0L, Ksl.sslGet1Session(ssl), "TLS 1.2: no resumable session was handed out before the verdict")
                } finally {
                    Ksl.sslFree(ssl)
                }
            } finally {
                Ksl.ctxFree(ctx)
            }
        }

    /**
     * Threat model 5, item 2, through an SNI override (review T1): the base configuration asks for no client certificate and
     * issues tickets in the handshake, the selector's override pins client certificates. The override's settings must be in
     * effect: no ticket before its pin verdict, so a client whose CA-issued certificate is not pinned can never resume past the pin.
     */
    @Test fun negative_sniOverridePinnedClientsNoTicketBeforeVerdict(): Unit =
        runBlocking {
            val pinned =
                TrustConfig.Pinned(setOf(Certificate(TestCerts.proxy).spkiSha256), base = TrustConfig.AnchoredCa(listOf(Fixtures.testCa)))
            val server =
                TcpFixtures.server {
                    sniSelector = { ServerTlsOverride(serverIdentity, clientAuth = ClientAuth.Required, trust = pinned) }
                }
            val client = TcpFixtures.client { identity = TlsIdentity.fromDer(listOf(TestCerts.client), TestCerts.clientKey.copyOf()) }
            val cache = caches.new()
            repeat(2) { attempt ->
                val (cd, sd) = connect(client, server, clientCache = cache)
                val e = assertFailsWith<TlsException.Verify>("attempt $attempt") { withTimeout(10.seconds) { sd.await() } }
                assertIs<VerifyReason.PinMismatch>(e.reason, "attempt $attempt: the pin is checked")
                // the server's alert follows anything it sent: reading to the end has processed a ticket, if one came
                runCatching {
                    withTimeout(10.seconds) {
                        val c = cd.await()
                        try {
                            c.input.discard()
                        } finally {
                            c.close()
                        }
                    }
                }
                assertEquals(0, cache.size(), "attempt $attempt: no ticket reached the rejected client")
            }
        }

    /**
     * A public operation that fails in the native layer fails as the TLS surface documents it, never with the native
     * layer's own exception: TLS 1.2 has no KeyUpdate (RFC 5246), so [TlsConnection.keyUpdate] on such a connection is a
     * [TlsException.Protocol]; on a closed connection it is a call in the wrong state.
     */
    @Test fun negative_keyUpdateOnTls12IsATlsFailure(): Unit =
        runBlocking {
            val pair = ChannelPair()
            val sd =
                testScope.async {
                    TlsConnection.server(
                        pair.serverIn,
                        pair.serverOut,
                        TcpFixtures.server {
                            versions =
                                TlsVersions.Tls12And13
                        },
                    )
                }
            val ctx = Ksl.ctxNew(KslConst.CLIENT)
            try {
                Ksl.ctxSetAlpn(ctx, byteArrayOf(2, 'x'.code.toByte(), '1'.code.toByte()))
                Ksl.ctxSetOption(ctx, KslConst.OPT_MIN_VERSION, KslConst.TLS1_2)
                Ksl.ctxSetOption(ctx, KslConst.OPT_MAX_VERSION, KslConst.TLS1_2)
                Ksl.ctxSetOption(ctx, KslConst.OPT_VERIFY_MODE, KslConst.VERIFY_NONE)
                Ksl.ctxFreeze(ctx)
                val ssl = Ksl.sslNew(ctx, KslConst.MODE_TCP)
                try {
                    assertEquals(KslConst.OK, withTimeout(10.seconds) { rawHandshake(ssl, pair.clientIn, pair.clientOut) })
                    val s = withTimeout(10.seconds) { sd.await() }
                    try {
                        assertEquals(TlsVersion.Tls12, s.protocolVersion)
                        val e = assertFailsWith<TlsException.Protocol> { s.keyUpdate() }
                        assertIs<KslException.Internal>(e.cause, "the native failure is the cause")
                        assertFailsWith<TlsException.Protocol> { s.keyUpdate(requestPeer = true) }
                    } finally {
                        s.close()
                    }
                    assertFailsWith<IllegalStateException> { s.keyUpdate() }
                    assertFailsWith<IllegalStateException> { s.channelBinding() }
                } finally {
                    Ksl.sslFree(ssl)
                }
            } finally {
                Ksl.ctxFree(ctx)
            }
        }

    private fun both(
        client: TlsConfig,
        server: TlsConfig,
    ): Pair<TlsConnection, TlsConnection> =
        runBlocking {
            val (cd, sd) = connect(client, server)
            withTimeout(20.seconds) {
                cd.await() to
                    sd.await()
            }
        }
}

class SessionResumptionTest {
    private val caches = TestCaches()

    /** The tickets of this test alone: another test's connection may still store one in [SessionCache.Default]. */
    private val cache = caches.new()

    @BeforeTest fun load() {
        KslLoader.ensureLoaded()
        runBlocking { SessionCache.Default.clear() }
    }

    @AfterTest fun closeCaches() = caches.close()

    private fun once(
        client: TlsConfig,
        server: TlsConfig,
        exchange: Boolean = true,
    ): Pair<TlsConnection, Boolean> =
        runBlocking {
            val (cd, sd) = connect(client, server, clientCache = cache)
            val c = withTimeout(20.seconds) { cd.await() }
            val s = withTimeout(20.seconds) { sd.await() }
            if (exchange) {
                c.output.writeFully(byteArrayOf(1), 0, 1)
                c.output.flush()
                s.input.readExactly(1)
                s.output.writeFully(byteArrayOf(2), 0, 1)
                s.output.flush()
                c.input.readExactly(1)
                // the tickets travel before that byte, and each is stored before what follows it is handed on
                assertTrue(cache.peek(keyOf(client)), "a ticket is cached")
            }
            val reused = c.sessionReused && s.sessionReused
            c.close()
            s.close()
            c to reused
        }

    private fun keyOf(client: TlsConfig) = SessionCache.key(client.serverName, "server.test", client.trust, client.identity)

    private fun stored(key: String): Boolean = runBlocking { cache.peek(key) }

    /**
     * ADR-0011 (review T4): on the OpenSSL verifier's path (AnchoredCa here, Platform on Linux) a resumption verifies the cached
     * chain again; a chain that expired since the full handshake is not resumed, the client runs a full handshake instead.
     */
    @Test fun negative_resumptionRechecksCachedChainOnOpenSslPath() {
        val client = TcpFixtures.client()
        val server = TcpFixtures.server()
        once(client, server)
        resumptionClockSkewForTest = 101L * 366 * 24 * 3600 // past the test certificates' notAfter (2126)
        try {
            val (_, r) = once(client, server)
            assertTrue(!r, "an expired cached chain is never resumed")
        } finally {
            resumptionClockSkewForTest = 0
        }
        val (_, r2) = once(client, server)
        assertTrue(r2, "control: the fresh ticket of that full handshake resumes")
    }

    @Test fun secondConnectionResumes() {
        val client = TcpFixtures.client()
        val server = TcpFixtures.server()
        val (_, r1) = once(client, server)
        assertTrue(!r1, "first connection is a full handshake")
        val key = SessionCache.key("server.test", "server.test", client.trust, null)
        assertTrue(stored(key), "ticket stored")
        val (c2, r2) = once(client, server)
        assertTrue(r2, "second connection resumes")
        assertEquals(1, c2.peerCertificates.size, "chain comes from the cache on a resumed handshake")
        assertTrue(stored(key), "the resumed connection stored the fresh ticket")
        assertEquals(6, runBlocking { cache.size() }, "in place of the one it consumed of the six")
    }

    /**
     * The ticket travels before the data that follows it, so it is cached before the application sees that data: a
     * client that reads one response and closes keeps its ticket (run 38287900994, SocketTlsTest on the macOS runner).
     * The ticket goes into the connection's own cache (an engine's), not into [SessionCache.Default].
     */
    @Test fun ticketCachedBeforeTheDataThatFollowsIt() {
        // pins of this test alone make its key in the process-wide cache its own
        val pins = setOf(Certificate(TestCerts.server).spkiSha256, Certificate(TestCerts.proxy).spkiSha256)
        val client = TcpFixtures.client { trust = TrustConfig.Pinned(pins, base = TrustConfig.AnchoredCa(listOf(Fixtures.testCa))) }
        val key = keyOf(client)
        repeat(100) { round ->
            runBlocking {
                val own = SessionCache()
                val (cd, sd) = connect(client, TcpFixtures.server(), clientCache = own)
                val c = withTimeout(20.seconds) { cd.await() }
                val s = withTimeout(20.seconds) { sd.await() }
                s.output.writeFully(byteArrayOf(2), 0, 1)
                s.output.flush()
                c.input.readExactly(1)
                val cached = own.peek(key)
                c.close()
                s.close()
                own.clear()
                assertTrue(cached, "round $round: the ticket that preceded the data is cached")
                assertTrue(!SessionCache.Default.peek(key), "round $round: the ticket stays in the connection's own cache")
            }
        }
    }

    /**
     * RFC 9846 appendix C.4: "Servers that issue tickets SHOULD offer at least as many tickets as the number of connections that
     * a client might use; for example, a web browser using HTTP/1.1 [RFC9112] might open six connections to a server". A TCP
     * full handshake leaves six tickets, so six connections opened together all resume.
     */
    @Test fun sixConnectionsResumeFromOneFullHandshake() {
        val client = TcpFixtures.client()
        val server = TcpFixtures.server()
        val (_, r1) = once(client, server)
        assertTrue(!r1, "first connection is a full handshake")
        assertEquals(6, runBlocking { cache.size() }, "the full handshake left six tickets")
        val resumed = List(6) { once(client, server, exchange = false).second }
        assertTrue(resumed.all { it }, "all six connections resumed: $resumed")
    }

    @Test fun ticketIsSingleUse() {
        val client = TcpFixtures.client()
        val server = TcpFixtures.server()
        once(client, server)
        val key = SessionCache.key("server.test", "server.test", client.trust, null)
        assertTrue(stored(key))
        val (_, r2) = once(client, server)
        assertTrue(r2)
        assertTrue(stored(key))
        assertEquals(6, runBlocking { cache.size() }, "one of the six was consumed, and a fresh one stored")
        val (_, r3) = once(client, server)
        assertTrue(r3, "every resumed connection leaves a fresh ticket behind")
        runBlocking { cache.clear() }
        val (_, r4) = once(client, server)
        assertTrue(!r4, "a consumed ticket is never replayed")
    }

    @Test fun cacheKeyIncludesClientIdentity() {
        val ca = TrustConfig.AnchoredCa(listOf(Fixtures.testCa))
        val id = TlsIdentity.fromDer(listOf(TestCerts.client), TestCerts.clientKey.copyOf())
        val plain = TcpFixtures.client()
        val withId = TcpFixtures.client { identity = id }
        val server =
            TcpFixtures.server {
                clientAuth =
                    ClientAuth.Optional
                ; trust = ca
            }
        assertTrue(keyOf(plain) != keyOf(withId), "their tickets are kept apart")
        once(plain, server)
        val (_, r) = once(withId, server)
        assertTrue(!r, "a client with another identity never resumes the anonymous session")
    }

    @Test fun serverPinnedClientCertResumes() {
        val ca = TrustConfig.AnchoredCa(listOf(Fixtures.testCa))
        val id = TlsIdentity.fromDer(listOf(TestCerts.client), TestCerts.clientKey.copyOf())
        val client = TcpFixtures.client { identity = id }
        val server =
            TcpFixtures.server {
                clientAuth = ClientAuth.Required
                trust =
                    TrustConfig.Pinned(setOf(Certificate(TestCerts.client).spkiSha256), base = ca)
            }
        val (_, r1) = once(client, server)
        assertTrue(!r1)
        val (_, r2) = once(client, server)
        assertTrue(r2, "pinned client certificate re-checked from the session, handshake resumes")
        assertEquals(6, runBlocking { cache.size() }, "one of the six was consumed, and the resumed connection brought a fresh one")
    }

    /** A resumed handshake carries only the client's leaf, so a CA pin (AnyInValidatedChain) cannot be re-checked; the verdict of the full handshake travels with the ticket. */
    @Test fun serverChainScopePinnedClientResumes() {
        val ca = TrustConfig.AnchoredCa(listOf(Fixtures.testCa))
        val client = TcpFixtures.client { identity = TlsIdentity.fromDer(listOf(TestCerts.client), TestCerts.clientKey.copyOf()) }
        val server =
            TcpFixtures.server {
                clientAuth = ClientAuth.Required
                trust =
                    TrustConfig.Pinned(setOf(Fixtures.testCa.spkiSha256), PinScope.AnyInValidatedChain, ca)
            }
        val (_, r1) = once(client, server)
        assertTrue(!r1)
        val (_, r2) = once(client, server)
        assertTrue(r2, "a client pinned through its CA resumes")
    }

    /** The verdict is bound to the server's trust configuration; a ticket another configuration issued (process-wide ticket keys) is not resumed. */
    @Test fun serverTicketFromOtherTrustConfigNotResumed() {
        val ca = TrustConfig.AnchoredCa(listOf(Fixtures.testCa))
        val client = TcpFixtures.client { identity = TlsIdentity.fromDer(listOf(TestCerts.client), TestCerts.clientKey.copyOf()) }
        once(
            client,
            TcpFixtures.server {
                clientAuth = ClientAuth.Required
                trust = ca
            },
        )
        val pinnedServer =
            TcpFixtures.server {
                clientAuth = ClientAuth.Required
                trust =
                    TrustConfig.Pinned(setOf(Certificate(TestCerts.client).spkiSha256), base = ca)
            }
        val (_, r) = once(client, pinnedServer)
        assertTrue(!r, "full handshake (and pin check) under the other configuration")
        // both pin their clients, so both mark their tickets as judged: the configuration alone keeps them apart
        val otherPins =
            TcpFixtures.server {
                clientAuth = ClientAuth.Required
                trust =
                    TrustConfig.Pinned(setOf(Certificate(TestCerts.client).spkiSha256, Certificate(TestCerts.proxy).spkiSha256), base = ca)
            }
        assertTrue(once(client, pinnedServer).second, "control: its own ticket resumes")
        assertTrue(!once(client, otherPins).second, "a full handshake under other pins")
    }

    @Test fun negative_resumedSessionRechecksPin() {
        var accept = true
        val verifier =
            CertificateVerifier {
                chain,
                _,
                _,
                ->
                if (accept) VerifyResult.Accepted(chain) else VerifyResult.Rejected(VerifyReason.PinMismatch(chain.map { it.spkiSha256 }))
            }
        val client = TcpFixtures.client { trust = TrustConfig.Custom(verifier) }
        val server = TcpFixtures.server()
        once(client, server)
        assertTrue(once(client, server).second, "control: with an accepting verifier the ticket resumes")
        accept = false
        runBlocking {
            val (cd, sd) = connect(client, server, clientCache = cache)
            val e = assertFailsWith<TlsException.Verify> { withTimeout(10.seconds) { cd.await() } }
            assertIs<VerifyReason.PinMismatch>(e.reason)
            sd.closeIfMade()
        }
    }

    @Test fun cacheKeyIncludesTrustConfig() {
        val server = TcpFixtures.server()
        once(TcpFixtures.client(), server)
        val other =
            TcpFixtures.client {
                trust =
                    TrustConfig.Pinned(
                        setOf(Certificate(TestCerts.server).spkiSha256),
                        base = TrustConfig.AnchoredCa(listOf(Fixtures.testCa)),
                    )
            }
        val (c2, r) = once(other, server)
        assertEquals(1, c2.peerCertificates.size)
        assertTrue(!r, "different trust config: no resumption")
        assertTrue(stored(SessionCache.key("server.test", "server.test", other.trust, null)))
    }
}

/** Drives a raw `ksl` TCP session over channels until its handshake completes; returns the last drive result. */
internal suspend fun rawHandshake(
    ssl: Long,
    input: ByteReadChannel,
    output: ByteWriteChannel,
): Int {
    val buf = ByteArray(16 * 1024)
    while (true) {
        val rc = Ksl.drive(ssl)
        while (true) {
            val n = Ksl.tcpDrain(ssl, buf, 0, buf.size)
            if (n <= 0) break
            output.writeFully(buf, 0, n)
        }
        output.flush()
        if (rc != KslConst.WANT_READ) return rc
        val n = input.readAvailable(buf, 0, buf.size)
        if (n < 0) return rc
        var off = 0
        while (off < n) {
            val used = Ksl.tcpFeed(ssl, buf, off, n - off)
            if (used <= 0) return rc
            off += used
        }
    }
}
