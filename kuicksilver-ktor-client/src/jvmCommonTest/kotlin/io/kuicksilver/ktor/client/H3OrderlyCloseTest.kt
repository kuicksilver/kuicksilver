// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.network.sockets.SocketTimeoutException
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.timeout
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.prepareGet
import io.ktor.client.request.preparePost
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsChannel
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.server.request.receiveChannel
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.afterRequestHeadersForTest
import io.kuicksilver.ktor.client.h3.H3Pool
import io.kuicksilver.quic.QlogSink
import io.kuicksilver.quic.QlogTrace
import io.kuicksilver.quic.awaitSendsSettled
import io.kuicksilver.quic.peerEndWaitForTest
import io.kuicksilver.quic.runtime.finWritten
import io.kuicksilver.tls.TlsRole
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.updateAndGet
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import kotlinx.io.readByteArray
import java.net.InetSocketAddress
import java.net.SocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/**
 * The engine's close of its HTTP/3 connections over a path that drops what the client sends for a moment, as a server's
 * full receive buffer does (about 208 KiB by default on Linux and Android, filled by an upload): JVM and Android, a UDP
 * relay between the client and the server.
 */
class H3OrderlyCloseTest {
    /**
     * Forwards UDP between one client and [upstream]; while [blackoutUntil] is ahead, every datagram of the client is
     * dropped ([dropped] counts them). The server's answers always pass.
     */
    private class Relay(
        upstream: InetSocketAddress,
    ) {
        private val down: DatagramChannel = DatagramChannel.open().bind(InetSocketAddress("127.0.0.1", 0))
        private val up: DatagramChannel = DatagramChannel.open().bind(InetSocketAddress("127.0.0.1", 0))

        @Volatile private var client: SocketAddress? = null

        /** Until this `System.nanoTime()`, the client's datagrams are dropped. */
        @Volatile var blackoutUntil = 0L

        /** Until this `System.nanoTime()`, one datagram of the client in 100 ms passes and the others are dropped. */
        @Volatile var crawlUntil = 0L

        @Volatile var dropped = 0

        val port: Int get() = (down.localAddress as InetSocketAddress).port

        private val toServer =
            thread(isDaemon = true, name = "relay-up") {
                val b = ByteBuffer.allocate(2048)
                var passed = System.nanoTime()
                while (true) {
                    b.clear()
                    client = runCatching { down.receive(b) }.getOrNull() ?: break
                    if (System.nanoTime() - blackoutUntil < 0) {
                        dropped++
                        continue
                    }
                    val now = System.nanoTime()
                    if (now - crawlUntil < 0 && now - passed < 100_000_000L) {
                        dropped++
                        continue
                    }
                    passed = now
                    b.flip()
                    if (runCatching { up.send(b, upstream) }.isFailure) break
                }
            }

        private val toClient =
            thread(isDaemon = true, name = "relay-down") {
                val b = ByteBuffer.allocate(2048)
                while (true) {
                    b.clear()
                    runCatching { up.receive(b) }.getOrNull() ?: break
                    b.flip()
                    val to = client ?: continue
                    if (runCatching { down.send(b, to) }.isFailure) break
                }
            }

        fun close() {
            down.close()
            up.close()
            toServer.join()
            toClient.join()
        }
    }

    /**
     * The client's qlog: how many RESET_STREAM frames its packets carried for a request stream (a client-initiated
     * bidirectional one, RFC 9000 section 2.1), copies included; [onCount] gets each new count. Not those of its other
     * streams: the reserved (GREASE) unidirectional stream the client opens after its critical ones is answered by the
     * server with STOP_SENDING (H3_STREAM_CREATION_ERROR, RFC 9114 section 6.2.3), which the client answers with a
     * RESET_STREAM when the stream's data was not acknowledged yet (RFC 9000 section 3.5): on a loaded host that reset came
     * first, the request's first one then counted as the second, and the path came back before it went out.
     */
    private class ResetsSent(
        private val onCount: (Int) -> Unit = {},
    ) : QlogSink {
        val resets = kotlinx.coroutines.flow.MutableStateFlow(0)

        override fun open(
            odcidHex: String,
            role: TlsRole,
        ): QlogTrace =
            object : QlogTrace {
                override fun write(record: String) {
                    if ("packet_sent" in record) {
                        val n =
                            RESET.findAll(record).count { f -> requestStream(STREAM_ID.find(f.value)) }
                        if (n > 0) onCount(resets.updateAndGet { it + n })
                    }
                }

                override fun close() {}
            }

        private companion object {
            /** One RESET_STREAM frame of a packet_sent record: the frame's own object, its stream_id inside. */
            val RESET = Regex("\\{[^{}]*\"frame_type\":\"reset_stream\"[^{}]*\\}")
            val STREAM_ID = Regex("\"stream_id\":(\\d+)")

            /** A client-initiated bidirectional stream's id (its two low bits 0): a request stream. */
            fun requestStream(id: MatchResult?): Boolean = id != null && id.groupValues[1].toLong() % 4 == 0L
        }
    }

    /**
     * RFC 9002 section 6.2.1 ("When a PTO timer expires, the PTO backoff MUST be increased"): against a server that hears
     * nothing more of the client, the engine's close sends the unacknowledged frames again after a probe timeout, then
     * after twice that, each wait twice the one before and at most half the bound, so a loopback path's probe timeout of a
     * few tens of milliseconds gives a handful of resends within the 1 s bound, not one per probe timeout (about 30). The
     * wait times out, and the engine's cleanup still ends within the bound and the close's repeat.
     */
    @Test fun negative_aSilentServerGetsResendsUnderTheBackoff() =
        h3Test {
            val (server, port) = stallServer(CompletableDeferred())
            val relay = Relay(InetSocketAddress("127.0.0.1", port))
            try {
                val client = testClient(Http3Discovery.H3Only) { install(HttpTimeout) }
                val engine = client.engine as KuicksilverEngine
                val pool = engine.h3
                val outcomes = CompletableDeferred<H3Pool.SettleOutcome>()
                val waits = java.util.Collections.synchronizedList(ArrayList<Duration>())
                pool.socketTimeoutForTest = { relay.blackoutUntil = Long.MAX_VALUE } // dark for good from the timeout
                pool.probedForTest = { _, wait -> waits += wait }
                pool.settledForTest = { _, outcome, _, _ -> outcomes.complete(outcome) }
                try {
                    assertFailsWith<SocketTimeoutException> {
                        client.post("https://127.0.0.1:${relay.port}/stall") {
                            setBody("x".repeat(4 * 1024 * 1024))
                            timeout { socketTimeoutMillis = 500 }
                        }
                    }
                } finally {
                    client.close()
                }
                val closed = TimeSource.Monotonic.markNow()
                val bound = pool.orderlyCloseTimeoutForTest
                assertNotNull(withTimeoutOrNull(bound + H3Pool.CLOSE_REPEAT_CAP + 1.seconds) { engine.cleanup.join() }, "cleanup ended")
                val cleanupTook = closed.elapsedNow()
                assertEquals(H3Pool.SettleOutcome.TimedOut, assertNotNull(withTimeoutOrNull(1.seconds) { outcomes.await() }), "$waits")
                val w = synchronized(waits) { waits.toList() }
                assertTrue(w.isNotEmpty(), "the wait sent the unacknowledged frames again")
                for (k in 1 until w.size) assertEquals(minOf(w[k - 1] * 2, bound / 2), w[k], "each wait twice the one before: $w")
                assertTrue(w.first() <= bound / 2, "$w")
                // the waits before each resend fit in the bound: with a first wait w0, at most log2(bound / w0) + 1 of them
                val most = 1 + generateSequence(w.first()) { it * 2 }.takeWhile { it < bound }.count()
                assertTrue(w.size <= most, "${w.size} resends, at most $most: $w")
                assertTrue(cleanupTook < bound + H3Pool.CLOSE_REPEAT_CAP + 300.milliseconds, "the engine's cleanup took $cleanupTook")
            } finally {
                server.stopSuspend(0, 500)
                relay.close()
            }
        }

    /**
     * The pool closes a connection of its own accord (`closeHttp3Connections()`, as for one past its lifetime or idle) while the
     * rest of an answered upload is on its way, slowly: the close waits for it, past the second it gives a server that
     * acknowledges nothing.
     */
    @Test fun negative_thePoolsOwnCloseWaitsForAnUploadThatMoves() =
        uploadBehindTheClose {
            mayRead.complete(Unit)
            val closing = TimeSource.Monotonic.markNow()
            client.closeHttp3Connections()
            relay.crawlUntil = System.nanoTime() + 2_500_000_000L
            assertUploaded()
            assertTrue(closing.elapsedNow() > pool.orderlyCloseTimeoutForTest, "the upload was too quick to tell")
        }

    /** The client is closed while the pool is closing that connection: it gets the close's own bound, not an end at once. */
    @Test fun negative_theClientsCloseWaitsForAConnectionThePoolIsClosing() = clientClosesBehindThePool { client.closeHttp3Connections() }

    /** The same for one idle past `idleTimeout`, which the pool forgets as it begins to close it. */
    @Test fun negative_theClientsCloseWaitsForAnIdleConnectionThePoolIsClosing() =
        clientClosesBehindThePool {
            pool.clock.aheadForTest = 1.hours.inWholeMilliseconds
            // a client closed between the two steps would find the connection nowhere, and cut it
            pool.beforeCloseForTest = { assertTrue(pool.isClosingForTest(it), "forgotten before it is known as closing") }
            pool.evictExpired()
        }

    private fun clientClosesBehindThePool(poolCloses: suspend EarlyAnswer.() -> Unit) =
        uploadBehindTheClose {
            mayRead.complete(Unit)
            pool.orderlyCloseTimeoutForTest = 10.seconds // the upload's end decides, not how fast it crawls
            poolCloses()
            assertTrue(pool.connectionsForTest().isEmpty(), "the pool has let go of it")
            client.close()
            relay.crawlUntil = System.nanoTime() + 300_000_000L
            assertUploaded()
        }

    /**
     * An acknowledgement tells what the server's transport has, not what its handler has read: the connection's close ends a
     * handler still reading, and the rest is lost to it. So the pool's close also waits for the server to end the stream.
     */
    @Test fun negative_thePoolsOwnCloseWaitsForAServerThatHasNotReadTheUpload() =
        closesBehindAnUnreadUpload {
            client.closeHttp3Connections()
        }

    /** The client's own close waits for it too, within its bound. */
    @Test fun negative_theClientsCloseWaitsForAServerThatHasNotReadTheUpload() =
        closesBehindAnUnreadUpload {
            client.close()
        }

    private fun closesBehindAnUnreadUpload(close: suspend EarlyAnswer.() -> Unit) =
        uploadBehindTheClose {
            relay.crawlUntil = 0
            pool.orderlyCloseTimeoutForTest = 1.minutes // a host that stands still for a second is no server that is silent
            close()
            conn.quic.awaitSendsSettled()
            assertNull(withTimeoutOrNull(200.milliseconds) { conn.closed.await() }, "closed under the server's handler")
            mayRead.complete(Unit)
            assertUploaded()
        }

    /**
     * `HttpClient.close()` under the last call, which ends after it: the call counts as over only once it has let its connection
     * go. Closed in between, the connection had no request the close would wait for.
     */
    @Test fun negative_aCallLetsItsConnectionGoBeforeTheClientsCloseGoesOn() =
        h3Test {
            val overAtRelease = CompletableDeferred<Boolean>()
            lateinit var engine: KuicksilverEngine
            val events =
                object : KuicksilverEventListener() {
                    // emitted right after the release, in the call's own completion
                    override fun connectionReleased(
                        request: HttpRequestData,
                        protocol: HttpProtocolVersion,
                        kept: Boolean,
                    ) {
                        overAtRelease.complete(engine.callsOverForTest)
                    }
                }
            val (server, port) = testServer { routing { get("/") { call.respondText("ok") } } }
            try {
                testClient(Http3Discovery.H3Only, { observability { eventListener = events } }).use { client ->
                    engine = client.engine as KuicksilverEngine
                    client.prepareGet("https://127.0.0.1:$port/").execute {
                        client.close()
                        assertEquals("ok", it.bodyAsText())
                    }
                    assertFalse(withTimeout(10.seconds) { overAtRelease.await() }, "the close went on while the call held its connection")
                    withTimeout(10.seconds) { engine.cleanup.join() }
                    assertTrue(engine.callsOverForTest)
                }
            } finally {
                server.stopSuspend(0, 500)
            }
        }

    /** An upload answered in full before the server read it, whose call is over. */
    private class EarlyAnswer(
        val client: HttpClient,
        val relay: Relay,
        val conn: Http3Connection,
        /** The server's handler reads the upload once this completes. */
        val mayRead: CompletableDeferred<Unit>,
        private val uploaded: CompletableDeferred<Int>,
        private val sent: Int,
    ) {
        val pool = (client.engine as KuicksilverEngine).h3

        suspend fun assertUploaded() = assertEquals(sent, withTimeout(20.seconds) { uploaded.await() })
    }

    /** [block] closes behind such an upload while the path lets little of it through, and the connection ends. */
    private fun uploadBehindTheClose(block: suspend EarlyAnswer.() -> Unit) =
        h3Test {
            val answer = CompletableDeferred<Unit>()
            val mayRead = CompletableDeferred<Unit>()
            val uploaded = CompletableDeferred<Int>()
            val (server, port) =
                testServer {
                    routing {
                        get("/warm") { call.respondText("ok") }
                        post("/early") {
                            answer.await()
                            // answers in full, and ends the response once it has the request: Ktor's server reads none of it after
                            call.respondBytesWriter(contentLength = 2) {
                                writeStringUtf8("ok")
                                flush()
                                val read =
                                    runCatching {
                                        mayRead.await()
                                        val upload = call.receiveChannel()
                                        upload.readBuffer().readByteArray().size
                                    }
                                read.fold(uploaded::complete, uploaded::completeExceptionally)
                            }
                        }
                    }
                }
            val relay = Relay(InetSocketAddress("127.0.0.1", port))
            try {
                testClient(Http3Discovery.H3Only).use { client ->
                    assertEquals("ok", client.get("https://127.0.0.1:${relay.port}/warm").bodyAsText())
                    val conn = (client.engine as KuicksilverEngine).h3.connectionsForTest().single()
                    conn.quic.peerEndWaitForTest(1.minutes) // the server ends the stream, however slow its host
                    conn.afterRequestHeadersForTest { st ->
                        relay.crawlUntil = Long.MAX_VALUE
                        CoroutineScope(Dispatchers.Default).launch {
                            while (!st.finWritten) yield()
                            answer.complete(Unit)
                        }
                    }
                    val sent = ByteArray(60 * 1024)
                    client.preparePost("https://127.0.0.1:${relay.port}/early") { setBody(sent) }.execute {
                        assertEquals("ok", it.bodyAsChannel().readByteArray(2).decodeToString())
                    }
                    EarlyAnswer(client, relay, conn, mayRead, uploaded, sent.size).block()
                    withTimeout(20.seconds) { conn.closed.await() }
                }
            } finally {
                server.stopSuspend(0, 500)
                relay.close()
            }
        }

    /** A server whose `/stall` takes 1 MiB of the upload and then nothing more; [handlerEnded] completes as it ends. */
    private suspend fun stallServer(handlerEnded: CompletableDeferred<Unit>) =
        testServer {
            routing {
                post("/stall") {
                    try {
                        // takes 1 MiB and then nothing more: the client's upload stops on flow control
                        val input = call.receiveChannel()
                        val buffer = ByteArray(64 * 1024)
                        var read = 0
                        while (read < 1024 * 1024) {
                            val n = input.readAvailable(buffer)
                            if (n < 0) break
                            read += n
                        }
                        awaitCancellation() // until the client abandons the request, or the connection ends
                    } finally {
                        handlerEnded.complete(Unit)
                    }
                }
            }
        }

    /**
     * Found on the API 24 emulator by the vendored contract test `HttpTimeoutTest.testSocketTimeoutWriteFailOnWritePerRequestAttributes`:
     * an upload's socket timeout resets its stream (H3_REQUEST_CANCELLED, RFC 9114 section 4.1.1) and the client is closed
     * at once; the reset and the CONNECTION_CLOSE that followed were both lost to the server, whose request and connection
     * stayed open until its idle timeout (30 s; the leak sentinel saw quic.connection, h3.session, 7 quic.stream and
     * h3.serverRequest open after 10 s). The close went out once and the socket closed after it, so loss recovery never
     * repeated the reset. Now the engine's close first waits (bounded) for its connections' frames to be acknowledged,
     * sending what is still unacknowledged after a probe timeout again, under the probe timeout's backoff: the server ends
     * the request, and the close follows.
     *
     * The path is dark from the timeout (before the stream is reset) until the client's qlog shows the request stream's
     * RESET_STREAM sent a second time (not another stream's: [ResetsSent]): the first copy then went unacknowledged, and
     * the server's acknowledgments always pass the relay, so that copy was lost whatever the load (a first dark window that ended at the start of the engine's wait caught no
     * datagram with the reset under load, which went out only after it). The wait must end settled (the server
     * acknowledged everything, not the connection's end) and the engine's cleanup within the wait's bound and the close's
     * repeat; the copies that bring the reset across are the wait's resends ([H3Pool.probedForTest] counts them) or the
     * connection's own loss recovery's.
     */
    @Test fun aResetLostWithTheCloseStillReachesTheServerBeforeTheEngineCloses() =
        h3Test {
            val handlerEnded = CompletableDeferred<Unit>()
            val (server, port) = stallServer(handlerEnded)
            val relay = Relay(InetSocketAddress("127.0.0.1", port))
            try {
                // the path comes back once the reset went again: its first copy was lost
                val sent = ResetsSent { n -> if (n >= 2) relay.blackoutUntil = 0L }
                val client = testClient(Http3Discovery.H3Only, engine = { observability { qlog = sent } }) { install(HttpTimeout) }
                val engine = client.engine as KuicksilverEngine
                val pool = engine.h3
                val outcomes = CompletableDeferred<Triple<H3Pool.SettleOutcome, String?, Duration>>()
                val probes =
                    java.util.concurrent.atomic
                        .AtomicInteger()
                pool.probedForTest = { _, _ -> probes.incrementAndGet() }
                // the timeout fires: from here, before the stream is reset, the server hears nothing of the client, until the
                // reset went again (above)
                pool.socketTimeoutForTest = { relay.blackoutUntil = Long.MAX_VALUE }
                pool.settledForTest = { _, outcome, unsettled, took -> outcomes.complete(Triple(outcome, unsettled, took)) }
                try {
                    assertFailsWith<SocketTimeoutException> {
                        client.post("https://127.0.0.1:${relay.port}/stall") {
                            setBody("x".repeat(4 * 1024 * 1024))
                            timeout { socketTimeoutMillis = 500 }
                        }
                    }
                } finally {
                    client.close()
                }
                val closed = TimeSource.Monotonic.markNow()
                val bound = pool.orderlyCloseTimeoutForTest + H3Pool.CLOSE_REPEAT_CAP
                assertNotNull(withTimeoutOrNull(bound + 1.seconds) { engine.cleanup.join() }, "the engine's cleanup ended")
                val cleanupTook = closed.elapsedNow()
                val (outcome, unsettled, took) = assertNotNull(withTimeoutOrNull(1.seconds) { outcomes.await() }, "the wait ran")
                assertTrue(relay.dropped > 0, "the relay dropped a datagram of the client after the timeout")
                // the reset was lost: the client sent it again (the wait's resend or its loss recovery's)
                // (the qlog is written on its own coroutine: its records may come after the cleanup)
                assertNotNull(
                    withTimeoutOrNull(2.seconds) { sent.resets.first { it >= 2 } },
                    "the reset went again: ${sent.resets.value} RESET_STREAM sent, ${probes.get()} resend(s) of the wait",
                )
                assertEquals(H3Pool.SettleOutcome.Settled, outcome, "the wait ended settled after $took; still waiting for: $unsettled")
                assertTrue(cleanupTook < bound + 300.milliseconds, "the engine's cleanup took $cleanupTook, bound $bound")
                assertNotNull(
                    withTimeoutOrNull(2.seconds) { handlerEnded.await() },
                    "the server's request ended: the reset reached it (${relay.dropped} datagrams of the client dropped)",
                )
            } finally {
                server.stopSuspend(0, 500)
                relay.close()
            }
        }
}
