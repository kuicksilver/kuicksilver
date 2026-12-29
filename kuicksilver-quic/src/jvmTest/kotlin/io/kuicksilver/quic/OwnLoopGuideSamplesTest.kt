// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class)

package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.native.toByteArray
import io.kuicksilver.tls.KslQuicCrypto
import io.kuicksilver.tls.SpkiSha256
import io.kuicksilver.tls.TlsConfig
import io.kuicksilver.tls.TofuStore
import io.kuicksilver.tls.TrustConfig
import io.kuicksilver.tls.VerifyReason
import io.kuicksilver.tls.VerifyResult
import kotlinx.coroutines.runBlocking
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * The two event loops of docs/guide/quic.md, "The sans-IO core directly", run over loopback UDP exactly as shown: what the guide
 * leaves to the reader (the socket, the clock, the worker thread) is [Loop], and nothing here cleans up after the shown code. The
 * leak sentinel fails a test whose loop left a TLS session or a key behind.
 */
class OwnLoopGuideSamplesTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val threads = Executors.newCachedThreadPool()

    @AfterTest fun stopThreads() {
        threads.shutdown()
        assertTrue(threads.awaitTermination(30, TimeUnit.SECONDS), "a loop did not end")
    }

    private class Received(
        val buffer: PacketBuffer,
        val length: Int,
        val from: InetSocketAddress,
    )

    /** What a caller of the core brings: a socket, a clock, and a worker whose results come back to the loop's thread. */
    private inner class Loop : AutoCloseable {
        private val channel = DatagramChannel.open().bind(java.net.InetSocketAddress("127.0.0.1", 0)).apply { configureBlocking(false) }
        private val selector = Selector.open().also { channel.register(it, SelectionKey.OP_READ) }
        private val answers = ConcurrentLinkedQueue<() -> Unit>()
        private val bytes = ByteBuffer.allocate(65536)
        private var last: PacketBuffer? = null
        val address = InetSocketAddress("127.0.0.1", (channel.localAddress as java.net.InetSocketAddress).port)

        /** Set: every wait returns a datagram of junk at once, as a socket that never runs dry. */
        var junk = false

        @Volatile var running = true

        /** Moves this loop's clock ahead of the real one. */
        @Volatile private var ahead = 0L

        /** Set: the round goes on until the loop took as many datagrams, since its start, as this says once it is known. */
        @Volatile var roundEndsAt: CompletableFuture<Int>? = null

        /** The datagrams this loop sent and took: a socket hands them over some time after the send returned. */
        private var taken = 0
        var sent = 0
            private set

        /** A client loop runs it before its request. */
        var first: (ConnectionCore) -> Unit = {}

        /** A client loop runs it for each datagram, before the core sees it. */
        var onReceive: () -> Unit = {}

        /** A server loop runs it for each connection whose handshake completed. */
        var onConnected: () -> Unit = {}

        /** A server loop runs it for each request that was read to its end. */
        var onRequest: () -> Unit = {}

        /** Opens once a server loop began to stop. */
        val stopping = CountDownLatch(1)

        /** Connections a server loop still had when it ended. */
        var dropped = 0

        /** The most requests a server loop had open when it answered one, that one not counted. */
        var mostOpen = 0

        fun clock() = TimeMark(System.nanoTime() + ahead)

        fun advance(d: Duration) {
            ahead += d.inWholeNanoseconds
            selector.wakeup()
        }

        /** Sends what [core] has to send now. */
        fun flush(core: ConnectionCore) {
            PacketBatch(capacity = 16).use { out ->
                while (true) {
                    val n = core.poll(out, clock())
                    if (n == 0) break
                    for (i in 0 until n) send(out.buffer(i), out.length(i), out.address(i)!!)
                }
            }
        }

        fun send(
            buffer: PacketBuffer,
            length: Int,
            to: InetSocketAddress,
        ) {
            channel.send(ByteBuffer.wrap(buffer.toByteArray(length)), java.net.InetSocketAddress("127.0.0.1", to.port))
            sent++
        }

        fun receiveOrWaitUntil(deadline: TimeMark): Received? {
            last?.close()
            last = null
            check(channel.isOpen) { "the test is over" } // a loop that a failed test left behind ends here
            if (junk) return Received(PacketBuffer.of(ByteArray(40) { 0x41 }).also { last = it }, 40, address)
            var from = receive()
            if (from == null) {
                val wait = (deadline - clock()).inWholeMilliseconds + 1
                if (wait > 0 && answers.isEmpty()) selector.select(wait)
                selector.selectedKeys().clear()
                while (true) (answers.poll() ?: break)()
                from = receive() ?: return null
            }
            onReceive()
            return received(from)
        }

        /** With [roundEndsAt]: the next datagram of the round. */
        fun receiveMore(): Received? {
            val all = roundEndsAt?.get(30, TimeUnit.SECONDS) ?: return null
            if (taken == all) {
                roundEndsAt = null
                return null
            }
            last?.close()
            last = null
            while (true) {
                receive()?.let { return received(it) }
                check(selector.select(30_000) > 0) { "took $taken of the round's $all datagrams" }
                selector.selectedKeys().clear()
            }
        }

        private fun received(from: java.net.InetSocketAddress): Received {
            taken++
            bytes.flip()
            val copy = ByteArray(bytes.remaining()).also { bytes.get(it) }
            return Received(PacketBuffer.of(copy).also { last = it }, copy.size, InetSocketAddress(from.hostString, from.port))
        }

        private fun receive(): java.net.InetSocketAddress? {
            bytes.clear()
            return channel.receive(bytes) as java.net.InetSocketAddress?
        }

        fun <T> offLoop(
            work: suspend () -> T,
            answer: (Result<T>) -> Unit,
        ) {
            threads.execute {
                val result = runCatching { runBlocking { work() } }
                answers += { answer(result) }
                selector.wakeup()
            }
        }

        fun stop() {
            running = false
            selector.wakeup()
        }

        override fun close() {
            last?.close()
            selector.close()
            channel.close()
        }
    }

    private class Pins : TofuStore {
        val m = ConcurrentHashMap<String, SpkiSha256>()

        override suspend fun get(name: String): SpkiSha256? = m[name]

        override suspend fun put(
            name: String,
            pin: SpkiSha256,
        ) {
            m[name] = pin
        }
    }

    private class Outcome(
        val response: String,
        val reason: QuicException.ConnectionLost?,
    )

    private fun Loop.client(
        remote: InetSocketAddress,
        tls: TlsConfig,
        quic: QuicConfig = QuicConfig.Default,
    ): Outcome {
        var reason: QuicException.ConnectionLost? = null
        // guide:quic:core-loop
        val core = ConnectionCore.client(quic, tls, KslQuicCrypto, remote, now = clock())
        val out = PacketBatch(capacity = 16)
        val request = "ping".encodeToByteArray()
        val chunk = ByteArray(16 * 1024)
        var response = ""
        var stream = -1L // the request's
        val sendRequest = {
            stream = core.openStream(bidi = true)
            if (stream >= 0) core.writeStream(stream, request, 0, request.size, fin = true) // may take fewer bytes: see StreamWritable
        }
        try {
            while (core.state != ConnectionState.Closed) {
                // every call below can leave something to send: poll until nothing is left
                while (true) {
                    val n = core.poll(out, clock())
                    if (n == 0) break
                    for (i in 0 until n) send(out.buffer(i), out.length(i), out.address(i)!!)
                }
                val datagram = receiveOrWaitUntil(core.nextTimeoutOrNever())
                if (datagram != null) core.handleDatagram(datagram.buffer, datagram.length, datagram.from, Ecn.NotEct, clock())
                // after a datagram too: a socket that always has one ready must not hold the timers back
                val now = clock()
                if (core.nextTimeoutOrNever() <= now) core.onTimeout(now)
                while (true) {
                    when (val event = core.nextEvent() ?: break) {
                        is ConnectionEvent.VerifyRequested -> {
                            offLoop({ event.session.verifyPeer(event.chain) }) { verdict ->
                                core.resumeVerify(
                                    verdict.getOrElse { VerifyResult.Rejected(VerifyReason.Custom("verifier failed")) },
                                    clock(),
                                )
                            }
                        }

                        // TrustConfig.Tofu, a server met for the first time: its key is stored before the connection is used
                        is ConnectionEvent.TrustCommitRequested -> {
                            offLoop({ event.session.commitTrust() }) { stored -> core.resumeTrustCommit(stored.exceptionOrNull(), clock()) }
                        }

                        is ConnectionEvent.HandshakeCompleted -> {
                            first(core)
                            sendRequest()
                        }

                        // openStream gave -1: the server's stream limit was reached, and now it allows more
                        is ConnectionEvent.StreamsAvailable -> {
                            if (stream < 0) sendRequest()
                        }

                        is ConnectionEvent.StreamReadable -> {
                            if (event.id != stream) continue // a stream the server opened is not the response
                            var n = core.readStream(event.id, chunk, 0, chunk.size)
                            while (n > 0) {
                                response += chunk.decodeToString(0, n)
                                n = core.readStream(event.id, chunk, 0, chunk.size)
                            }
                            if (n == -1) core.close(0, "done", clock()) // the state is Closed once the closing period ended, a timer
                        }

                        is ConnectionEvent.Closed -> {
                            println("response '$response', ended: ${event.reason.message}")
                            reason = event.reason
                        }

                        else -> {}
                    }
                }
            }
        } finally {
            core.release() // frees the TLS session and the keys, also when an exception left the loop early
            out.close()
        }
        return Outcome(response, reason)
    }

    private fun Loop.server(tls: TlsConfig): Int {
        var served = 0
        // guide:quic:core-server-loop
        val endpoint = EndpointCore(quicEndpointConfig { server = quicServerConfig(tls) })
        val out = PacketBatch(capacity = 16)
        val chunk = ByteArray(16 * 1024)
        val reply = "pong".encodeToByteArray()
        val requests = HashMap<ConnectionCore, MutableSet<Long>>() // the application's own state of each connection: requests being read
        val finished = LinkedHashSet<Long>() // the requests of one connection that were read to the end in this round
        var stopAt = TimeMark.NEVER // set when the server stops: the end of its patience with connections that have not closed
        try {
            while (true) {
                if (!running && stopAt == TimeMark.NEVER) {
                    stopAt = clock() + 5.seconds
                    stopping.countDown()
                    for (c in endpoint.connections()) {
                        c.close(0, "server stops", clock())
                        endpoint.markDirty(c)
                    }
                }
                do {
                    val n = endpoint.pollStateless(out)
                    for (i in 0 until n) send(out.buffer(i), out.length(i), out.address(i)!!)
                } while (endpoint.hasStateless)
                // the list first, then clearDirty: a connection marked during the round is in the next one
                val dirty = endpoint.dirtyConnections
                endpoint.clearDirty()
                for (c in dirty) {
                    finished.clear()
                    try {
                        while (true) {
                            when (val event = c.nextEvent() ?: break) {
                                // the bit 0x2 marks a unidirectional stream: read it, but there is no way to answer on it
                                is ConnectionEvent.StreamOpened -> {
                                    if ((event.id and 0x2) == 0L) requests[c]?.add(event.id)
                                }

                                is ConnectionEvent.StreamReadable -> {
                                    var n = c.readStream(event.id, chunk, 0, chunk.size)
                                    while (n > 0) n = c.readStream(event.id, chunk, 0, chunk.size)
                                    if (n == -1 && requests[c]?.remove(event.id) == true) finished += event.id // the end, or a reset
                                }

                                // the client gave the request up
                                is ConnectionEvent.StreamReset -> {
                                    requests[c]?.remove(event.id)
                                    finished -= event.id
                                }

                                // the client wants no answer: writing to the stream would throw
                                is ConnectionEvent.StopSendingReceived -> {
                                    requests[c]?.remove(event.id)
                                    finished -= event.id
                                }

                                is ConnectionEvent.Closed -> {
                                    finished.clear()
                                }

                                is ConnectionEvent.HandshakeCompleted -> {
                                    onConnected()
                                }

                                else -> {}
                            }
                        }
                        for (id in finished) {
                            onRequest()
                            mostOpen = maxOf(mostOpen, requests[c]!!.size)
                            served++
                        }
                        // after the last event: one of them may have taken a finished request back
                        for (id in finished) c.writeStream(id, reply, 0, reply.size, fin = true)
                    } catch (e: Exception) {
                        c.close(1, "server error", clock()) // what fails for one connection ends that one, not the loop
                    }
                    while (true) {
                        val n = c.poll(out, clock())
                        if (n == 0) break
                        for (i in 0 until n) send(out.buffer(i), out.length(i), out.address(i)!!)
                    }
                    if (c.state == ConnectionState.Closed) {
                        requests.remove(c)
                        endpoint.remove(c) // releases it too
                    }
                }
                // before the wait: the last connection may have gone in this round, and then nothing would end the wait
                if (stopAt != TimeMark.NEVER && (endpoint.connectionCount == 0 || clock() >= stopAt)) break
                // many connections: keep their deadlines in a heap instead of asking each one
                val deadline = minOf(stopAt, endpoint.connections().minOfOrNull { it.nextTimeoutOrNever() } ?: TimeMark.NEVER)
                if (stopAt != TimeMark.NEVER) assertTrue(endpoint.connectionCount > 0, "a loop that stops waits for nobody")
                val datagram = receiveOrWaitUntil(deadline)
                if (datagram != null) endpoint.handleDatagram(datagram.buffer, datagram.length, datagram.from, Ecn.NotEct, clock())
                while (true) {
                    val more = receiveMore() ?: break
                    endpoint.handleDatagram(more.buffer, more.length, more.from, Ecn.NotEct, clock())
                }
                if (stopAt == TimeMark.NEVER) endpoint.processPending(clock()) // makes the connections of new clients
                while (true) {
                    val c = endpoint.nextAccepted() ?: break
                    assertTrue(stopAt == TimeMark.NEVER, "a loop that stops takes no new client")
                    requests[c] = HashSet()
                }
                val now = clock()
                for (c in endpoint.connections()) {
                    if (c.nextTimeoutOrNever() <= now) {
                        c.onTimeout(now)
                        endpoint.markDirty(c)
                    }
                }
            }
        } finally {
            dropped = endpoint.connectionCount
            endpoint.close() // releases every connection it still holds, and its own keys
            out.close()
        }
        return served
    }

    private fun tofu(pins: Pins) = CoreFixtures.client(trust = TrustConfig.Tofu(pins))

    private fun <T> Future<T>.within(d: Duration = 30.seconds): T = get(d.inWholeMilliseconds, TimeUnit.MILLISECONDS)

    @Test fun bothLoopsServeRequestsAndEnd() {
        val pins = Pins()
        Loop().use { s ->
            val serving = threads.submit<Int> { s.server(CoreFixtures.server()) }
            repeat(2) {
                Loop().use { c ->
                    val o = threads.submit<Outcome> { c.client(s.address, tofu(pins)) }.within()
                    assertEquals("pong", o.response, "${o.reason}")
                    assertIs<QuicException.ConnectionLost.ApplicationClosed>(o.reason)
                    assertEquals(1, pins.m.size, "the first contact is remembered")
                }
            }
            // another key was remembered for this name: the server is refused
            pins.m[pins.m.keys.single()] = SpkiSha256(ByteArray(32) { 1 })
            Loop().use { c ->
                val o = threads.submit<Outcome> { c.client(s.address, tofu(pins)) }.within()
                assertEquals("", o.response)
                assertIs<QuicException.ConnectionLost.TransportClosed>(o.reason)
            }
            s.stop()
            assertEquals(2, serving.within())
        }
    }

    @Test fun aServerThatStopsEndsItsConnections() {
        Loop().use { s ->
            // until then the client is told no reason of the application's (RFC 9000 section 10.2.3)
            val connected = CountDownLatch(1)
            s.onConnected = connected::countDown
            val serving = threads.submit<Int> { s.server(CoreFixtures.server()) }
            Loop().use { c ->
                // a store that never answers keeps this client connected: the server's stop is what ends it
                val entered = CountDownLatch(1)
                val gate = CountDownLatch(1)
                val store =
                    object : TofuStore {
                        override suspend fun get(name: String): SpkiSha256? = null

                        override suspend fun put(
                            name: String,
                            pin: SpkiSha256,
                        ) {
                            entered.countDown()
                            gate.await()
                        }
                    }
                val client = threads.submit<Outcome> { c.client(s.address, CoreFixtures.client(trust = TrustConfig.Tofu(store))) }
                try {
                    assertTrue(entered.await(30, TimeUnit.SECONDS))
                    assertTrue(connected.await(30, TimeUnit.SECONDS))
                    s.stop()
                    assertEquals(0, serving.within())
                    val o = client.within()
                    assertEquals("", o.response)
                    assertContains(assertIs<QuicException.ConnectionLost.ApplicationClosed>(o.reason).message.orEmpty(), "server stops")
                } finally {
                    gate.countDown()
                }
            }
        }
    }

    /** One client does [first] before its own request; that one and a second client's are answered. */
    private fun negativeOneClientThenAnother(first: (server: Loop, client: Loop, ConnectionCore) -> Unit) {
        Loop().use { s ->
            val serving = threads.submit<Int> { s.server(CoreFixtures.server()) }
            Loop().use { c ->
                c.first = { first(s, c, it) }
                val o = threads.submit<Outcome> { c.client(s.address, CoreFixtures.client()) }.within()
                assertEquals("pong", o.response, "${o.reason}")
            }
            Loop().use { c ->
                assertEquals("pong", threads.submit<Outcome> { c.client(s.address, CoreFixtures.client()) }.within().response)
            }
            s.stop()
            assertEquals(2, serving.within(), "the requests that were answered")
            assertEquals(0, s.mostOpen, "a stream that needs no answer is not kept")
        }
    }

    private val one = byteArrayOf(1)

    @Test fun negative_aUnidirectionalStreamHasNoAnswer() =
        negativeOneClientThenAnother { _, _, core -> core.writeStream(core.openStream(bidi = false), one, 0, 1, fin = true) }

    @Test fun negative_aStopSendingTakesTheAnswerBack() =
        negativeOneClientThenAnother { _, _, core ->
            val id = core.openStream(bidi = true)
            core.writeStream(id, one, 0, 1, fin = true)
            core.stopSending(id, 7)
            core.stopSending(core.openStream(bidi = true).also { core.writeStream(it, one, 0, 1, fin = false) }, 7)
        }

    @Test fun negative_aResetRequestIsNotAnswered() =
        negativeOneClientThenAnother { _, client, core ->
            for (bidi in listOf(true, false)) {
                val id = core.openStream(bidi)
                core.writeStream(id, one, 0, 1, fin = false)
                client.flush(core)
                core.resetStream(id, 7)
            }
        }

    /**
     * The request and what takes it back reach the server in one round: its first event is there, and the stream cannot be answered.
     * The round is over when the server took all the client sent it: a datagram comes some time after its send returned, and one
     * that takes back a request already answered comes too late, rightly.
     */
    @Test fun negative_aRequestTakenBackInTheSameRoundIsNotAnswered() {
        for (stop in listOf(true, false)) {
            negativeOneClientThenAnother { server, client, core ->
                val all = CompletableFuture<Int>()
                server.roundEndsAt = all
                val id = core.openStream(bidi = true)
                core.writeStream(id, one, 0, 1, fin = stop)
                client.flush(core)
                if (stop) core.stopSending(id, 7) else core.resetStream(id, 7)
                client.flush(core)
                all.complete(client.sent)
            }
        }
    }

    /** What the application throws for one connection ends that one. */
    @Test fun negative_aFailureWhileServingEndsOneConnection() {
        Loop().use { s ->
            var failures = 1
            s.onRequest = { if (failures-- > 0) error("a bug of the application") }
            val serving = threads.submit<Int> { s.server(CoreFixtures.server()) }
            Loop().use { c ->
                val o = threads.submit<Outcome> { c.client(s.address, CoreFixtures.client()) }.within()
                assertEquals("", o.response)
                assertEquals(1, assertIs<QuicException.ConnectionLost.ApplicationClosed>(o.reason).code)
            }
            Loop().use { c ->
                assertEquals("pong", threads.submit<Outcome> { c.client(s.address, CoreFixtures.client()) }.within().response)
            }
            s.stop()
            assertEquals(1, serving.within())
        }
    }

    /** The stream limit is used up: the request waits for a new one, and what other streams bring is not taken for its response. */
    @Test fun aClientWaitsForAStreamAndReadsItsOwn() {
        Loop().use { s ->
            val serving = threads.submit<Int> { s.server(CoreFixtures.server()) }
            var others = 0
            Loop().use { c ->
                c.first = { core ->
                    while (true) {
                        val id = core.openStream(bidi = true)
                        if (id < 0) break
                        core.writeStream(id, one, 0, 1, fin = true)
                        others++
                    }
                }
                val o = threads.submit<Outcome> { c.client(s.address, CoreFixtures.client()) }.within()
                assertEquals("pong", o.response, "${o.reason}")
            }
            assertTrue(others > 0)
            s.stop()
            assertEquals(others + 1, serving.within())
        }
    }

    @Test fun aServerWithoutConnectionsStopsAtOnce() {
        Loop().use { s ->
            val serving = threads.submit<Int> { s.server(CoreFixtures.server()) }
            s.stop()
            assertEquals(0, serving.within())
        }
    }

    /** Clients that keep arriving do not keep a server that stops. */
    @Test fun negative_newClientsDoNotHoldAStoppingServerUp() {
        Loop().use { s ->
            val serving = threads.submit<Int> { s.server(CoreFixtures.server()) }
            Loop().use { c ->
                assertEquals("pong", threads.submit<Outcome> { c.client(s.address, CoreFixtures.client()) }.within().response)
            }
            Loop().use { c ->
                fun arrive() {
                    val core = ConnectionCore.client(QuicConfig.Default, CoreFixtures.client(), KslQuicCrypto, s.address, now = c.clock())
                    try {
                        c.flush(core)
                    } finally {
                        core.release()
                    }
                }
                arrive()
                s.stop()
                var ended = false
                repeat(100) {
                    if (ended) return@repeat
                    arrive()
                    ended =
                        try {
                            serving.within(100.milliseconds)
                            true
                        } catch (_: TimeoutException) {
                            false
                        }
                }
                assertTrue(ended, "still serving after 100 new clients")
            }
        }
    }

    /** A connection whose closing period is long (three PTOs of a slow path) does not hold the stop up for that long. */
    @Test fun negative_aStopIsBounded() {
        Loop().use { s ->
            val serving = threads.submit<Int> { s.server(CoreFixtures.server()) }
            Loop().use { c ->
                var received = 0
                c.onReceive = { if (received++ < 3) s.advance(1500.milliseconds) } // the server measures a slow path in its handshake
                s.onRequest = { s.stop() }
                val client = threads.submit<Outcome> { c.client(s.address, CoreFixtures.client()) }
                assertTrue(s.stopping.await(30, TimeUnit.SECONDS))
                s.advance(6.seconds)
                assertIs<QuicException.ConnectionLost.ApplicationClosed>(client.within().reason)
                serving.within()
                assertEquals(1, s.dropped, "the connection was still closing")
            }
        }
    }

    /** A socket that never runs dry: the timers run all the same, so the handshake times out. */
    @Test fun negative_aFloodOfJunkDoesNotHoldTheTimersBack() {
        Loop().use { c ->
            c.junk = true
            val quic = quicConfig { handshakeTimeout = 300.milliseconds }
            val o = threads.submit<Outcome> { c.client(c.address, CoreFixtures.client(), quic) }.within()
            assertEquals(TimeoutKind.Handshake, assertIs<QuicException.ConnectionLost.Timeout>(o.reason).kind)
        }
    }
}
