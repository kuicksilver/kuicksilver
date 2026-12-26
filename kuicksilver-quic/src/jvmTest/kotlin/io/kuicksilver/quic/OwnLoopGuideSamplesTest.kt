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
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.TimeUnit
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

        fun clock() = TimeMark(System.nanoTime())

        fun send(
            buffer: PacketBuffer,
            length: Int,
            to: InetSocketAddress,
        ) {
            channel.send(ByteBuffer.wrap(buffer.toByteArray(length)), java.net.InetSocketAddress("127.0.0.1", to.port))
        }

        fun receiveOrWaitUntil(deadline: TimeMark): Received? {
            last?.close()
            last = null
            check(channel.isOpen) { "the test is over" } // a loop that a failed test left behind ends here
            if (junk) return Received(PacketBuffer.of(ByteArray(40) { 0x41 }).also { last = it }, 40, address)
            var from = receive()
            if (from == null) {
                val wait = (deadline - clock()).inWholeMilliseconds + 1
                if (wait > 0 && answers.isEmpty()) selector.select(wait.coerceAtMost(10_000))
                selector.selectedKeys().clear()
                while (true) (answers.poll() ?: break)()
                from = receive() ?: return null
            }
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
                            val id = core.openStream(bidi = true)
                            core.writeStream(id, request, 0, request.size, fin = true) // may take fewer bytes: see StreamWritable below
                        }

                        is ConnectionEvent.StreamReadable -> {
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
        val requests = HashMap<ConnectionCore, MutableSet<Long>>() // the application's own state of each connection
        try {
            while (running || endpoint.connectionCount > 0) {
                if (!running) {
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
                    while (true) {
                        when (val event = c.nextEvent() ?: break) {
                            is ConnectionEvent.StreamOpened -> {
                                requests[c]?.add(event.id)
                            }

                            is ConnectionEvent.StreamReadable -> {
                                var n = c.readStream(event.id, chunk, 0, chunk.size)
                                while (n > 0) n = c.readStream(event.id, chunk, 0, chunk.size)
                                if (n == -1 && requests[c]?.remove(event.id) == true) {
                                    c.writeStream(event.id, reply, 0, reply.size, fin = true)
                                    served++
                                }
                            }

                            else -> {}
                        }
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
                // many connections: keep their deadlines in a heap instead of asking each one
                val deadline = endpoint.connections().minOfOrNull { it.nextTimeoutOrNever() } ?: TimeMark.NEVER
                val datagram = receiveOrWaitUntil(deadline)
                if (datagram != null) endpoint.handleDatagram(datagram.buffer, datagram.length, datagram.from, Ecn.NotEct, clock())
                endpoint.processPending(clock()) // makes the connections of new clients
                while (true) {
                    val c = endpoint.nextAccepted() ?: break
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
            val serving = threads.submit<Int> { s.server(CoreFixtures.server()) }
            Loop().use { c ->
                // a store that never answers keeps this client connected: the server's stop is what ends it
                val entered = java.util.concurrent.CountDownLatch(1)
                val gate = java.util.concurrent.CountDownLatch(1)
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
