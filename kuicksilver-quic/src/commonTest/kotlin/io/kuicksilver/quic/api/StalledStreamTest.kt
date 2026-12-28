// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.quic.api

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeFully
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.runtime.ConnectionRuntime
import io.kuicksilver.quic.sendCredit
import io.kuicksilver.testkit.VirtualTestScope
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Streams whose peer stops reading them, and never sends STOP_SENDING, must not stall the connection's other streams (RFC
 * 9000 section 4.1). Firefox 161 leaves a WebTransport stream so after `reader.cancel`; before, the stalled stream's writer
 * filled the connection's shared send buffer (`flowControl { maxSendBuffer }`) with bytes past the peer's credit, and no
 * other stream could send until it ended. Now a write takes no byte past the stream's or the connection's credit: the
 * stalled writers wait, and the buffer holds only what the peer may take.
 */
class StalledStreamTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** The server grants 16 KiB per stream and never more on a stream it does not read; its connection window is wide. */
    private val serverQuic =
        quicConfig {
            maxBidiStreams = 1000
            flowControl {
                initialStreamWindow = 16_384
                maxStreamWindow = 16_384
                initialConnectionWindow = 64_000_000
                maxConnectionWindow = 64_000_000
            }
        }

    /** The longest a peer holds an acknowledgement back (`max_ack_delay`, RFC 9000 section 18.2). */
    private val maxAckDelay = 25.milliseconds

    /** Server side: every stream is kept (none is read unless asked), so the peer's streams stay unread and open. */
    private class Server(
        scope: CoroutineScope,
        s: QuicConnection,
    ) {
        val streams = Channel<QuicStream>(Channel.UNLIMITED)
        val job: Job = scope.launch { while (true) streams.send(s.acceptStream()) }

        suspend fun take(id: Long): QuicStream {
            while (true) {
                val st = streams.receive()
                if (st.id == id) return st
            }
        }
    }

    /** Sends [size] bytes on a new bidirectional stream the server reads. */
    private suspend fun transfer(
        c: QuicConnection,
        server: Server,
        size: Int,
    ) = coroutineScope {
        val data = ByteArray(size) { (it * 7).toByte() }
        val st = c.openBidi()
        val writer =
            launch {
                st.output.writeFully(data, 0, size)
                st.output.flushAndClose()
            }
        val got = server.take(st.id).input.readByteArray(size)
        assertContentEquals(data, got)
        writer.join()
    }

    /** The time [block] took. */
    private suspend fun VirtualTestScope.timed(block: suspend () -> Unit): Duration {
        val start = elapsed
        block()
        return elapsed - start
    }

    /** One transfer with a send buffer of [buffer] bytes, the client's packets sent through what [through] makes of its socket. */
    private suspend fun CoroutineScope.throughABufferOf(
        buffer: Long,
        size: Int,
        through: (DatagramIo) -> DatagramIo = { it },
    ) = ApiPair.open().use { p ->
        val config =
            QuicEndpointConfig
                .Builder()
                .apply {
                    runtime {
                        crypto = NullCryptoProvider
                        io = { through(p.net.open(it)) }
                    }
                }.build()
        QuicEndpoint.bind(InetSocketAddress("10.0.0.3", 3333), config).use { client ->
            val accepted = async { p.server.accept() }
            val c =
                client.connect(
                    p.server.localAddress,
                    QuicClientConfig
                        .Builder(
                            CoreFixtures.client(),
                        ).apply { quic = quicConfig { flowControl { maxSendBuffer = buffer } } }
                        .build(),
                )
            val s = accepted.await()
            val server = Server(this, s)
            transfer(c, server, size)
            server.job.cancel()
            c.close()
            s.close()
        }
    }

    private fun scenario(smallStalled: Int) =
        virtualTest(120.seconds) {
            withTimeout(120.seconds) {
                ApiPair.open(serverQuic = serverQuic).use { p ->
                    val (c, s) = p.connect()
                    val server = Server(this, s)
                    val jobs = ArrayList<Job>()
                    // a control stream, as HTTP/3's: opened first, small messages all through
                    val control = c.openUni()
                    control.output.writeFully(ByteArray(1), 0, 1)
                    control.output.flush()
                    val controlIn = server.take(control.id).input
                    controlIn.readByteArray(1)
                    // the throughput of a fresh stream before anything stalls
                    val before = timed { transfer(c, server, 1_000_000) }
                    val stalled = ArrayList<QuicStream>()

                    suspend fun stall(size: Int) {
                        val st = c.openBidi()
                        stalled += st
                        jobs +=
                            launch {
                                st.output.writeFully(ByteArray(size), 0, size)
                                st.output.flush()
                            }
                    }
                    stall(8_000_000)
                    repeat(smallStalled) { stall(20_000) }
                    // the send buffer is full or every stalled writer took the whole credit the server gave its stream
                    for (st in stalled) {
                        awaitUntil("stream ${st.id} may write nothing") { st.sendCredit() == 0L }
                    }
                    val core = (c as ConnectionRuntime).core
                    val buffered = withContext(c.loopDispatcherForTest) { core.streams.sendBufferedBytes }
                    assertTrue(buffered <= (stalled.size + 2) * 16_384L, "buffered $buffered: only what the peer may take")
                    // up to 6.5 MB of credit are more than the buffer holds: once it is empty again, only the credit holds them back
                    awaitUntil("the stalled streams' credit is used up") {
                        withContext(c.loopDispatcherForTest) { core.streams.sendBufferedBytes } == 0L
                    }
                    for (st in stalled) assertEquals(0, st.sendCredit(), "stream ${st.id}")
                    assertTrue(jobs.all { it.isActive }, "the stalled writers wait")
                    // the control stream still moves
                    val moved =
                        timed {
                            repeat(100) {
                                control.output.writeFully(ByteArray(100) { b -> b.toByte() }, 0, 100)
                                control.output.flush()
                            }
                            assertEquals(10_000, controlIn.readByteArray(10_000).size)
                        }
                    assertTrue(moved <= maxAckDelay, "the control stream took $moved")
                    // and a new stream gets the throughput it had before the stalls: no timer in any of its 61 windows
                    val after = timed { transfer(c, server, 1_000_000) }
                    assertTrue(after <= before + maxAckDelay * 3, "1 MB took $after with the stalled streams, $before before")
                    jobs.forEach { it.cancel() }
                    server.job.cancel()
                    c.close()
                    s.close()
                }
            }
        }

    @Test fun negative_oneStalledStreamDoesNotStallTheOthers() = scenario(0)

    @Test fun negative_manyStalledStreamsDoNotStallTheOthers() = scenario(400)

    /**
     * A send buffer of a few bytes still carries a whole transfer: a write takes what fits and the writer waits for the rest.
     * With one byte every packet waits for its acknowledgement (up to the peer's 25 ms `max_ack_delay`), so those transfers are short.
     */
    @Test fun aTinySendBufferStillCarriesAStream() =
        virtualTest {
            for ((buffer, size) in listOf(1L to 200, 1_024L to 50_000, 16_384L to 200_000)) {
                withTimeout(60.seconds) {
                    val took = timed { throughABufferOf(buffer, size) }
                    if (buffer == 1L) assertTrue(took <= maxAckDelay * size, "a max_ack_delay a byte at most: $took")
                }
            }
        }

    /** The same on real threads: the writer, the reader and the two loops run at once. */
    @Test fun aTinySendBufferStillCarriesAStreamOnRealThreads() =
        runBlocking {
            withTimeout(
                60.seconds,
            ) { throughABufferOf(1_024, 50_000) }
        }

    /**
     * Room comes after the loop refused a write and before the writer waits for it, while the socket holds up the flush in
     * between. That wake-up is kept for the writer ([io.kuicksilver.quic.runtime.StreamRuntime.ticker] is conflated): with two
     * packets in the buffer the peer acknowledges them at once and together, and no other wake-up follows.
     */
    @Test fun aWakeUpBeforeTheWriterWaitsIsKept() =
        virtualTest {
            withTimeout(60.seconds) {
                throughABufferOf(2_048, 50_000) { io ->
                    val arrived = Channel<Unit>(Channel.CONFLATED)
                    object : DatagramIo by io {
                        override suspend fun receive(into: PacketBatch): Int = io.receive(into).also { arrived.trySend(Unit) }

                        // until the peer answered, which it does not for every packet
                        override suspend fun send(batch: PacketBatch): Int {
                            arrived.tryReceive()
                            return io.send(batch).also { withTimeoutOrNull(5.milliseconds) { arrived.receive() } }
                        }
                    }
                }
            }
        }
}
