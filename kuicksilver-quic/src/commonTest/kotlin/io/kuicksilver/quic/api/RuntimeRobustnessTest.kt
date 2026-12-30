// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)

package io.kuicksilver.quic.api

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.ClosedWriteChannelException
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.toByteArray
import io.kuicksilver.quic.CapturingLogger
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.DatagramSendResult
import io.kuicksilver.quic.IoCapabilities
import io.kuicksilver.quic.KuicksilverLogger
import io.kuicksilver.quic.LogLevel
import io.kuicksilver.quic.MemoryDatagramIo
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.runtime.EndpointLoop
import io.kuicksilver.quic.runtime.flush
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** The endpoint runtime under a misbehaving socket or application. */
class RuntimeRobustnessTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** A DatagramIo whose receive and send can be shaped per test; delegates to an in-memory socket otherwise. */
    private class ShapedIo(
        private val inner: MemoryDatagramIo,
    ) : DatagramIo {
        var onReceive: (suspend (PacketBatch) -> Int?)? = null // null result: delegate
        var failSendsLeft = 0
        override val localAddress: InetSocketAddress get() = inner.localAddress
        override val capabilities: StateFlow<IoCapabilities> get() = inner.capabilities

        override suspend fun receive(into: PacketBatch): Int = onReceive?.invoke(into) ?: inner.receive(into)

        /** Sends that take all but the last datagram of their batch (a full socket buffer mid-batch) and say so. */
        var shortSendsLeft = 0

        /** A send buffer that stays full: every `send` stands for one wait for room (counted in [fullWaits]) and takes nothing, nor does `trySend`. */
        @kotlin.concurrent.Volatile var full = false
        var fullWaits = 0

        override suspend fun send(batch: PacketBatch): Int {
            if (full) {
                fullWaits++
                return 0
            }
            if (failSendsLeft >
                0
            ) {
                failSendsLeft--
                throw IOException("sendmsg: EPERM")
            }
            if (shortSendsLeft > 0 && batch.count > 0) {
                shortSendsLeft--
                val one = PacketBatch(1)
                try {
                    for (i in 0 until batch.count - 1) {
                        one.clear()
                        one.buffer(0).copyFrom(batch.buffer(i).toByteArray(batch.length(i)), 0, 0, batch.length(i))
                        one.setLength(0, batch.length(i))
                        one.setAddress(0, batch.address(i)!!)
                        inner.trySend(one)
                    }
                } finally {
                    one.close()
                }
                return batch.count - 1
            }
            return inner.send(batch)
        }

        override fun trySend(batch: PacketBatch): Int = if (full) 0 else inner.trySend(batch)

        override fun close() = inner.close()
    }

    private fun serverConfig(
        io: DatagramIo,
        log: KuicksilverLogger? = null,
    ) = QuicEndpointConfig
        .Builder()
        .apply {
            server =
                QuicServerConfig.Builder(CoreFixtures.server()).build()
            ; runtime { crypto = NullCryptoProvider }
            runtime { this.io = { io } }
            log?.let { observability { logger = it } }
        }.build()

    private fun clientConfig(io: DatagramIo) =
        QuicEndpointConfig
            .Builder()
            .apply {
                runtime { crypto = NullCryptoProvider }
                runtime { this.io = { io } }
            }.build()

    private val a = InetSocketAddress("10.0.0.1", 1111)
    private val b = InetSocketAddress("10.0.0.2", 2222)

    @Test fun closeWaitsForTheReceiverBeforeFreeingItsBatch() =
        virtualTest {
            withTimeout(20.seconds) {
                // the receive coroutine may still be inside the socket call with the batch's buffers when close() runs; those buffers must not be freed under it
                val net = MemoryNetwork()
                val io = ShapedIo(net.open(b))
                var touchedFreed = false
                var batch: PacketBatch? = null
                var returned = false
                io.onReceive =
                    { into ->
                        batch = into
                        kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) { delay(300) }
                        try {
                            into.buffer(0)[0]
                        } catch (
                            e: IllegalStateException,
                        ) {
                            touchedFreed =
                                true
                        }
                        returned = true
                        0
                    } // like a receive blocked inside the native socket call: cancellation cannot interrupt it
                val ep = QuicEndpoint.bind(b, serverConfig(io))
                delay(50)
                ep.close()
                assertFalse(returned, "the endpoint closes while the socket call runs")
                pass(5.seconds)
                assertTrue(returned)
                assertFalse(touchedFreed, "the receive buffer was freed while the socket call was still running")
                assertFailsWith<IllegalStateException>("freed once it returned") { batch!!.buffer(0)[0] }
            }
        }

    @Test fun receiveFailureClosesTheEndpoint() =
        runBlocking {
            withTimeout(20.seconds) {
                // a socket error ends the endpoint: accept() and connect() report EndpointClosing instead of hanging
                val net = MemoryNetwork()
                val io = ShapedIo(net.open(b))
                io.onReceive = { throw IOException("recvmsg: EBADF") }
                val log = CapturingLogger()
                val ep = QuicEndpoint.bind(b, serverConfig(io, log))
                assertFailsWith<QuicException.EndpointClosing> { withTimeout(5.seconds) { ep.accept() } }
                assertFailsWith<QuicException.EndpointClosing> { ep.connect(a, QuicClientConfig.Builder(CoreFixtures.client()).build()) }
                log.assertLogged(LogLevel.Error, "transport failed; closing the endpoint", "recvmsg: EBADF")
                ep.close()
            }
        }

    @Test fun oneFailedSendDoesNotKillTheEndpoint() =
        virtualTest {
            withTimeout(30.seconds) {
                // a transient send error (EPERM from a filter, an unreachable route) costs the datagrams of that batch, not the connection or the endpoint
                val net = MemoryNetwork()
                val sio = ShapedIo(net.open(b))
                sio.failSendsLeft = 1
                val cio = net.open(a)
                val server = QuicEndpoint.bind(b, serverConfig(sio))
                val client = QuicEndpoint.bind(a, clientConfig(cio))
                try {
                    val began = elapsed
                    val accepted = async { server.accept() }
                    val c = client.connect(b, QuicClientConfig.Builder(CoreFixtures.client()).build())
                    val s = accepted.await()
                    assertEquals(0, sio.failSendsLeft, "the server's first flight was not sent")
                    assertEquals(999.milliseconds, elapsed - began, "sent again at the first PTO, 3 x kInitialRtt")
                    val st = c.openBidi()
                    st.output.writeFully(ByteArray(10) { 1 }, 0, 10)
                    st.output.flushAndClose()
                    val ss = s.acceptStream()
                    assertEquals(10, ss.input.readExactly(10).size)
                    c.close(0, "done")
                    s.close(0, "done")
                } finally {
                    client.close()
                    server.close()
                }
            }
        }

    @Test fun shortSendIsCountedAsSocketDrop() =
        runBlocking {
            withTimeout(30.seconds) {
                // a socket that takes part of a batch reports how many it took: the rest is lost and counted, loss recovery repairs it
                val net = MemoryNetwork()
                val sio = ShapedIo(net.open(b))
                val cio = net.open(a)
                val server = QuicEndpoint.bind(b, serverConfig(sio))
                val client = QuicEndpoint.bind(a, clientConfig(cio))
                try {
                    val accepted = async { server.accept() }
                    val c = client.connect(b, QuicClientConfig.Builder(CoreFixtures.client()).build())
                    val s = accepted.await()
                    sio.shortSendsLeft = 3
                    val st = c.openBidi()
                    st.output.writeFully(ByteArray(64 shl 10) { 1 }, 0, 64 shl 10)
                    st.output.flushAndClose()
                    val ss = s.acceptStream()
                    assertEquals(64 shl 10, ss.input.readExactly(64 shl 10).size)
                    ss.output.writeFully(ByteArray(64 shl 10) { 2 }, 0, 64 shl 10)
                    ss.output.flushAndClose()
                    assertEquals(64 shl 10, st.input.readExactly(64 shl 10).size, "the echo arrives despite the short sends")
                    assertTrue(s.stats.datagramsDroppedSocket >= 1, "dropped by the socket: ${s.stats.datagramsDroppedSocket}")
                    assertEquals(0L, c.stats.datagramsDroppedSocket)
                    c.close(0, "done")
                    s.close(0, "done")
                } finally {
                    client.close()
                    server.close()
                }
            }
        }

    @Test fun aFullSocketIsWaitedOnOncePerFlush() =
        runBlocking {
            withTimeout(30.seconds) {
                // a full send buffer costs one wait per flush, not one per dirty connection: the loop holds its flush meanwhile
                val net = MemoryNetwork()
                val sio = ShapedIo(net.open(b))
                val server = QuicEndpoint.bind(b, serverConfig(sio))
                val client = QuicEndpoint.bind(a, clientConfig(net.open(a)))
                try {
                    repeat(4) {
                        val accepted = async { server.accept() }
                        client.connect(b, QuicClientConfig.Builder(CoreFixtures.client()).build())
                        accepted.await()
                    }
                    val loop = server as EndpointLoop
                    val (waits, drops) =
                        withContext(loop.dispatcher) {
                            val now = loop.now()
                            val conns = loop.core.connections().toList()
                            assertEquals(4, conns.size)
                            for (c in conns) c.close(0, "bye", now)
                            sio.full = true
                            val before = loop.socketDrops
                            for (c in conns) loop.core.markDirty(c)
                            loop.flush()
                            sio.fullWaits to loop.socketDrops - before
                        }
                    assertEquals(1, waits, "one wait in a flush over four closing connections")
                    assertTrue(drops >= 4, "every CONNECTION_CLOSE is counted as dropped: $drops")
                } finally {
                    sio.full = false
                    client.close()
                    server.close()
                }
            }
        }

    @Test fun trySendDatagramAfterCloseAnswersClosed() =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    // a closed connection does not answer QueueFull (a caller retrying on it would spin): the terminal answer is Closed
                    val (c, s) = p.connect()
                    c.close(0, "done")
                    withTimeout(5.seconds) { c.closed.await() }
                    assertEquals(DatagramSendResult.Closed, c.trySendDatagram(byteArrayOf(1, 2, 3)))
                    s.close(0, "done")
                }
            }
        }

    @Test fun writeAfterPeerStopSendingIsAStreamError() =
        virtualTest {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    // the peer's STOP_SENDING surfaces as StreamError.Stopped on the writer, never as an IllegalStateException from the core
                    val (c, s) = p.connect()
                    val st = c.openBidi()
                    st.output.writeFully(ByteArray(100), 0, 100)
                    st.output.flush()
                    val ss = s.acceptStream()
                    ss.input.cancel(null) // STOP_SENDING
                    awaitUntil("the writer to hear of it", 100.milliseconds) { st.output.closedCause != null }
                    val e = assertFailsWith<ClosedWriteChannelException> { st.output.flushAndClose() }
                    assertIs<QuicException.StreamError.Stopped>(e.cause, "cause: ${e.cause}")
                    assertFailsWith<ClosedWriteChannelException> {
                        st.output.writeFully(ByteArray(10), 0, 10)
                        st.output.flush()
                    }
                    c.close(0, "done")
                    s.close(0, "done")
                }
            }
        }
}
