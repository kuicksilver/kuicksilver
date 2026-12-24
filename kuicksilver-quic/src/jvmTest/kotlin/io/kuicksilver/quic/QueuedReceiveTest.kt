// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.readByte
import io.ktor.utils.io.writeByte
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.runtime.EndpointLoop
import io.kuicksilver.tls.KslQuicCrypto
import io.kuicksilver.tls.KslUdpSocket
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.nio.channels.ClosedSelectorException
import java.nio.channels.Selector
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * The sockets' side of the drain before an idle close ([QueuedReceive], RFC 9000 section 10.1) on real loopback sockets, the
 * accelerated one (`ksl`: recvmsg on Linux, Android and Darwin, WSARecvMsg on Windows) and the portable JVM channel: what the
 * kernel queued is taken without waiting, and a receive in flight can be ended without a datagram. Every socket here is
 * bound to 127.0.0.1 by the test, and every datagram goes to one of them.
 */
class QueuedReceiveTest {
    private val lo = InetSocketAddress("127.0.0.1", 0)

    private fun accelerated(): Boolean {
        KslLoader.ensureLoaded()
        return KslUdpSocket.supported
    }

    private suspend fun open(accelerated: Boolean): DatagramIo =
        if (accelerated) {
            checkNotNull(KslDatagramIo.open(lo))
        } else {
            DatagramIo.open(lo, IoPreference.Portable)
        }

    private suspend fun send(
        from: DatagramIo,
        to: DatagramIo,
        count: Int,
    ) {
        val out = PacketBatch(count)
        try {
            for (i in 0 until count) {
                out.buffer(i).copyFrom(ByteArray(40 + i) { (it + i).toByte() }, 0, 0, 40 + i)
                out.setLength(i, 40 + i)
                out.setAddress(i, to.localAddress)
            }
            assertEquals(count, from.send(out))
        } finally {
            out.close()
        }
    }

    /**
     * [b], the socket read, comes from the caller, who knows how a wait of it shows: [noWaitSeen] looks after the read of the
     * empty socket and at the end.
     */
    private fun queuedAreTakenWithoutWaiting(
        accelerated: Boolean,
        b: DatagramIo,
        noWaitSeen: () -> Unit,
    ): Unit =
        runBlocking {
            val a = open(accelerated)
            val inb = PacketBatch(16)
            try {
                val q = assertIs<QueuedReceive>(b)
                assertEquals(0, q.receiveQueued(inb), "an empty socket answers at once")
                noWaitSeen()
                send(a, b, 3)
                withTimeout(5.seconds) {
                    // loopback delivery is not instant on every system: looked at again until all three are there, never waited on
                    while (inb.count < 3) {
                        q.receiveQueued(inb)
                        yield()
                    }
                }
                assertEquals(3, inb.count)
                assertEquals(listOf(40, 41, 42), (0 until 3).map { inb.length(it) })
                assertEquals(a.localAddress.port, inb.address(0)!!.port)
                assertEquals(3, inb.count, "no more than was sent")
                noWaitSeen()
            } finally {
                inb.close()
                a.close()
                b.close()
            }
        }

    private fun interruptEndsAReceiveInFlight(accelerated: Boolean): Unit =
        runBlocking {
            val a = open(accelerated)
            val b = open(accelerated)
            val inb = PacketBatch(16)
            try {
                // undispatched: the receive has started (and cleared any earlier interrupt) by the time async returns
                val r = async(Dispatchers.Default, start = CoroutineStart.UNDISPATCHED) { b.receive(inb) }
                (b as QueuedReceive).interruptReceive()
                assertEquals(0, withTimeout(5.seconds) { r.await() }, "the receive ended without a datagram")
                // the socket goes on: the next receive waits for the next datagram, which the interrupt does not cancel
                val next = async(Dispatchers.Default, start = CoroutineStart.UNDISPATCHED) { b.receive(inb) }
                send(a, b, 1)
                assertEquals(1, withTimeout(5.seconds) { next.await() })
            } finally {
                inb.close()
                a.close()
                b.close()
            }
        }

    @Test fun acceleratedQueuedDatagramsAreTakenWithoutWaiting() {
        assumeTrue(accelerated(), "needs the accelerated socket (Linux, macOS, Windows)")
        val raw = KslUdpSocket.open(KslUdpSocket.encodeAddress(byteArrayOf(127, 0, 0, 1), 0), KslUdpSocket.DF)
        val b = KslDatagramIo.wrapForTest(raw, raw.grantedFlags)
        val probe = PacketBatch(1)
        assertEquals(0, b.receiveNow(probe, waitMs = 1))
        probe.close()
        val before = waitsOf(raw)
        assertTrue(before > 0, "a receive that may wait is counted")
        queuedAreTakenWithoutWaiting(true, b) { assertEquals(before, waitsOf(raw), "receiveQueued waited for a datagram") }
    }

    /** The waits for a datagram the receives of [socket] began (`ksl` counts each before it blocks), however short. */
    private fun waitsOf(socket: KslUdpSocket): Long =
        KslUdpSocket::class.java.methods
            .single { it.name.startsWith("getWaitsForTest") }
            .invoke(socket) as Long

    /** The portable socket waits on its selector only: closed under it, a wait of any length throws. */
    @Test fun portableQueuedDatagramsAreTakenWithoutWaiting() {
        var selector: Selector? = null
        NioDatagramIo.registeredForTest = { _, s -> selector = s }
        val b =
            try {
                runBlocking { open(false) }
            } finally {
                NioDatagramIo.registeredForTest = null
            }
        val s = checkNotNull(selector)
        s.close()
        assertFailsWith<ClosedSelectorException> { s.selectNow() }
        queuedAreTakenWithoutWaiting(false, b) {}
    }

    @Test fun acceleratedInterruptEndsAReceiveInFlight() {
        assumeTrue(accelerated(), "needs the accelerated socket (Linux, macOS, Windows)")
        interruptEndsAReceiveInFlight(true)
    }

    @Test fun portableInterruptEndsAReceiveInFlight() = interruptEndsAReceiveInFlight(false)

    /**
     * End to end on real sockets: an idle connection's receiver waits in the socket's own receive (on the accelerated socket
     * a native wait of up to 100 ms on another thread); the idle deadline interrupts it, the socket is drained, and the
     * connection closes as idle once nothing restarted its timer.
     */
    private fun idleCloseInterruptsTheWaitingReceiver(prefer: IoPreference): Unit =
        runBlocking {
            KslLoader.ensureLoaded()
            val server =
                QuicEndpoint.bind(
                    lo,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                            runtime { crypto = KslQuicCrypto }
                            runtime { io = { DatagramIo.open(it, prefer) } }
                        }.build(),
                )
            val client =
                QuicEndpoint.bind(
                    lo,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            runtime { crypto = KslQuicCrypto }
                            runtime { io = { DatagramIo.open(it, prefer) } }
                        }.build(),
                ) as EndpointLoop
            try {
                withTimeout(30.seconds) {
                    val accepted = async { server.accept() }
                    val c =
                        client.connect(
                            server.localAddress,
                            QuicClientConfig
                                .Builder(CoreFixtures.client())
                                .apply { quic = quicConfig { maxIdleTimeout = 400.milliseconds } }
                                .build(),
                        )
                    val s = accepted.await()
                    val up = c.openUni()
                    up.output.writeByte(1)
                    up.output.flush()
                    assertEquals(1, s.acceptStream().input.readByte())
                    val why = c.closed.await()
                    val t = assertIs<QuicException.ConnectionLost.Timeout>(why, "$why")
                    assertEquals(TimeoutKind.Idle, t.kind)
                    assertTrue(client.idleDrainRoundsForTest >= 1, "the receiver was asked for a drain")
                }
            } finally {
                client.close()
                server.close()
            }
        }

    @Test fun acceleratedIdleCloseInterruptsTheWaitingReceiver() {
        assumeTrue(accelerated(), "needs the accelerated socket (Linux, macOS, Windows)")
        idleCloseInterruptsTheWaitingReceiver(IoPreference.Accelerated)
    }

    @Test fun portableIdleCloseInterruptsTheWaitingReceiver() = idleCloseInterruptsTheWaitingReceiver(IoPreference.Portable)
}
