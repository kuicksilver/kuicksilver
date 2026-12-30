// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.quic.runtime

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.readByte
import io.ktor.utils.io.writeByte
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.testkit.VirtualTestScope
import io.kuicksilver.testkit.virtualTest
import io.kuicksilver.tls.RuntimeSeams
import kotlinx.coroutines.async
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.AbstractLongTimeSource
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.DurationUnit

/**
 * RFC 9000 section 10.1: the idle timer restarts "when a packet from its peer is received and processed successfully". A
 * loop held up past a connection's idle deadline (a long GC pause, a stopped VM, a loaded host) holds both its timer
 * coroutine and the peer's datagram that arrived before the deadline; the datagram is processed first, as quic-go handles
 * its queued packets before its timers, so a connection whose peer spoke in time is not closed as idle.
 *
 * The stall is a jump of the test's clock while the client loop's thread is taken: the timer coroutine is woken first (it is
 * queued ahead of what comes next), the server's datagram is put in the client's socket, and the idle deadline passes before
 * either of them runs.
 */
class IdleAfterStallTest {
    private val serverAddr = InetSocketAddress("10.0.0.2", 2222)
    private val clientAddr = InetSocketAddress("10.0.0.1", 1111)

    /** While set, the server's datagrams are taken off the network and kept here: the client's idle deadline then stops moving. */
    private var taken: ArrayList<ByteArray>? = null

    /** The time of [from] and what was jumped over: a thread that stood still has run nothing, and no wait of it ended. */
    private class JumpingTime(
        from: RuntimeSeams,
    ) : AbstractLongTimeSource(DurationUnit.NANOSECONDS) {
        private val base = from.time.markNow()
        private var jumped = Duration.ZERO

        override fun read(): Long = (base.elapsedNow() + jumped).inWholeNanoseconds

        fun jump(by: Duration) {
            jumped += by
        }
    }

    @Test fun negative_aPeerPacketQueuedBeforeTheIdleDeadlineKeepsTheConnection(): Unit =
        virtualTest {
            val time = JumpingTime(seams)
            withContext(RuntimeSeams(seams.dispatcher, time)) { aPeerPacketQueuedBeforeTheIdleDeadline(time) }
        }

    private suspend fun VirtualTestScope.aPeerPacketQueuedBeforeTheIdleDeadline(time: JumpingTime) {
        val idle = 1.seconds
        val net = MemoryNetwork()
        net.lose = { from, _, bytes ->
            val kept = taken
            if (from == serverAddr) kept?.add(bytes.copyOf())
            from == serverAddr && kept != null
        }
        val sio = net.open(serverAddr)
        val cio = net.open(clientAddr)
        val server =
            QuicEndpoint.bind(
                serverAddr,
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        this.server =
                            QuicServerConfig
                                .Builder(CoreFixtures.server())
                                .apply { quic = quicConfig { maxIdleTimeout = idle } }
                                .build()
                        runtime { crypto = NullCryptoProvider }
                        runtime { io = { sio } }
                    }.build(),
            )
        val client =
            QuicEndpoint.bind(
                clientAddr,
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        runtime { crypto = NullCryptoProvider }
                        runtime { io = { cio } }
                    }.build(),
            ) as EndpointLoop
        try {
            val (c, s) =
                withTimeout(20.seconds) {
                    val accepted = async { server.accept() }
                    val c =
                        client.connect(
                            serverAddr,
                            QuicClientConfig
                                .Builder(CoreFixtures.client())
                                .apply { quic = quicConfig { maxIdleTimeout = idle } }
                                .build(),
                        )
                    c to accepted.await()
                }
            val stream = s.openUni()
            // the client's idle deadline is fixed first: the server's datagrams are lost, so the client receives
            // nothing, while the server keeps receiving the client's (its own deadline keeps moving)
            val kept = ArrayList<ByteArray>().also { taken = it }
            val up = c.openUni()
            repeat(6) {
                up.output.writeByte(1)
                up.output.flush()
                pass(idle / 10)
            }
            // the server spoke: its datagram is on its way to the client's socket
            kept.clear()
            stream.output.writeByte(1)
            stream.output.flush()
            pass(1.milliseconds)
            assertTrue(kept.isNotEmpty() && !c.closed.isCompleted, "the server sent before the client's idle deadline")
            taken = null
            val yields = client.lateTimerYieldsForTest
            withContext(client.dispatcher) {
                // on the client loop's thread: nothing of the loop runs until this returns
                client.wake.trySend(Unit) // the timer coroutine is queued first
                for (d in kept) assertTrue(cio.inbox.trySend(d to serverAddr).isSuccess)
                // the client's idle deadline (an idle period after its first packet above) passes; the server's (an
                // idle period after the client's last packet) does not
                time.jump(idle * 65 / 100)
            }
            // the timer coroutine runs first: with the datagram processed before it, the deadline moved on
            pass(1.milliseconds)
            assertTrue(client.lateTimerYieldsForTest > yields, "the timer coroutine woke past the deadline")
            val got = runCatching { withTimeout(5.seconds) { c.acceptStream().input.readByte() } }
            assertTrue(got.isSuccess, "the client closed a connection whose peer spoke before the idle deadline: $got")
            assertFalse(
                c.closed.isCompleted,
                "closed: ${runCatching { c.closed.getCompleted() }}, late wake-ups ${client.lateTimerYieldsForTest}",
            )
        } finally {
            client.close()
            server.close()
        }
    }
}
