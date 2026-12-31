// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)

package io.kuicksilver.quic.runtime

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.DirectReceive
import io.kuicksilver.quic.MemoryDatagramIo
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.testkit.steppedTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.Volatile
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.microseconds
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * The receive loop shares its dispatcher with the timers and the application's commands: a socket that never runs dry must not
 * starve them. The loops run on threads of their own; the flood itself moves their clock, [PER_RECEIVE] with every datagram, as a
 * virtual one would stand still: it moves only when nothing is left to run.
 */
class ReceiveFairnessTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** A socket that, once [busy], answers every receive at once with 30 bytes of junk from a stranger: a flood that never lets the receiver suspend. */
    private open class BusyIo(
        private val inner: MemoryDatagramIo,
        /** Runs on the loop's thread before each datagram of the flood. */
        private val each: () -> Unit,
    ) : DatagramIo by inner {
        @Volatile protected var busy = false
        private val stranger = InetSocketAddress("10.0.0.99", 9999)
        private val junk = ByteArray(30) { 0x5a }

        /** Floods from now on; the one real datagram wakes a receiver already parked inside the inner socket. */
        fun goBusy() {
            busy = true
            inner.inbox.trySend(junk to stranger)
        }

        override suspend fun receive(into: PacketBatch): Int {
            if (!busy) return inner.receive(into)
            return junkInto(into)
        }

        /** Ends the flood: a starved loop gets its thread back. */
        fun goQuiet() {
            busy = false
        }

        protected fun junkInto(into: PacketBatch): Int {
            each()
            if (into.count >= into.capacity) return 0
            val i = into.count
            into.buffer(i).copyFrom(junk, 0, 0, junk.size)
            into.setLength(i, junk.size)
            into.setAddress(i, stranger)
            return 1
        }
    }

    /** The flood through the loop's direct path (BatchReceiver): every receive on the loop's thread answers at once too. */
    private class DirectBusyIo(
        inner: MemoryDatagramIo,
        each: () -> Unit,
    ) : BusyIo(inner, each),
        DirectReceive {
        override fun receiveNow(
            into: PacketBatch,
            waitMs: Int,
        ): Int = if (busy) junkInto(into) else 0
    }

    @Test fun timersFireUnderContinuousReceive() = timersFireUnderFlood { io, each -> BusyIo(io, each) }

    @Test fun timersFireUnderContinuousDirectReceive() = timersFireUnderFlood { io, each -> DirectBusyIo(io, each) }

    /**
     * Work queued on the loop runs before the flood's next datagram, not at the receiver's regular yield some 16 datagrams or a
     * millisecond later. On real time: only the loop's own dispatcher counts its tasks ([LoopDispatcher]), which a test's takes
     * the place of. The verdict counts datagrams; the 10 s only end a test that hangs.
     */
    @Test fun queuedWorkRunsBeforeTheNextDatagram(): Unit =
        runBlocking {
            var datagrams = 0 // this and the two lists: the loop's thread
            val queuedAt = ArrayList<Int>()
            val ranAt = ArrayList<Int>()
            val done = CompletableDeferred<Unit>()
            lateinit var loop: EndpointLoop
            val io =
                DirectBusyIo(MemoryNetwork().open(InetSocketAddress("10.0.0.1", 1111))) {
                    datagrams++
                    // 7 apart: the regular yields, 16 apart, cannot come right after each
                    if (datagrams % 7 == 0 && queuedAt.size < 100) {
                        queuedAt += datagrams
                        loop.scope.launch {
                            ranAt += datagrams
                            if (ranAt.size == 100) done.complete(Unit)
                        }
                    }
                }
            loop =
                QuicEndpoint.bind(
                    io.localAddress,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            runtime { crypto = NullCryptoProvider }
                            runtime { this.io = { io } }
                        }.build(),
                ) as EndpointLoop
            try {
                assertIs<LoopDispatcher>(loop.dispatcher)
                io.goBusy()
                withTimeout(10.seconds) { done.await() }
                assertEquals(queuedAt, ranAt.toList(), "datagrams received when the work was queued, and when it ran")
                assertTrue(loop.receiver.directBatches > 0, "on the direct path")
            } finally {
                io.goQuiet()
                loop.close()
            }
        }

    private fun timersFireUnderFlood(busy: (MemoryDatagramIo, () -> Unit) -> BusyIo): Unit =
        steppedTest {
            withContext(seams) {
                // a deaf server: only the client's idle timer can end the connection, and it fires only if the flooded receive loop yields
                val net = MemoryNetwork()
                val a = busy(net.open(InetSocketAddress("10.0.0.1", 1111))) { clock.advanceOverSeveral(PER_RECEIVE) }
                val b = net.open(InetSocketAddress("10.0.0.2", 2222), deaf = true)
                val server =
                    QuicEndpoint.bind(
                        b.localAddress,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                                runtime { crypto = NullCryptoProvider }
                                runtime { io = { b } }
                            }.build(),
                    )
                val client =
                    QuicEndpoint.bind(
                        a.localAddress,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                runtime { crypto = NullCryptoProvider }
                                runtime { io = { a } }
                            }.build(),
                    )
                // not a child of the test: a starved loop never runs the queued connect, and a cancelled command that was never dispatched cannot complete
                val connects = CoroutineScope(Dispatchers.Default)
                try {
                    val connectJob =
                        connects.async {
                            client.connect(
                                b.localAddress,
                                QuicClientConfig
                                    .Builder(CoreFixtures.client())
                                    .apply {
                                        // a 50 ms initial RTT keeps 3 x PTO (the floor of the idle timeout, RFC 9000 section 10.1) at
                                        // 450 ms: the 500 ms idle timeout decides, not a 3 s floor from the 333 ms default
                                        quic =
                                            quicConfig {
                                                maxIdleTimeout = 500.milliseconds
                                                expert { initialRtt = 50.milliseconds }
                                            }
                                    }.build(),
                            )
                        }
                    a.goBusy()
                    // starvation never ends: 10 s of real time bound it, no deadline of the endpoints waits for that
                    assertFailsWith<QuicException.ConnectionLost.Timeout> { withTimeout(10.seconds) { connectJob.await() } }
                } finally {
                    a.goQuiet()
                    connects.cancel()
                    client.close()
                    server.close()
                }
            }
        }

    private companion object {
        /** So small that the loop's yields come of its count of receives, as in a real flood, not of its 2 ms. */
        val PER_RECEIVE = 10.microseconds
    }
}
