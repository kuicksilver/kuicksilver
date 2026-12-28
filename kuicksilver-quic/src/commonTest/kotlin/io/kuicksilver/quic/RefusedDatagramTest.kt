// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.discard
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.runtime.ConnectionRuntime
import io.kuicksilver.tls.KslQuicCrypto
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.concurrent.Volatile
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * Datagrams the system refuses to send: the socket answers for them as sent (ADR-0006, slot loss), so only the count and one log
 * line tell them from loss. The refused destination is the IPv6 loopback on a socket bound to the IPv4 one, a family it cannot reach; a
 * source address that left the host is `udp_refused_counts_a_foreign_source` in test_udp.c (XNU lets some of those out).
 */
@OptIn(ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class)
class RefusedDatagramTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val lo = InetSocketAddress("127.0.0.1", 0)
    private val refusedByEverySystem = InetSocketAddress("::1", 9)

    @Test fun refusedDatagramsAreTakenOnceAndTheErrnoIsHandedOutOncePerSocket() =
        runBlocking<Unit> {
            val w = KslDatagramIo.open(lo) ?: return@runBlocking // no accelerated socket on this host
            val out = PacketBatch(4)
            val view = w.sender()

            fun fill(to: InetSocketAddress) {
                for (i in 0 until 4) {
                    out.buffer(i).copyFrom(ByteArray(70 + i), 0, 0, 70 + i)
                    out.setLength(i, 70 + i)
                    out.setAddress(i, to)
                }
            }
            try {
                fill(refusedByEverySystem)
                assertEquals(4, w.trySend(out), "answered for: slot loss is no socket error")
                assertEquals(4, w.takeRefused())
                assertEquals(0, w.takeRefused(), "taken once")
                assertEquals(0, w.takeEmsgsize(), "none of them was too large")
                assertTrue(w.refusalToLog() != 0, "the errno, the first time")
                assertEquals(0, w.refusalToLog(), "once")
                assertEquals(4, view.trySend(out))
                assertEquals(4, view.takeRefused(), "another loop's view counts its own")
                assertEquals(0, view.refusalToLog(), "one line per socket, not per view")
                assertEquals(0, w.takeRefused(), "a view's refusals are not this one's")
                fill(InetSocketAddress("127.0.0.1", w.localAddress.port))
                assertEquals(4, w.trySend(out))
                assertEquals(0, w.takeRefused(), "a sent batch has none")
            } finally {
                out.close()
                view.close()
                w.close()
            }
        }

    /** One line per distinct errno, the first [RefusalLog.MAX] of them, whichever loop's view asks. */
    @Test fun eachErrnoIsLoggedOnceUpToTheBound() {
        val log = RefusalLog()
        assertTrue(log.first(65), "a missing route")
        assertTrue(!log.first(65), "again")
        assertTrue(log.first(49), "a second cause is said too")
        assertTrue(!log.first(65) && !log.first(49))
        val more = (100 until 200).count { log.first(it) }
        assertEquals(RefusalLog.MAX - 2, more, "the bound holds")
        assertTrue((0 until 200).none { log.first(it) }, "and nothing starts over")
    }

    /** Loops that meet the same new errnos at the same time say each once and never more than the bound together. */
    @Test fun negative_loopsThatRaceForAnErrnoLogItOnce() =
        runBlocking<Unit> {
            repeat(200) {
                val log = RefusalLog()
                val said = (0 until 4).map { async(Dispatchers.Default) { (1..20).filter { e -> log.first(e) } } }.awaitAll().flatten()
                assertEquals(RefusalLog.MAX, said.size, "$said")
                assertEquals(said.size, said.toSet().size, "$said")
            }
        }

    /** A socket that refuses the next batch with [refuseNext], as the accelerated one reports it; in memory, on every host. */
    private class Refusing(
        private val inner: DatagramIo,
    ) : DatagramIo by inner,
        NonSuspendingSend {
        private val log = RefusalLog()

        /** The errno the next batch meets, once. */
        @Volatile var refuseNext = 0
        private var errno = 0
        private var refused = 0

        override fun trySend(batch: PacketBatch): Int {
            if (refuseNext == 0) return inner.trySend(batch)
            errno = refuseNext
            refuseNext = 0
            refused = batch.count
            return batch.count
        }

        override fun takeEmsgsize(): Int = 0

        override fun takeRefused(): Int = refused.also { refused = 0 }

        override fun refusalToLog(): Int = errno.takeIf { it != 0 && log.first(it) } ?: 0
    }

    /** An early refusal of another cause leaves the later loss of the address its line, and a run of causes ends at the bound. */
    @Test fun aLaterCauseIsLoggedAfterAnEarlyOne() =
        runBlocking<Unit> {
            val log = CapturingLogger()
            val net = MemoryNetwork()
            lateinit var io: Refusing
            val server =
                QuicEndpoint.bind(
                    InetSocketAddress("10.0.0.2", 2222),
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                            observability { logger = log }
                            runtime {
                                crypto = KslQuicCrypto
                                this.io = { at -> Refusing(net.open(at)).also { io = it } }
                            }
                        }.build(),
                )
            val client =
                QuicEndpoint.bind(
                    InetSocketAddress("10.0.0.1", 1111),
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            runtime {
                                crypto = KslQuicCrypto
                                this.io = { at -> net.open(at) }
                            }
                        }.build(),
                )

            fun said() = log.lines.map { it.message }.filter { "refused to send" in it }
            try {
                withTimeout(30.seconds) {
                    val accepted = async { server.accept() }
                    client.connect(server.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build())
                    val s = accepted.await()
                    val out = s.openUni().output
                    for (errno in 1..RefusalLog.MAX + 4) {
                        val before = s.stats.datagramsDroppedSocket
                        io.refuseNext = errno
                        while (s.stats.datagramsDroppedSocket == before) {
                            out.writeFully(byteArrayOf(1), 0, 1)
                            out.flush()
                            yield()
                        }
                        val lines = said()
                        assertEquals(minOf(errno, RefusalLog.MAX), lines.size, "$lines")
                        if (errno <= RefusalLog.MAX) assertTrue("(errno $errno)" in lines.last(), lines.last())
                    }
                    assertTrue("ICMP" in said().first(), "the text names the cause that concerns one peer")
                }
            } finally {
                client.close()
                server.close()
            }
        }

    /**
     * The portable socket's way: it may suspend, and refuses the first slot of every batch of several once [refusing] is set (in a
     * handshake that slot may be the server's Initial each time, and the client never gets it). With [throwing] it says so
     * as for a datagram above the path MTU (a size that fails no path here), once the others left.
     */
    private class RefusingFirst(
        private val inner: DatagramIo,
        private val throwing: Boolean,
    ) : DatagramIo by inner,
        RefusedSlots {
        private var refused = 0

        @Volatile var refusing = false

        /** All refusals and all datagrams answered for so far. */
        @Volatile var total = 0

        @Volatile var answered = 0

        override fun trySend(batch: PacketBatch): Int {
            refused = 0
            if (refusing && batch.count > 1 && batch.address(0) != null) {
                batch.setAddress(0, InetSocketAddress("10.9.9.9", 9)) // nobody there
                refused = 1
                total++
            }
            inner.trySend(batch)
            answered += batch.count
            if (refused > 0 && throwing) {
                refused = 0
                throw PathMtuRefusedException(1300, left = batch.count - 1)
            }
            return batch.count
        }

        override suspend fun send(batch: PacketBatch): Int = trySend(batch)

        override fun takeRefused(): Int = refused.also { refused = 0 }
    }

    /** Only the refused slots of a batch count as dropped by the socket, for one loop and for loops that share the socket. */
    @Test fun aPortableSocketsRefusedSlotsAloneCountAsDropped() =
        runBlocking<Unit> {
            for ((loops, throwing) in listOf(1 to false, 2 to false, 1 to true, 2 to true)) {
                val net = MemoryNetwork()
                lateinit var io: RefusingFirst

                fun config(srv: Boolean) =
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            if (srv) {
                                this.server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                                this.loops = loops
                            }
                            runtime {
                                crypto = KslQuicCrypto
                                this.io = { at -> if (srv) RefusingFirst(net.open(at), throwing).also { io = it } else net.open(at) }
                            }
                        }.build()
                val server = QuicEndpoint.bind(InetSocketAddress("10.0.0.2", 2222), config(true))
                val client = QuicEndpoint.bind(InetSocketAddress("10.0.0.1", 1111), config(false))
                try {
                    withTimeout(30.seconds) {
                        val accepted = async { server.accept() }
                        val c = client.connect(server.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build())
                        val out = accepted.await().openUni().output
                        io.refusing = true
                        // the client reads: on a slow host the writes run ahead and would fill its window, then wait for ever
                        val reading = launch { c.acceptStream().input.discard() }
                        while (io.total < 5) {
                            out.writeFully(ByteArray(20_000), 0, 20_000)
                            out.flush()
                            yield()
                        }
                        reading.cancel()
                    }
                } finally {
                    client.closeAndJoin()
                    server.closeAndJoin() // its loop has sent its last, so the counts below are of one moment
                }
                val stats = server.stats
                assertEquals(io.total.toLong(), stats.datagramsDroppedSocket, "$loops loops: $stats")
                assertEquals(if (throwing) io.total.toLong() else 0L, stats.sendFailures, "$loops loops")
                assertEquals((io.answered - io.total).toLong(), stats.datagramsSent, "$loops loops: the others are counted as sent")
            }
        }

    @Test fun theStatsShowRefusedDatagramsAndTheLogNamesThemOnce() = refusals(loops = 1)

    @Test fun theStatsShowRefusedDatagramsOfAGroupAndTheLogNamesThemOnce() = refusals(loops = 2)

    private fun refusals(loops: Int) =
        runBlocking<Unit> {
            val log = CapturingLogger()
            (KslDatagramIo.open(lo) ?: return@runBlocking).close() // the portable socket counts refusals and names no errno
            // where the kernel balances (Linux, Android) every loop has a socket of its own, elsewhere the loops share one
            val sockets =
                if (loops == 1) {
                    1
                } else {
                    val probe = checkNotNull(KslDatagramIo.open(lo, reusePort = true))
                    (if (probe.reusePortGranted) loops else 1).also { probe.close() }
                }
            val server =
                QuicEndpoint.bind(
                    lo,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                            this.loops = loops
                            observability { logger = log }
                            runtime { crypto = KslQuicCrypto }
                        }.build(),
                )
            val clientConfig = QuicEndpointConfig.Builder().apply { runtime { crypto = KslQuicCrypto } }.build()
            val clients = ArrayList<QuicEndpoint>()
            try {
                withTimeout(30.seconds) {
                    // until every loop had a refusal of its own (a new connection goes to any of them): the line is the socket's, not the
                    // loop's. Each connection has a socket of its own: on Linux the kernel gives all of one address and port to one loop
                    val met = HashSet<CoroutineDispatcher>()
                    while (met.size < loops) {
                        val accepted = async { server.accept() }
                        val client = QuicEndpoint.bind(lo, clientConfig)
                        clients += client
                        client.connect(
                            InetSocketAddress("127.0.0.1", server.localAddress.port),
                            QuicClientConfig.Builder(CoreFixtures.client()).build(),
                        )
                        val s = accepted.await() as ConnectionRuntime
                        met += s.loopDispatcherForTest
                        val st = s.openUni()
                        while (s.stats.datagramsDroppedSocket == 0L) {
                            // again each time: a packet of the client from its own address moves the connection back to it
                            withContext(s.loopDispatcherForTest) { s.core.paths.active.remote = refusedByEverySystem }
                            st.output.writeFully(byteArrayOf(1), 0, 1)
                            st.output.flush()
                            yield()
                        }
                        assertTrue(!s.closed.isCompleted, "slot loss: neither the connection nor the endpoint fails")
                    }
                    assertTrue(server.stats.datagramsDroppedSocket > 0, "and the endpoint's")
                    assertEquals(0, server.stats.sendFailures, "no send threw")
                    server.closeAndJoin() // its loops have logged what they had to
                    val said = log.lines.map { it.message }.filter { "refused to send" in it }
                    assertEquals(sockets, said.size, "one line per socket: $said")
                    for (line in said) assertTrue("errno" in line && "datagramsDroppedSocket" in line, line)
                }
            } finally {
                clients.forEach { it.close() }
                server.close()
            }
        }
}
