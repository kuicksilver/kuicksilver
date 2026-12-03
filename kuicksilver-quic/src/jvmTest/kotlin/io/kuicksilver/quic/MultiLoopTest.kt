// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.api.readExactly
import io.kuicksilver.quic.runtime.LoopGroup
import io.kuicksilver.tls.EarlyDataState
import io.kuicksilver.tls.KslQuicCrypto
import io.kuicksilver.tls.KslUdpSocket
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Assumptions.assumeTrue
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * Several endpoint loops on one port (threat-model 3.4) over real sockets: with SO_REUSEPORT on Linux (the kernel balances), with
 * one socket dispatched in process on macOS and Windows. Wherever the accelerated socket exists.
 */
class MultiLoopTest {
    private val lo = InetSocketAddress("127.0.0.1", 0)

    /** Linux: SO_REUSEPORT, the kernel balances; elsewhere (macOS, Windows) one socket dispatched in process. Needs the accelerated socket. */
    private fun ready(): Boolean {
        KslLoader.ensureLoaded()
        return KslUdpSocket.supported
    }

    /** The mode the group runs in here: in process exactly where the kernel does not grant SO_REUSEPORT. */
    private fun assertMode(group: LoopGroup) {
        val probe = KslDatagramIo.open(lo, reusePort = true) ?: error("no accelerated socket")
        val kernel =
            try {
                probe.reusePortGranted
            } finally {
                probe.close()
            }
        assertEquals(!kernel, group.dispatcherForTest() != null, "kernel balancing: $kernel")
    }

    private fun serverConfig(
        loops: Int,
        acceptQueue: Int = 128,
    ) = QuicEndpointConfig
        .Builder()
        .apply {
            server =
                QuicServerConfig.Builder(CoreFixtures.server()).build()
            ; runtime { crypto = KslQuicCrypto }
            this.loops = loops
            this.acceptQueue = acceptQueue
        }.build()

    private val clientConfig = QuicClientConfig.Builder(CoreFixtures.client()).build()

    @Test fun fourLoopsShareOnePort() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket")
            // all 100 handshakes may complete before the accept loop below (sharing this thread with the 100 transfers) gets
            // to them: with the old default acceptQueue of 32 the ones above it were refused with CONNECTION_REFUSED by design
            // (run 38297127699; runtime.LoopGroupTest.burstAboveTheSharedAcceptQueueIsRefusedGroupWide). The default 128 covers
            // the burst now; the explicit size keeps the test independent of the default
            val server = QuicEndpoint.bind(lo, serverConfig(4, acceptQueue = 100))
            val group = server as LoopGroup
            assertMode(group)
            val clients =
                List(20) { QuicEndpoint.bind(lo, QuicEndpointConfig.Builder().apply { runtime { crypto = KslQuicCrypto } }.build()) }
            try {
                withTimeout(300.seconds) {
                    var acceptedCount = 0
                    val echo =
                        launch {
                            while (true) {
                                val s = server.accept()
                                acceptedCount++
                                launch {
                                    val st = s.acceptStream()
                                    val got =
                                        st.input.readExactly(1 shl 20)
                                    ; st.output.writeFully(got, 0, got.size)
                                    st.output.flushAndClose()
                                }
                            }
                        }
                    val data = ByteArray(1 shl 20) { (it * 13).toByte() }
                    // each echo is checked inside its coroutine: a hundred 1 MiB results kept until awaitAll would be 100 MiB of heap for nothing
                    val jobs =
                        clients.flatMap { ep ->
                            List(5) {
                                async {
                                    val c = ep.connect(server.localAddress, clientConfig)
                                    val st = c.openBidi()
                                    val writer =
                                        launch {
                                            st.output.writeFully(data, 0, data.size)
                                            st.output.flushAndClose()
                                        }
                                    val got = st.input.readExactly(data.size)
                                    // the echo's FIN too before the close: the bytes can all be here while the server's
                                    // flushAndClose has not run yet (its coroutine shares this thread with the other 99),
                                    // and a CONNECTION_CLOSE before it fails that write (run 43654092978, Windows)
                                    assertEquals(-1, st.input.readAvailable(ByteArray(1)), "the echo ends with its FIN")
                                    // the client's own FIN too: the echo can be back before this writer is back from writeFully,
                                    // and a close before its flushAndClose fails that write (RFC 9000 section 10.2)
                                    writer.join()
                                    c.close()
                                    assertContentEquals(data, got)
                                }
                            }
                        }
                    jobs.awaitAll()
                    val perLoop = group.statsForTest().map { it.connectionsCreated }
                    assertEquals(100L, perLoop.sum(), "every connection was created on some loop")
                    assertTrue(perLoop.count { it > 0 } >= 2, "connections spread over loops: $perLoop")
                    echo.cancel()
                }
            } finally {
                clients.forEach { it.close() }
                server.close()
            }
        }

    @Test fun forwardedDatagramReachesOwner() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket")
            val server = QuicEndpoint.bind(lo, serverConfig(2))
            val group = server as LoopGroup
            val client = QuicEndpoint.bind(lo, QuicEndpointConfig.Builder().apply { runtime { crypto = KslQuicCrypto } }.build())
            try {
                withTimeout(120.seconds) {
                    val accepted = async { server.accept() }
                    val c = client.connect(server.localAddress, clientConfig)
                    val s = accepted.await()
                    val owner = group.connectionsPerLoopForTest().indexOfFirst { it > 0 }
                    val other = 1 - owner
                    // every datagram of the owner's socket is handed to the other loop first, as a NAT rebind onto its socket would
                    group.misrouteForTest(from = owner, to = other)
                    val data = ByteArray(1 shl 20) { (it * 3).toByte() }
                    val echo =
                        launch {
                            val st = s.acceptStream()
                            val got = st.input.readExactly(data.size)
                            st.output.writeFully(got, 0, got.size)
                            st.output.flushAndClose()
                        }
                    val st = c.openBidi()
                    val writer =
                        launch {
                            st.output.writeFully(data, 0, data.size)
                            st.output.flushAndClose()
                        }
                    assertContentEquals(data, st.input.readExactly(data.size))
                    echo.join()
                    // the peer reads the last byte before this writer is back from writeFully: closing first fails its flushAndClose with the close (RFC 9000 section 10.2)
                    writer.join()
                    assertTrue(group.forwardedForTest(other) > 0, "the other loop forwarded to the owner")
                    assertEquals(1, group.connectionsPerLoopForTest()[owner], "the connection stayed with its owner")
                    assertEquals(
                        0L,
                        group.statsForTest().sumOf {
                            it.statelessResets
                        },
                        "no loop answered with a Stateless Reset",
                    ) // negative_resetNotFromOtherLoop at the runtime level
                    c.close()
                    s.close()
                }
            } finally {
                client.close()
                server.close()
            }
        }

    /** A caller's socket balances nothing: the loops share it in process, sending under a lock; a client endpoint cannot have loops. */
    @Test fun loopsAboveOneOnPortableIoShareTheSocket() =
        runBlocking {
            KslLoader.ensureLoaded()
            val cfg =
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                        runtime { crypto = KslQuicCrypto }
                        loops = 2
                        runtime { io = { DatagramIo.open(it, IoPreference.Portable) } }
                    }.build()
            val server = QuicEndpoint.bind(lo, cfg) as LoopGroup
            val client = QuicEndpoint.bind(lo, QuicEndpointConfig.Builder().apply { runtime { crypto = KslQuicCrypto } }.build())
            try {
                withTimeout(30.seconds) {
                    kotlin.test.assertNotNull(server.dispatcherForTest(), "dispatched in process")
                    val accepted = async { server.accept() }
                    client.connect(server.localAddress, clientConfig).close()
                    accepted.await()
                }
            } finally {
                client.close()
                server.close()
            }
            // loops > 1 needs a server
            assertFailsWith<IllegalArgumentException> { QuicEndpointConfig.Builder().apply { loops = 2 }.build() }
            Unit
        }

    @Test fun zeroRttTicketsServeEveryLoop() =
        runBlocking {
            assumeTrue(ready(), "needs the accelerated socket")
            // a 0-RTT client on two loops: connect picks loops round-robin, the ticket one loop received serves the other
            val server =
                QuicEndpoint.bind(
                    lo,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server = QuicServerConfig.Builder(CoreFixtures.server()).apply { acceptEarlyData = true }.build()
                            runtime { crypto = KslQuicCrypto }
                        }.build(),
                )
            val clients = QuicEndpoint.bind(lo, serverConfig(2)) as LoopGroup
            val early = QuicClientConfig.Builder(CoreFixtures.client()).apply { earlyData = EarlyDataState.Allowed }.build()
            try {
                withTimeout(30.seconds) {
                    val accepted = async { repeat(2) { server.accept() } }
                    val first = clients.connect(server.localAddress, early)
                    while (clients.loopForTest(0).sessions.size() + clients.loopForTest(1).sessions.size() == 0) kotlinx.coroutines.yield()
                    first.close()
                    val second = clients.connectEarly(server.localAddress, early)
                    second.awaitHandshake()
                    assertEquals(true, second.earlyDataAccepted, "the other loop found the ticket")
                    accepted.await()
                }
            } finally {
                clients.close()
                server.close()
            }
        }
}
