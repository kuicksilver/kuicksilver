// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.api.readExactly
import io.kuicksilver.quic.runtime.portableServerSupported
import io.kuicksilver.tls.KslQuicCrypto
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertNotSame
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * An endpoint receives while the application blocks every thread of `Dispatchers.IO` ([UdpThreads]): handshakes complete,
 * packets are acknowledged, and no connection is declared idle whose peer's packets wait in the kernel (RFC 9000 section
 * 10.1). The time limits bound a hang; none is an expected duration.
 */
class UdpThreadsTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val loopback = InetSocketAddress("127.0.0.1", 0)

    /** Both endpoints on sockets of the platform; the server with [loops] loops. */
    private suspend fun withEndpoints(
        loops: Int,
        prefer: IoPreference? = null,
        block: suspend (server: QuicEndpoint, client: QuicEndpoint) -> Unit,
    ) {
        val quic = quicConfig { maxIdleTimeout = IDLE }

        fun QuicEndpointConfig.Builder.common() {
            runtime {
                crypto = KslQuicCrypto
                if (prefer != null) io = { DatagramIo.open(it, prefer) }
            }
        }
        val server =
            QuicEndpoint.bind(
                loopback,
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        common()
                        this.server = QuicServerConfig.Builder(CoreFixtures.server()).apply { this.quic = quic }.build()
                        this.loops = loops
                    }.build(),
            )
        try {
            val client = QuicEndpoint.bind(loopback, QuicEndpointConfig.Builder().apply { common() }.build())
            try {
                block(server, client)
            } finally {
                client.close()
            }
        } finally {
            server.close()
        }
    }

    private suspend fun connect(
        server: QuicEndpoint,
        client: QuicEndpoint,
    ): Pair<QuicConnection, QuicConnection> =
        coroutineScope {
            val accepted = async { server.accept() }
            val config = QuicClientConfig.Builder(CoreFixtures.client()).apply { quic = quicConfig { maxIdleTimeout = IDLE } }.build()
            client.connect(server.localAddress, config) to accepted.await()
        }

    private suspend fun echo(
        c: QuicConnection,
        s: QuicConnection,
    ) = coroutineScope {
        val data = ByteArray(100_000) { it.toByte() }
        launch {
            val st = s.acceptStream()
            val got = st.input.readExactly(data.size)
            st.output.writeFully(got)
            st.output.flushAndClose()
        }
        val st = c.openBidi()
        launch {
            st.output.writeFully(data)
            st.output.flushAndClose()
        }
        assertContentEquals(data, st.input.readExactly(data.size))
    }

    private fun servesWhileBlocked(
        loops: Int,
        prefer: IoPreference? = null,
    ): Unit =
        runBlocking {
            withTimeout(60.seconds) {
                withEndpoints(loops, prefer) { server, client ->
                    val (before, beforeServed) = connect(server, client)
                    withIoThreadsBlocked {
                        // a connection from before: the server receives its PING, and it the acknowledgement
                        assertTrue(withTimeout(20.seconds) { before.ping() }, "a PING was not acknowledged")
                        assertTrue(before.closed.isActive, "closed: ${if (before.closed.isCompleted) before.closed.await() else null}")
                        assertTrue(beforeServed.closed.isActive, "the server closed a connection whose client pinged")
                        // and a new one is made
                        val (c, s) = withTimeout(20.seconds) { connect(server, client) }
                        withTimeout(20.seconds) { echo(c, s) }
                    }
                    withTimeout(20.seconds) { echo(before, beforeServed) }
                }
            }
        }

    @Test fun anEndpointReceivesWhileTheIoThreadsAreBlocked() = servesWhileBlocked(loops = 1)

    /** One shared socket and its dispatcher where the kernel does not balance (Apple, Windows), a socket per loop elsewhere. */
    @Test fun aGroupOfLoopsReceivesWhileTheIoThreadsAreBlocked() = servesWhileBlocked(loops = 2)

    /** The portable socket, where it carries QUIC (the JVM and Android). */
    @Test fun aPortableSocketReceivesWhileTheIoThreadsAreBlocked() {
        if (portableServerSupported) servesWhileBlocked(loops = 1, prefer = IoPreference.Portable)
    }

    /** The portable socket shared by a group: its dispatcher receives through the socket's own suspending receive. */
    @Test fun aGroupOnAPortableSocketReceivesWhileTheIoThreadsAreBlocked() {
        if (portableServerSupported) servesWhileBlocked(loops = 2, prefer = IoPreference.Portable)
    }

    /**
     * A socket no endpoint reads (a CONNECT-UDP tunnel's) takes a thread of the shared ones, whatever their number; the one
     * an endpoint reads has its own, not shared with another endpoint's.
     */
    @Test fun onlyAnEndpointsSocketHasAThreadOfItsOwn(): Unit =
        runBlocking {
            val sockets = List(3) { DatagramIo.open(loopback) as BlockingReceive }
            try {
                for (s in sockets) assertSame(UdpThreads.shared, s.receiveThreads)
                sockets[0].receiveOnOwnThread()
                sockets[1].receiveOnOwnThread()
                val own = sockets[0].receiveThreads
                assertNotSame(UdpThreads.shared, own)
                assertNotSame(own, sockets[1].receiveThreads)
                assertSame(UdpThreads.shared, sockets[2].receiveThreads)
                sockets[0].receiveOnOwnThread()
                assertSame(own, sockets[0].receiveThreads, "taken once")
            } finally {
                for (s in sockets) s.close()
            }
        }

    private companion object {
        /** Short: a PING that nobody receives fails with the connection. */
        val IDLE = 5.seconds
    }
}
