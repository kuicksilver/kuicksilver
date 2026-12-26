// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.PreferredAddress
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.activePath
import io.kuicksilver.quic.ownAddresses
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.tls.KslQuicCrypto
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.concurrent.Volatile
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** The local address a server's connection shows for its paths ([io.kuicksilver.quic.PathInfo.localAddress] and its siblings). */
@OptIn(ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class)
class LocalAddressTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val clientAt = InetSocketAddress("10.0.0.1", 1111)
    private val serverAt = InetSocketAddress("10.0.0.2", 2222)

    /** A socket that says which address a datagram reached, once [reached] is set, as the accelerated one on a wildcard bind does. */
    private class Reporting(
        private val inner: DatagramIo,
    ) : DatagramIo by inner {
        @Volatile var reached: InetSocketAddress? = null

        override suspend fun receive(into: PacketBatch): Int {
            val from = into.count
            val n = inner.receive(into)
            for (i in from until into.count) into.setLocalAddress(i, reached)
            return n
        }
    }

    private fun connected(
        serverIo: (MemoryNetwork, InetSocketAddress) -> DatagramIo,
        configure: QuicServerConfig.Builder.() -> Unit = {},
        loops: Int = 1,
        follows: Boolean = true,
        block: suspend (server: QuicEndpoint, atServer: QuicConnection, atClient: QuicConnection) -> Unit,
    ) = runBlocking<Unit> {
        val net = MemoryNetwork()
        val server =
            QuicEndpoint.bind(
                serverAt,
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        this.server = QuicServerConfig.Builder(CoreFixtures.server()).apply(configure).build()
                        this.loops = loops
                        runtime { crypto = KslQuicCrypto }
                        runtime { io = { at -> serverIo(net, at) } }
                    }.build(),
            )
        val client =
            QuicEndpoint.bind(
                clientAt,
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        runtime { crypto = KslQuicCrypto }
                        runtime { io = { at -> net.open(at) } }
                    }.build(),
            )
        try {
            withTimeout(30.seconds) {
                val accepted = async { server.accept() }
                val transport = quicConfig { migration { followPreferredAddress = follows } }
                val c =
                    client.connect(
                        serverAt,
                        QuicClientConfig.Builder(CoreFixtures.client()).apply { quic = transport }.build(),
                    )
                block(server, accepted.await(), c)
            }
        } finally {
            client.close()
            server.close()
        }
    }

    private fun shown(c: QuicConnection): InetSocketAddress =
        checkNotNull(c.info)
            .paths
            .single { it.active }
            .localAddress

    /** A path that learns its local address after it was made shows it: nothing else about the path changes with it. */
    @Test fun anAddressLearnedLaterShowsInThePathList() {
        val vip = InetSocketAddress("192.0.2.10", 2222)
        lateinit var io: Reporting
        connected({ net, at -> Reporting(net.open(at)).also { io = it } }) { _, s, c ->
            assertEquals(
                serverAt,
                shown(s),
            )
            io.reached = vip
            val out = c.openUni().output
            while (shown(s) != vip) {
                out.writeFully(byteArrayOf(1), 0, 1)
                out.flush()
                yield()
            }
        }
    }

    /**
     * RFC 9000 section 9.6: once the client moved to the preferred address the active path is on that one, with a socket that tells
     * destinations and with one that does not, and a proxy that refuses this host's own addresses (RFC 9298 section 7) sees both.
     */
    @Test fun aPathOnThePreferredAddressShowsThatAddress() = movesToThePreferredAddress(null)

    @Test fun aPathOnThePreferredAddressDoesNotInheritTheReportedAddress() =
        movesToThePreferredAddress(
            InetSocketAddress("192.0.2.10", 2222),
        )

    private fun movesToThePreferredAddress(vip: InetSocketAddress?) {
        val preferred = InetSocketAddress("10.0.0.3", 4433)
        connected(
            { net, at -> if (at == preferred) net.open(at) else Reporting(net.open(at)).also { it.reached = vip } },
            { preferredAddress = PreferredAddress(preferred, null) },
        ) { _, s, _ ->
            while (shown(s) != preferred) yield()
            while (s.activePath?.localAddress != preferred) yield()
            assertEquals(preferred, s.ownAddresses.first(), "the active path's first")
            assertTrue(serverAt in s.ownAddresses, "the endpoint is still bound to its own address: ${s.ownAddresses}")
            if (vip != null) assertTrue(vip in s.ownAddresses, "nor did it lose the one the connection was opened on")
            assertEquals(s.ownAddresses.toSet().size, s.ownAddresses.size)
        }
    }

    /**
     * The preferred addresses are this host's from the start: a client may stay where it is, and moves to one of the two families at
     * most. A group's loops, each with a view of the preferred sockets, name them too.
     */
    @Test fun ownAddressesNameBothPreferredAddressesWhereverTheClientIs() {
        val v4 = InetSocketAddress("10.0.0.3", 4433)
        val v6 = InetSocketAddress("2001:db8::3", 4433)
        for (moves in listOf(false, true)) {
            for (loops in 1..2) {
                connected(
                    { net, at -> net.open(at) },
                    { preferredAddress = PreferredAddress(v4, v6) },
                    loops,
                    moves,
                ) { _, s, _ ->
                    if (moves) while (shown(s) != v4) yield()
                    assertEquals(setOf(serverAt, v4, v6), s.ownAddresses.toSet(), "moves: $moves, loops: $loops")
                    assertEquals(if (moves) v4 else serverAt, s.ownAddresses.first(), "the current path's first")
                }
            }
        }
    }

    /** One address, named by the path, its list entry and the endpoint alike, is there once. */
    @Test fun ownAddressesNameTheEndpointsAddressOnce() =
        connected({ net, at -> net.open(at) }) { _, s, _ -> assertEquals(listOf(serverAt), s.ownAddresses) }
}
