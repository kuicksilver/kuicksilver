// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.tls.KslQuicCrypto
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.concurrent.Volatile
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.seconds

/** The local address a server's connection shows for its paths ([io.kuicksilver.quic.PathInfo.localAddress] and its siblings). */
@OptIn(ExperimentalKuicksilverApi::class)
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
                val c = client.connect(serverAt, QuicClientConfig.Builder(CoreFixtures.client()).build())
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
}
