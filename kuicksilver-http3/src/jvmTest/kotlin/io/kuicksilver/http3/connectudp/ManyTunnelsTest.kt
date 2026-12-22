// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class)

package io.kuicksilver.http3.connectudp

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.UdpProxy
import io.kuicksilver.http3.UdpProxyConfig
import io.kuicksilver.http3.UdpTargetFilter
import io.kuicksilver.http3.connectUdp
import io.kuicksilver.http3.runtime.h3Test
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.toByteArray
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.IoPreference
import io.kuicksilver.quic.PacketBatch
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.seconds

/**
 * A proxy on `Dispatchers.IO` (where the Ktor engine runs a call) with more open tunnels over real UDP sockets than that
 * dispatcher has threads: the quiet tunnels hold none of them, so other blocking work and every tunnel go on.
 */
class ManyTunnelsTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun quietTunnelsHoldNoBlockingThreads() = quietTunnels(IoPreference.Accelerated)

    @Test fun quietTunnelsOnPortableSocketsHoldNoBlockingThreads() = quietTunnels(IoPreference.Portable)

    private fun quietTunnels(prefer: IoPreference) =
        h3Test {
            val loopback = InetSocketAddress("127.0.0.1", 0)
            val pair = H3Pair.open(serverSettings = proxySettings)
            val proxy =
                UdpProxy(
                    UdpProxyConfig(
                        targetFilter = UdpTargetFilter.addresses("127.0.0.1"),
                        refuseOwnAddresses = false, // proxy and target share this host's loopback by construction
                        maxTunnelsPerClient = 1000,
                        packetTooBig = false, // no real ICMP on this host's loopback
                        socketFactory = { DatagramIo.open(loopback, prefer) },
                    ),
                )
            // the echo and the accept loop end with the socket and the connection the test closes under them
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default + CoroutineExceptionHandler { _, _ -> })
            val echo = DatagramIo.open(loopback)
            try {
                scope.launch {
                    while (true) {
                        val r = pair.server.acceptRequest()
                        launch(Dispatchers.IO) { proxy.serve(r) }
                    }
                }
                scope.launch {
                    PacketBatch(4, 1500).use { b ->
                        while (true) {
                            b.count = 0
                            echo.receive(b)
                            echo.send(b) // each back to its sender
                        }
                    }
                }
                val threads = maxOf(64, Runtime.getRuntime().availableProcessors()) // Dispatchers.IO's default
                val tunnels =
                    List(threads + 8) { i ->
                        withTimeout(20.seconds) {
                            pair.client.connectUdp(template, "127.0.0.1", echo.localAddress.port).also { t ->
                                t.send("first $i".encodeToByteArray())
                                assertContentEquals("first $i".encodeToByteArray(), t.payloads.first())
                            }
                        }
                    }
                assertEquals(tunnels.size, proxy.activeTunnels.value)
                withTimeout(20.seconds) { withContext(Dispatchers.IO) { } }
                for ((i, t) in tunnels.withIndex().reversed()) {
                    withTimeout(20.seconds) {
                        t.send("second $i".encodeToByteArray())
                        assertContentEquals("second $i".encodeToByteArray(), t.payloads.first())
                    }
                }
                tunnels.forEach { it.close() }
                withTimeout(20.seconds) { proxy.activeTunnels.first { it == 0 } }
            } finally {
                scope.cancel()
                echo.close()
                pair.close()
            }
        }
}
