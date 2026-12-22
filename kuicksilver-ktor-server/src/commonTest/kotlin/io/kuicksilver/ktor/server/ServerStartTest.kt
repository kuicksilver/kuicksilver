// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.ktor.network.bindTcp
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.ClientAuth
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertTrue

/** What a start owns: each connector's own TLS on both its ports. */
class ServerStartTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun KuicksilverApplicationEngine.Configuration.connector(auth: ClientAuth) =
        tlsConnector {
            host = "127.0.0.1"
            port = 0
            tls {
                identity = ServerFixtures.identity()
                clientAuth = auth
                if (auth != ClientAuth.None) clientTrust = TrustConfig.AnchoredCa(listOf(ServerFixtures.testCa))
            }
        }

    private fun causes(e: Throwable) = generateSequence(e) { it.cause }.toList()

    /** Client certificates asked for on one port only: the HTTP/3 side of each port has its own connector's policy. */
    @Test fun everyConnectorsHttp3PortHasItsOwnTls() =
        h3ServerTest {
            val policies = MutableStateFlow(emptyMap<Int, ClientAuth>())
            val order = listOf(ClientAuth.None, ClientAuth.Required, ClientAuth.Optional)
            val server =
                kuicksilverServer(null, configure = {
                    order.forEach { connector(it) }
                    http3Bind = { a, c, s ->
                        Http3Endpoint.bind(a, c, s).also { e ->
                            policies.update { it + (e.localAddress.port to c.server!!.tls.clientAuth) }
                        }
                    }
                }) {}
            server.startSuspend(false)
            try {
                assertEquals(order, server.engine.resolvedConnectors().map { policies.value[it.port] })
            } finally {
                server.stopSuspend(0, 5_000)
            }
        }

    /**
     * A TLS configuration the QUIC side refuses (here 0-RTT next to client certificates) fails the start before the
     * connector binds anything: the reason is the configuration, although the TCP port is taken too.
     */
    @Test fun negative_aTlsConfigurationQuicRefusesFailsTheStartBeforeItsPortIsBound() =
        h3ServerTest {
            val selector = SelectorManager(Dispatchers.IO)
            val held = bindTcp(selector, "127.0.0.1", 0)
            try {
                val server =
                    kuicksilverServer(CapturedLog(), configure = {
                        tlsConnector {
                            host = "127.0.0.1"
                            port = (held.localAddress as InetSocketAddress).port
                            tls {
                                identity = ServerFixtures.identity()
                                clientAuth = ClientAuth.Required
                                clientTrust = TrustConfig.AnchoredCa(listOf(ServerFixtures.testCa))
                            }
                        }
                        http3 { earlyData { enabled = true } }
                    }) {}
                val e = assertFails { server.startSuspend(false) }
                assertTrue(causes(e).any { it is IllegalArgumentException && "acceptEarlyData" in it.message.orEmpty() }, "$e")
            } finally {
                held.close()
                selector.close()
            }
        }
}
