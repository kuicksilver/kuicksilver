// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.http3Request
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicLbConfig
import io.kuicksilver.tls.KslCrypto
import io.kuicksilver.tls.KslQuicCrypto
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.seconds

/** `http3 { endpoint { loadBalancer } }` and `engine.updateLoadBalancer` (QUIC-LB, draft-ietf-quic-load-balancers-21) reach the HTTP/3 listeners. */
@OptIn(ExperimentalKuicksilverApi::class)
class ServerQuicLoadBalancerTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val sid = byteArrayOf(0x31, 0x44, 0x1a)

    /** The server's connection ID the client's packets carry. */
    private fun Http3Connection.serverConnectionId(): ByteArray =
        quic.info
            ?.paths
            ?.firstOrNull { it.active }
            ?.remoteConnectionId
            .orEmpty()
            .hexToByteArray()

    /**
     * Sends requests until the client's packets carry a connection ID of [config] (its codepoint is in the three high bits of
     * the first octet, draft section 3), then reads the server ID in it: with a server ID and a nonce of 16 bytes together,
     * they are one AES block under the configuration's key (section 5.4). Every request is a round trip, in which the
     * server's NEW_CONNECTION_ID and the client's switch to it get their turn.
     */
    private suspend fun Http3Connection.requestUntilIdsOf(config: QuicLbConfig) {
        withTimeout(10.seconds) {
            do {
                assertEquals(200, request(http3Request("GET", "server.test", "/")).status, "under $config")
                val id = serverConnectionId()
            } while (id.isEmpty() || (id[0].toInt() and 0xff) shr 5 != config.configId)
        }
        val id = serverConnectionId()
        assertEquals(config.connectionIdLength, id.size, "under $config")
        val block = ByteArray(16)
        checkNotNull(config.key).decrypt(id, 1, block, 0)
        assertContentEquals(sid, block.copyOf(sid.size), "the server ID under $config")
    }

    /** The connection IDs a client holds carry the endpoint's configuration, then the one of an update, on the same connection. */
    @Test fun requestsServedAcrossAConfigurationChange() =
        h3ServerTest {
            val first = KslQuicCrypto.newLoadBalancerKey(KslCrypto.randomBytes(16))
            val second = KslQuicCrypto.newLoadBalancerKey(KslCrypto.randomBytes(16))
            val before = QuicLbConfig(1, sid, 16 - sid.size, first, MemoryNonceReservation())
            val after = QuicLbConfig(2, sid, 16 - sid.size, second, MemoryNonceReservation())
            val (server, port) =
                tlsServer(configure = { http3 { endpoint { loadBalancer = before } } }) {
                    routing { get("/") { call.respondText("ok") } }
                }
            val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
            try {
                val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                c.requestUntilIdsOf(before)
                server.engine.updateLoadBalancer(after)
                c.requestUntilIdsOf(after)
                c.close()
            } finally {
                ep.close()
                server.stop(100, 500)
                first.close()
                second.close()
            }
        }

    @Test fun negative_updateWithoutQuicLoadBalancer() =
        h3ServerTest {
            val (server, _) = tlsServer { routing { get("/") { call.respondText("ok") } } }
            try {
                assertFailsWith<IllegalStateException> { server.engine.updateLoadBalancer(null) }
            } finally {
                server.stop(100, 500)
            }
        }
}
