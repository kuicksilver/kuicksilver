// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.QuicTokenStore
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.tls.EarlyDataState
import io.kuicksilver.tls.KslQuicCrypto
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * `Http3Endpoint.connect(remote, QuicClientConfig, settings)`: every per-client option of the QUIC layer reaches the
 * connection, the NEW_TOKEN store (RFC 9000 section 8.1.3) among them, which the (tls, quic) form cannot carry.
 */
@OptIn(ExperimentalKuicksilverApi::class)
class Http3EndpointClientConfigTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private class RecordingStore : QuicTokenStore {
        val tokens = ArrayDeque<ByteArray>()
        val stored = CompletableDeferred<Unit>()
        var taken = 0

        override suspend fun put(
            key: String,
            token: ByteArray,
        ) {
            tokens.addLast(token)
            stored.complete(Unit)
        }

        override suspend fun take(key: String): ByteArray? = tokens.removeLastOrNull()?.also { taken++ }
    }

    private suspend fun pair(block: suspend (server: Http3Endpoint, client: Http3Endpoint) -> Unit) {
        val net = MemoryNet()
        val serverIo = net.open(InetSocketAddress("10.0.0.2", 443))
        val clientIo = net.open(InetSocketAddress("10.0.0.1", 1111))
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default + CoroutineExceptionHandler { _, _ -> })
        val server =
            Http3Endpoint.bind(
                serverIo.localAddress,
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        this.server = QuicServerConfig.Builder(H3Fixtures.server()).build()
                        runtime { crypto = KslQuicCrypto }
                        runtime { io = { serverIo } }
                    }.build(),
            )
        val client =
            Http3Endpoint.bind(
                clientIo.localAddress,
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        runtime { crypto = KslQuicCrypto }
                        runtime { io = { clientIo } }
                    }.build(),
            )
        try {
            scope.launch { while (true) acceptUnlessCancelled { server.accept() } }
            block(server, client)
        } finally {
            scope.cancel()
            client.close()
            server.close()
        }
    }

    @Test fun tokenStoreOfTheClientConfigKeepsAndPresentsTheServersToken(): Unit =
        runBlocking {
            withTimeout(30.seconds) {
                pair { server, client ->
                    val store = RecordingStore()
                    val config = QuicClientConfig.Builder(H3Fixtures.client()).apply { tokenStore = store }.build()
                    val first = client.connect(server.localAddress, config)
                    store.stored.await()
                    first.close()
                    val second = client.connect(server.localAddress, config)
                    assertEquals(1, store.taken, "the second connection took the token the first one was given")
                    assertEquals(1L, server.stats.newTokensAccepted)
                    second.close()
                }
            }
        }

    /** The (tls, quic, settings) form is the QuicClientConfig form with no other option: the same rules apply to both. */
    @Test fun negative_clientConfigFormKeepsTheHttp3Rules(): Unit =
        runBlocking {
            pair { server, client ->
                val noH3 = QuicClientConfig.Builder(H3Fixtures.client(alpn = "h3-29")).build()
                assertFailsWith<IllegalArgumentException> { client.connect(server.localAddress, noH3) }
                val twoUni =
                    QuicClientConfig
                        .Builder(
                            H3Fixtures.client(),
                        ).apply { quic = quicConfig { expert { maxUniStreams = 2 } } }
                        .build()
                assertFailsWith<IllegalArgumentException> { client.connect(server.localAddress, twoUni) }
                val noEarly = QuicClientConfig.Builder(H3Fixtures.client()).build()
                val e = assertFailsWith<IllegalArgumentException> { client.connectEarly(server.localAddress, noEarly) }
                assertTrue("earlyData" in e.message.orEmpty(), e.message)
            }
        }

    /** connectEarly with a QuicClientConfig takes its earlyData mode from the configuration; with no ticket yet it is a full handshake. */
    @Test fun connectEarlyTakesTheClientConfigsEarlyDataMode(): Unit =
        runBlocking {
            withTimeout(30.seconds) {
                pair { server, client ->
                    val config = QuicClientConfig.Builder(H3Fixtures.client()).apply { earlyData = EarlyDataState.Allowed }.build()
                    val c = client.connectEarly(server.localAddress, config)
                    c.close()
                }
            }
        }
}
