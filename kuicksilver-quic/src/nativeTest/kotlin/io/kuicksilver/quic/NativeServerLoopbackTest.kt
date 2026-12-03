// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.api.readExactly
import io.kuicksilver.tls.KslQuicCrypto
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.seconds

/** A QUIC server on Kotlin/Native over the accelerated transport (Linux, Apple, Windows: every Native target; NativeServerGuardTest asserts it exists). */
class NativeServerLoopbackTest {
    @Test fun nativeServerServes10MiB() =
        runBlocking {
            val lo = InetSocketAddress("127.0.0.1", 0)
            val server =
                QuicEndpoint.bind(
                    lo,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server =
                                QuicServerConfig.Builder(CoreFixtures.server()).build()
                            ; runtime { crypto = KslQuicCrypto }
                        }.build(),
                )
            val client = QuicEndpoint.bind(lo, QuicEndpointConfig.Builder().apply { runtime { crypto = KslQuicCrypto } }.build())
            try {
                withTimeout(120.seconds) {
                    val accepted = async { server.accept() }
                    val c = client.connect(server.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build())
                    val s = accepted.await()
                    val data = ByteArray(10 shl 20) { (it * 5).toByte() }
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
                    assertEquals(EcnState.Capable, s.stats.ecnState)
                    c.close()
                    s.close()
                }
            } finally {
                client.close()
                server.close()
            }
        }
}
