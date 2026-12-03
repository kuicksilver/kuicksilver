// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.quic

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.api.readExactly
import io.kuicksilver.tls.KslQuicCrypto
import io.kuicksilver.tls.KslUdpSocket
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Test
import org.junit.runner.RunWith
import kotlin.test.assertContentEquals
import kotlin.time.Duration.Companion.seconds

/** A QUIC server on the device serves a loopback client (Android hosts servers too); the chosen transport (accelerated or NIO) is logged, both are accepted. */
@RunWith(AndroidJUnit4::class)
class AndroidServerTest {
    @Test fun serverOnDeviceServesLoopbackClient() =
        runBlocking {
            KslLoader.ensureLoaded()
            Log.i("kuicksilver", "accelerated UDP supported: ${KslUdpSocket.supported}")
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
                withTimeout(60.seconds) {
                    val accepted = async { server.accept() }
                    val c = client.connect(server.localAddress, QuicClientConfig.Builder(CoreFixtures.client()).build())
                    val s = accepted.await()
                    val data = ByteArray(1 shl 20) { (it * 11).toByte() }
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
                    Log.i("kuicksilver", "server done: ecn=${s.stats.ecnState}, mtu=${s.stats.pathMtu}")
                    c.close()
                    s.close()
                }
            } finally {
                client.close()
                server.close()
            }
        }
}
