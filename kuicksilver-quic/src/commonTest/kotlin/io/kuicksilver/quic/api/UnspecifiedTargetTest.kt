// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.tls.KslQuicCrypto
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * The unspecified address names no host: RFC 1122 section 3.2.1.3 for `0.0.0.0` ("MUST NOT be sent, except as a source
 * address"), RFC 4291 section 2.5.2 for `::` ("must not be used as the destination address"). The system may deliver to this
 * host all the same, and then the server answers from another address than the one the client asked: a handshake timeout.
 */
@OptIn(ExperimentalKuicksilverApi::class)
class UnspecifiedTargetTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private suspend fun client(open: ((InetSocketAddress) -> DatagramIo)? = null) =
        QuicEndpoint.bind(
            InetSocketAddress(if (open == null) "127.0.0.1" else "10.0.0.1", if (open == null) 0 else 1111),
            QuicEndpointConfig
                .Builder()
                .apply {
                    runtime {
                        crypto = KslQuicCrypto
                        if (open != null) io = { at -> open(at) }
                    }
                }.build(),
        )

    private fun config() = QuicClientConfig.Builder(CoreFixtures.client()).build()

    /** At once, on the system's socket and on an application's own, and with a message that names the address and the reason. */
    @Test fun negative_connectingToTheUnspecifiedAddressFailsAtOnce() =
        runBlocking<Unit> {
            for (custom in listOf(false, true)) {
                val c = client(if (custom) { at -> MemoryNetwork().open(at) } else null)
                try {
                    for (host in listOf("0.0.0.0", "::", "0:0:0:0:0:0:0:0", "::ffff:0.0.0.0")) {
                        for (early in listOf(false, true)) {
                            val to = InetSocketAddress(host, 4433)
                            val e =
                                withTimeout(5.seconds) {
                                    assertFailsWith<QuicException.ConnectionLost.NoViablePath>(host) {
                                        if (early) c.connectEarly(to, config()) else c.connect(to, config())
                                    }
                                }
                            val said = assertIs<IOException>(e.cause).message.orEmpty()
                            // each platform writes the address in its own way
                            assertTrue("4433" in said && "unspecified address" in said && "127.0.0.1" in said, said)
                        }
                    }
                } finally {
                    c.close()
                }
                assertFailsWith<QuicException.EndpointClosing> { c.connect(InetSocketAddress("0.0.0.0", 9), config()) }
            }
        }

    /** The neighbours of the unspecified address are ordinary targets here. */
    @Test fun negative_otherTargetsAreTried() =
        runBlocking<Unit> {
            val c = client { at -> MemoryNetwork().open(at) }
            try {
                for (host in listOf("0.0.0.1", "1.0.0.0", "::1", "::2", "1::", "::ffff:0.0.0.1", "::1:0:0")) {
                    assertNull(withTimeoutOrNull(50.milliseconds) { c.connect(InetSocketAddress(host, 9), config()) }, host)
                }
            } finally {
                c.close()
            }
        }
}
