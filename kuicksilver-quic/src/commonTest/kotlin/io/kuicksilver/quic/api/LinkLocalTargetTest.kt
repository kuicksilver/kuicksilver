// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.KslDatagramIo
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.NonSuspendingSend
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicServerConfig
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

/** An IPv6 link-local peer needs a zone, and the accelerated socket's addresses have none: said at once, not by a handshake timeout. */
@OptIn(ExperimentalKuicksilverApi::class)
class LinkLocalTargetTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val linkLocal = listOf("fe80::1", "fe80::1234:5678:9abc:def0", "febf::1")

    private suspend fun client(
        loops: Int = 1,
        open: ((InetSocketAddress) -> DatagramIo)? = null,
    ) = QuicEndpoint.bind(
        InetSocketAddress(if (open == null) "127.0.0.1" else "10.0.0.1", if (open == null) 0 else 1111),
        QuicEndpointConfig
            .Builder()
            .apply {
                if (loops > 1) {
                    server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                    this.loops = loops
                }
                runtime { crypto = KslQuicCrypto }
                if (open != null) runtime { io = { at -> open(at) } }
            }.build(),
    )

    private fun config() = QuicClientConfig.Builder(CoreFixtures.client()).build()

    @Test fun aLinkLocalTargetFailsAtOnceOnTheAcceleratedSocket() =
        runBlocking<Unit> {
            (KslDatagramIo.open(InetSocketAddress("127.0.0.1", 0)) ?: return@runBlocking).close()
            for (loops in 1..2) {
                val c = client(loops)
                try {
                    for (host in linkLocal) {
                        for (early in listOf(false, true)) {
                            val e =
                                withTimeout(5.seconds) {
                                    assertFailsWith<QuicException.ConnectionLost.NoViablePath> {
                                        val to = InetSocketAddress(host, 9)
                                        if (early) c.connectEarly(to, config()) else c.connect(to, config())
                                    }
                                }
                            assertIs<IOException>(e.cause)
                            assertTrue("link-local" in e.message.orEmpty() && "zone" in e.message.orEmpty(), e.message)
                        }
                    }
                } finally {
                    c.close()
                }
                assertFailsWith<QuicException.EndpointClosing> { c.connect(InetSocketAddress("fe80::1", 9), config()) }
            }
        }

    /** The accelerated socket's shape over the in-memory network, so that no datagram leaves the process. */
    private class NonSuspending(
        inner: DatagramIo,
    ) : DatagramIo by inner,
        NonSuspendingSend {
        override fun takeEmsgsize(): Int = 0

        override fun takeRefused(): Int = 0

        override fun refusalToLog(): Int = 0
    }

    @Test fun negative_otherTargetsAreTried() =
        runBlocking<Unit> {
            val c = client { at -> NonSuspending(MemoryNetwork().open(at)) }
            try {
                for (host in listOf("169.254.1.1", "::ffff:169.254.1.1", "fec0::1", "fd00::1", "fe7f::1")) {
                    assertNull(withTimeoutOrNull(100.milliseconds) { c.connect(InetSocketAddress(host, 9), config()) }, host)
                }
            } finally {
                c.close()
            }
        }

    /** A socket that is not the accelerated one may know the zone: it is not refused here. */
    @Test fun negative_aSocketOfTheApplicationMayReachALinkLocalPeer() =
        runBlocking<Unit> {
            val c = client { at -> MemoryNetwork().open(at) }
            try {
                assertNull(withTimeoutOrNull(100.milliseconds) { c.connect(InetSocketAddress("fe80::1", 9), config()) })
            } finally {
                c.close()
            }
        }
}
