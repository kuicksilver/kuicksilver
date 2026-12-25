// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.runtime.ConnectionRuntime
import io.kuicksilver.tls.KslQuicCrypto
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * Datagrams the system refuses to send: the socket answers for them as sent (ADR-0006, slot loss), so only the count and one log
 * line tell them from loss. The refused destination is the IPv6 loopback on a socket bound to the IPv4 one, a family it cannot reach; a
 * source address that left the host is `udp_refused_counts_a_foreign_source` in test_udp.c (XNU lets some of those out).
 */
@OptIn(ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class)
class RefusedDatagramTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val lo = InetSocketAddress("127.0.0.1", 0)
    private val refusedByEverySystem = InetSocketAddress("::1", 9)

    @Test fun refusedDatagramsAreTakenOnceAndTheErrnoIsHandedOutOncePerSocket() =
        runBlocking<Unit> {
            val w = KslDatagramIo.open(lo) ?: return@runBlocking // no accelerated socket on this host
            val out = PacketBatch(4)
            val view = w.sender()

            fun fill(to: InetSocketAddress) {
                for (i in 0 until 4) {
                    out.buffer(i).copyFrom(ByteArray(70 + i), 0, 0, 70 + i)
                    out.setLength(i, 70 + i)
                    out.setAddress(i, to)
                }
            }
            try {
                fill(refusedByEverySystem)
                assertEquals(4, w.trySend(out), "answered for: slot loss is no socket error")
                assertEquals(4, w.takeRefused())
                assertEquals(0, w.takeRefused(), "taken once")
                assertEquals(0, w.takeEmsgsize(), "none of them was too large")
                assertTrue(w.refusalToLog() != 0, "the errno, the first time")
                assertEquals(0, w.refusalToLog(), "once")
                assertEquals(4, view.trySend(out))
                assertEquals(4, view.takeRefused(), "another loop's view counts its own")
                assertEquals(0, view.refusalToLog(), "one line per socket, not per view")
                assertEquals(0, w.takeRefused(), "a view's refusals are not this one's")
                fill(InetSocketAddress("127.0.0.1", w.localAddress.port))
                assertEquals(4, w.trySend(out))
                assertEquals(0, w.takeRefused(), "a sent batch has none")
            } finally {
                out.close()
                view.close()
                w.close()
            }
        }

    @Test fun theStatsShowRefusedDatagramsAndTheLogNamesThemOnce() = refusals(loops = 1)

    @Test fun theStatsShowRefusedDatagramsOfAGroupAndTheLogNamesThemOnce() = refusals(loops = 2)

    private fun refusals(loops: Int) =
        runBlocking<Unit> {
            val log = CapturingLogger()
            (KslDatagramIo.open(lo) ?: return@runBlocking).close() // the portable socket reports no refusals
            val server =
                QuicEndpoint.bind(
                    lo,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                            this.loops = loops
                            observability { logger = log }
                            runtime { crypto = KslQuicCrypto }
                        }.build(),
                )
            val client = QuicEndpoint.bind(lo, QuicEndpointConfig.Builder().apply { runtime { crypto = KslQuicCrypto } }.build())
            try {
                withTimeout(30.seconds) {
                    repeat(2) {
                        val accepted = async { server.accept() }
                        client.connect(
                            InetSocketAddress("127.0.0.1", server.localAddress.port),
                            QuicClientConfig.Builder(CoreFixtures.client()).build(),
                        )
                        val s = accepted.await() as ConnectionRuntime
                        val st = s.openUni()
                        while (s.stats.datagramsDroppedSocket == 0L) {
                            // again each time: a packet of the client from its own address moves the connection back to it
                            withContext(s.loopDispatcherForTest) { s.core.paths.active.remote = refusedByEverySystem }
                            st.output.writeFully(byteArrayOf(1), 0, 1)
                            st.output.flush()
                            yield()
                        }
                        assertTrue(!s.closed.isCompleted, "slot loss: neither the connection nor the endpoint fails")
                    }
                    assertTrue(server.stats.datagramsDroppedSocket > 0, "and the endpoint's")
                    assertEquals(0, server.stats.sendFailures, "no send threw")
                    val said = log.lines.map { it.message }.filter { "refused to send" in it }
                    assertEquals(1, said.size, "$said")
                    assertTrue("errno" in said[0] && "datagramsDroppedSocket" in said[0], said[0])
                }
            } finally {
                client.close()
                server.close()
            }
        }
}
