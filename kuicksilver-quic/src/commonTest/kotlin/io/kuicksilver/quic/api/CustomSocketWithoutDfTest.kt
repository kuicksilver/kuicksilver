// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class)

package io.kuicksilver.quic.api

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.toByteArray
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.IpFamily
import io.kuicksilver.quic.MemoryDatagramIo
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.PathId
import io.kuicksilver.quic.PathState
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.runtime.skipSlotsWithoutDf
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * An application's own socket says which address family it has no Don't Fragment for with the public
 * [DatagramIo.noDontFragmentFamily] alone; the endpoint then sends nothing there and takes no connection from there (RFC 9000
 * section 14: "UDP datagrams MUST NOT be fragmented at the IP layer").
 */
class CustomSocketWithoutDfTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** An application's socket: only the public interface, and it sends whatever it is given. */
    private class NoDf(
        inner: DatagramIo,
        override val noDontFragmentFamily: IpFamily?,
    ) : DatagramIo by inner

    private val v4Server = InetSocketAddress("10.0.0.2", 2222)
    private val v4Client = InetSocketAddress("10.0.0.1", 1111)

    private suspend fun endpoint(
        io: DatagramIo,
        loops: Int = 1,
        serves: Boolean = true,
    ): QuicEndpoint =
        QuicEndpoint.bind(
            io.localAddress,
            QuicEndpointConfig
                .Builder()
                .apply {
                    if (serves) this.server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                    this.loops = loops
                    runtime {
                        crypto = NullCryptoProvider
                        this.io = { io }
                    }
                }.build(),
        )

    private fun clientConfig(handshake: Int = 10) =
        QuicClientConfig
            .Builder(CoreFixtures.client())
            .apply { quic = quicConfig { handshakeTimeout = handshake.seconds } }
            .build()

    @Test fun negative_aServerTakesNoConnectionFromTheFamily() = serverDrops(loops = 1)

    @Test fun negative_aServerOfTwoLoopsTakesNoConnectionFromTheFamily() = serverDrops(loops = 2)

    private fun serverDrops(loops: Int) =
        runBlocking<Unit> {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val serverIo = net.open(v4Server)
                val server = endpoint(NoDf(serverIo, IpFamily.V4), loops)
                val client = endpoint(net.open(v4Client), serves = false)
                try {
                    assertEquals(IpFamily.V4, server.noDontFragmentFamily)
                    assertFails { client.connect(v4Server, clientConfig(handshake = 1)) }
                    assertEquals(0, server.stats.connectionsCreated)
                    assertTrue(server.stats.datagramsDroppedStateless > 0)
                    assertEquals(0, serverIo.sent, "no answer of any kind")
                } finally {
                    client.close()
                    server.close()
                }
            }
        }

    @Test fun negative_aClientSendsNothingToTheFamily() = clientRefuses(loops = 1)

    @Test fun negative_anEndpointOfTwoLoopsSendsNothingToTheFamily() = clientRefuses(loops = 2)

    private fun clientRefuses(loops: Int) =
        runBlocking<Unit> {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val server = endpoint(net.open(v4Server))
                val clientIo = net.open(v4Client)
                val client = endpoint(NoDf(clientIo, IpFamily.V4), loops, serves = loops > 1) // several loops need a server
                try {
                    val e = assertIs<QuicException.ConnectionLost>(assertFails { client.connect(v4Server, clientConfig()) })
                    var cause: Throwable? = e
                    while (cause != null && cause !is QuicException.DontFragmentUnavailable) cause = cause.cause
                    assertEquals(IpFamily.V4, cause?.family, "$e")
                    assertEquals(0, clientIo.sent, "not the Initial and not the close")
                    assertEquals(0, client.stats.datagramsSent)
                    assertTrue(client.stats.datagramsSkippedNoDf >= 1, "${client.stats}")
                } finally {
                    client.close()
                    server.close()
                }
            }
        }

    /** The other family of the same socket is served as by any socket. */
    @Test fun theOtherFamilyIsServed() =
        runBlocking<Unit> {
            withTimeout(30.seconds) {
                val net = MemoryNetwork()
                val server = endpoint(NoDf(net.open(InetSocketAddress("fd00::2", 2222)), IpFamily.V4))
                val client = endpoint(NoDf(net.open(InetSocketAddress("fd00::1", 1111)), IpFamily.V4), serves = false)
                try {
                    client.connect(InetSocketAddress("fd00::2", 2222), clientConfig()).close()
                    assertEquals(0, client.stats.datagramsSkippedNoDf)
                } finally {
                    client.close()
                    server.close()
                }
            }
        }

    /** A path on such a socket closes, and the connection goes on over its own. */
    @Test fun negative_aPathOnSuchASocketClosesAlone() =
        runBlocking<Unit> {
            withTimeout(30.seconds) {
                ApiPair.open().use { p ->
                    val (c, _) = p.connect()
                    awaitSpareConnectionId(c)
                    val other = p.net.open(InetSocketAddress("10.0.0.7", 7777))
                    val path = c.addPath(NoDf(other, IpFamily.V4))
                    runCatching { path.probe() }
                    path.state.first { it == PathState.Closed }
                    assertEquals(0, other.sent)
                    assertFalse(c.closed.isCompleted)
                }
            }
        }

    /** A batch for both families: the slots that stay keep their order, bytes and marks; an IPv4-mapped address is IPv4. */
    @Test fun onlyTheSlotsOfTheFamilyLeaveABatch() {
        val v6 = InetSocketAddress("fd00::9", 9)
        val local = InetSocketAddress("fd00::1", 1)
        val mapped = InetSocketAddress("::ffff:10.0.0.2", 2222)
        val net = MemoryNetwork()
        PacketBatch(5).use { batch ->
            fun fill() {
                batch.clear()
                listOf(v4Server, v6, mapped, v6, v4Server).forEachIndexed { i, to ->
                    batch.buffer(i).copyFrom(ByteArray(10 + i) { i.toByte() }, 0, 0, 10 + i)
                    batch.setLength(i, 10 + i)
                    batch.setAddress(i, to)
                    batch.setLocalAddress(i, if (i == 3) local else null)
                    batch.setEcn(i, if (i == 3) Ecn.Ect0 else Ecn.NotEct)
                    batch.setPath(i, PathId.Initial)
                }
            }
            val io: MemoryDatagramIo = net.open(local)
            fill()
            assertEquals(emptyList(), skipSlotsWithoutDf(NoDf(io, null), batch, ByteArray(1500)))
            assertEquals(5, batch.count, "DF for every family")
            assertEquals(listOf(v4Server, mapped, v4Server), skipSlotsWithoutDf(NoDf(io, IpFamily.V4), batch, ByteArray(1500)))
            assertEquals(2, batch.count)
            for ((slot, from) in listOf(0 to 1, 1 to 3)) {
                assertContentEquals(ByteArray(10 + from) { from.toByte() }, batch.buffer(slot).toByteArray(batch.length(slot)))
                assertEquals(v6, batch.address(slot))
                assertEquals(if (from == 3) local else null, batch.localAddress(slot))
                assertEquals(if (from == 3) Ecn.Ect0 else Ecn.NotEct, batch.ecn(slot))
            }
            fill()
            assertEquals(listOf(v6, v6), skipSlotsWithoutDf(NoDf(io, IpFamily.V6), batch, ByteArray(1500)))
            assertEquals(3, batch.count)
        }
    }
}
