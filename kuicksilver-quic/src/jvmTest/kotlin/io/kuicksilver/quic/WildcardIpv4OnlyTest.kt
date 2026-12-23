// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.KslUdpSocket
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.net.DatagramSocket
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * [QuicEndpointConfig.wildcardIpv4Only]: a server connector's `0.0.0.0` is every IPv4 address and no IPv6 one, on the
 * accelerated and the portable socket, with one loop or several; without it the address stays the dual-stack socket a client
 * needs. Whether the socket holds the IPv6 side of its port is told by binding `[::1]` there, which a dual-stack one refuses.
 */
class WildcardIpv4OnlyTest {
    @BeforeTest fun load() {
        KslLoader.ensureLoaded()
        assumeTrue(ipv6Loopback(), "needs an IPv6 loopback")
    }

    @AfterTest fun reset() {
        NioDatagramIo.dfForTest = null
        datagramIoSplitForTest = false
    }

    private fun ipv6Loopback() = runCatching { DatagramSocket(java.net.InetSocketAddress("::1", 0)).close() }.isSuccess

    private fun ipv6SideFree(port: Int): Boolean =
        try {
            DatagramSocket(java.net.InetSocketAddress("::1", port)).close()
            true
        } catch (_: java.net.BindException) {
            false
        }

    /** [open] on 0.0.0.0 at a port that was free on 127.0.0.1 and ::1 (KslDatagramIoTest.onUnshadowedWildcard says why). */
    private suspend fun <T> onFreePort(open: suspend (InetSocketAddress) -> T): T {
        var last: java.io.IOException? = null
        repeat(16) {
            val port = DatagramSocket(java.net.InetSocketAddress("127.0.0.1", 0)).use { it.localPort }
            if (!ipv6SideFree(port)) return@repeat
            try {
                return open(InetSocketAddress("0.0.0.0", port))
            } catch (e: java.io.IOException) {
                last = e
            }
        }
        throw AssertionError("no port free on 127.0.0.1 and ::1 after 16 tries", last)
    }

    /** Sends one datagram from ::1 and then one from 127.0.0.1 to [io]'s port; the family of the first that arrives. */
    private suspend fun firstFamily(io: DatagramIo): Int {
        val port = io.localAddress.port
        val inb = PacketBatch(4)
        try {
            for (from in listOf("::1", "127.0.0.1")) {
                DatagramSocket(java.net.InetSocketAddress(from, 0)).use { s ->
                    // to a port nobody holds on ::1 the send itself may report the refusal: it is no part of the question
                    runCatching {
                        s.send(java.net.DatagramPacket(ByteArray(50), 50, java.net.InetSocketAddress(from, port)))
                    }.onFailure { assertEquals("::1", from) }
                }
            }
            withTimeout(5.seconds) { while (inb.count == 0) io.receive(inb) }
            return checkNotNull(inb.address(0)!!.ipBytesNoDns()).size
        } finally {
            inb.close()
        }
    }

    private suspend fun assertIpv4Only(io: DatagramIo) {
        assertTrue(ipv6SideFree(io.localAddress.port), "the port's IPv6 side is free")
        assertEquals(4, firstFamily(io), "IPv4 alone arrives")
        assertContentEquals(ByteArray(4), io.localAddress.ipBytesNoDns(), "the address asked for is the one reported")
        assertNull(io.noDontFragmentFamily, "IPv6 is left out by the bind, not for want of DF")
        assertTrue(io.capabilities.value.df || io is NioDatagramIo)
    }

    private suspend fun open(
        prefer: IoPreference,
        wildcardIpv4Only: Boolean,
    ) = onFreePort { openDatagramIo(it, prefer, KuicksilverLogger.None, wildcardIpv4Only) }

    @Test fun theAcceleratedSocketTakesIpv4Alone() =
        runBlocking {
            assumeTrue(KslUdpSocket.supported, "needs the accelerated socket")
            open(IoPreference.Accelerated, wildcardIpv4Only = true).use {
                assertIs<KslDatagramIo>(it)
                assertIpv4Only(it)
            }
            // where wildcards are split into two sockets as well
            datagramIoSplitForTest = true
            open(IoPreference.Accelerated, wildcardIpv4Only = true).use { assertIpv4Only(it) }
        }

    /** A `libksl` that does not know the flag opens the dual-stack socket: it is not used, the portable one takes its place. */
    @Test fun negative_anAcceleratedSocketThatTakesBothFamiliesIsNotUsed() =
        runBlocking {
            assumeTrue(KslUdpSocket.supported, "needs the accelerated socket")
            val opener = KslDatagramIo.socketOpener
            KslDatagramIo.socketOpener = { addr, flags, failed -> opener(addr, flags and KslUdpSocket.INET.inv(), failed) }
            try {
                val refused = ArrayList<Throwable>()
                assertNull(onFreePort { KslDatagramIo.open(it, refused = { e -> refused += e }, wildcardIpv4Only = true) })
                assertTrue(assertIs<KslDatagramIo.Companion.Unavailable>(refused.single()).permanent)
                open(IoPreference.Accelerated, wildcardIpv4Only = true).use {
                    assertIs<NioDatagramIo>(it)
                    assertIpv4Only(it)
                }
            } finally {
                KslDatagramIo.socketOpener = opener
            }
        }

    @Test fun thePortableSocketTakesIpv4Alone() =
        runBlocking {
            open(IoPreference.Portable, wildcardIpv4Only = true).use {
                assertIs<NioDatagramIo>(it)
                assertIpv4Only(it)
            }
        }

    /** The raw socket's `0.0.0.0` (a client's local address) is dual-stack as before; so is `::` with the flag. */
    @Test fun withoutItTheWildcardIsDualStack() =
        runBlocking {
            for (prefer in listOf(IoPreference.Accelerated, IoPreference.Portable)) {
                open(prefer, wildcardIpv4Only = false).use {
                    assertTrue(!ipv6SideFree(it.localAddress.port), "$prefer holds the IPv6 side")
                    assertEquals(16, firstFamily(it), "$prefer: IPv6 arrives")
                }
                onFreePort { openDatagramIo(InetSocketAddress("::", it.port), prefer, KuicksilverLogger.None, true) }.use {
                    assertEquals(16, firstFamily(it), "$prefer on :: with the flag")
                }
            }
        }

    /** No DF, no QUIC (RFC 9000 section 14) holds for the IPv4 socket too: no dual-stack socket is taken in its place. */
    @Test fun negative_thePortableSocketWithoutDfIsRefused() =
        runBlocking<Unit> {
            val asked = ArrayList<Boolean>()
            NioDatagramIo.dfForTest = { inet ->
                asked += inet
                (if (inet) 0 else DF_INET6 or DF_V6 or DF_V4) to false
            }
            assertFailsWith<QuicException.DontFragmentUnavailable> {
                openDatagramIo(InetSocketAddress("0.0.0.0", 0), IoPreference.Portable, KuicksilverLogger.None, wildcardIpv4Only = true)
            }
            assertEquals(listOf(true), asked, "one AF_INET channel, no dual-stack one")
        }

    @Test fun anEndpointBindsItWithOneLoopOrSeveral() =
        runBlocking {
            for (loops in listOf(1, 2)) {
                for (flag in listOf(true, false)) {
                    val config =
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                                this.loops = loops
                                wildcardIpv4Only = flag
                            }.build()
                            .toBuilder() // as Http3Endpoint does with the configuration it is given
                            .build()
                    assertEquals(flag, config.wildcardIpv4Only)
                    val endpoint = onFreePort { QuicEndpoint.bind(it, config) }
                    try {
                        assertEquals(flag, ipv6SideFree(endpoint.localAddress.port), "loops=$loops")
                        assertNull(endpoint.noDontFragmentFamily)
                    } finally {
                        endpoint.close()
                    }
                }
            }
        }
}
