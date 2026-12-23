// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.ServerSocket
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.nio.channels.DatagramChannel
import java.nio.channels.Pipe
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.nio.channels.spi.AbstractSelector
import java.nio.channels.spi.SelectorProvider
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.seconds

/** [bindTcp] on `0.0.0.0` where the class library opens no AF_INET server channel (Android): the seam stands in for it. */
class InetBindTest {
    @AfterTest fun reset() {
        inetProviderForTest = null
    }

    @Test fun thisJvmOpensServerChannelsByFamily() {
        assertNotNull(InetServerProvider.of(SelectorProvider.provider()))
    }

    /** A provider of the application's own that knows no families: `SelectorProvider`'s default answer. */
    @Test fun aProviderWithoutFamiliesIsNotUsedForThem() {
        val jdk = SelectorProvider.provider()
        val own =
            object : SelectorProvider() {
                override fun openServerSocketChannel(): ServerSocketChannel = jdk.openServerSocketChannel()

                override fun openDatagramChannel(): DatagramChannel = jdk.openDatagramChannel()

                override fun openDatagramChannel(family: java.net.ProtocolFamily): DatagramChannel = jdk.openDatagramChannel(family)

                override fun openPipe(): Pipe = jdk.openPipe()

                override fun openSelector(): AbstractSelector = jdk.openSelector()

                override fun openSocketChannel(): SocketChannel = jdk.openSocketChannel()
            }
        assertNull(InetServerProvider.of(own))
    }

    private fun freeOnIpv6Loopback(port: Int): Boolean =
        runCatching { java.net.ServerSocket(port, 1, java.net.InetAddress.getByName("::1")).close() }.isSuccess

    /** A listener on 0.0.0.0 at a port no socket held on 127.0.0.1 or ::1 (tools/check/wildcard-binds.py says why). */
    private suspend fun wildcardListener(selector: SelectorManager): ServerSocket {
        repeat(16) {
            val port =
                java.net.ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort }
            if (!freeOnIpv6Loopback(port)) return@repeat
            runCatching { bindTcp(selector, "0.0.0.0", port) }.onSuccess { return it }
        }
        throw AssertionError("no wildcard port free on 127.0.0.1 and ::1 after 16 tries")
    }

    /** IPv6 clients are closed as they are accepted, however many come, and the next IPv4 one is handed out. */
    @Test fun negative_withoutAnInetChannelAnIpv6ClientIsClosedAtAccept() =
        runBlocking {
            assumeTrue(freeOnIpv6Loopback(0), "needs an IPv6 loopback")
            inetProviderForTest = { null }
            val selector = SelectorManager(Dispatchers.IO)
            try {
                withTimeout(30.seconds) {
                    val server = wildcardListener(selector)
                    val port = (server.localAddress as InetSocketAddress).port
                    // connected before the accept: they wait in the backlog, in this order. The listener is dual-stack, as the
                    // seam says no AF_INET channel exists: an IPv6 connection that is refused fails the test
                    val v6 = List(3) { java.net.Socket().apply { connect(java.net.InetSocketAddress("::1", port), 5_000) } }
                    val v4 = java.net.Socket().apply { connect(java.net.InetSocketAddress("127.0.0.1", port), 5_000) }
                    val accepted = server.accept()
                    assertEquals(v4.localPort, (accepted.remoteAddress as InetSocketAddress).port)
                    for (s in v6) {
                        s.soTimeout = 5_000
                        val read =
                            try {
                                s.getInputStream().read()
                            } catch (_: java.net.SocketException) {
                                -1 // reset; a connection left open is a SocketTimeoutException, which fails the test
                            }
                        assertEquals(-1, read, "closed, nothing sent")
                        s.close()
                    }
                    v4.close()
                    accepted.close()
                    server.close()
                }
            } finally {
                selector.close()
            }
        }
}
