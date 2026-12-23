// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network

import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull

/**
 * Source(D) of a link-local destination (RFC 6724 section 6) on the JVM and Android: the destination is asked with its zone
 * (RFC 4007 section 6: a link-local address means something only within one), as Kotlin/Native asks it.
 */
class ScopedSourceAddressTest {
    private val linkLocal = byteArrayOf(0xfe.toByte(), 0x80.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)

    @Test fun aDestinationKeepsItsZone() {
        val a = assertIs<Inet6Address>(TcpAddress(linkLocal, 443, scopeId = 7).toInetAddress())
        assertEquals(7, a.scopeId)
        assertContentEquals(linkLocal, a.address)
        assertEquals(0, assertIs<Inet6Address>(TcpAddress(linkLocal, 443).toInetAddress()).scopeId, "no zone, none added")
        assertIs<Inet4Address>(TcpAddress(byteArrayOf(127, 0, 0, 1), 443).toInetAddress())
    }

    /**
     * Every link-local address of this host, asked for with its interface's index: the source is the one the system gives
     * for that interface's own address object, whose zone the JDK filled in. A host without one has nothing to ask.
     */
    @Test fun aLinkLocalDestinationHasTheSourceOfItsOwnInterface() {
        val own =
            NetworkInterface
                .getNetworkInterfaces()
                .toList()
                .filter { it.isUp }
                .flatMap { it.inetAddresses.toList() }
                .filterIsInstance<Inet6Address>()
                .filter { it.isLinkLocalAddress && it.scopeId != 0 }
        for (a in own) {
            val expected =
                try {
                    DatagramSocket(null as java.net.SocketAddress?).use { s ->
                        s.connect(InetSocketAddress(a, 9))
                        (s.localAddress as Inet6Address).let { it.address.toList() to it.scopeId }
                    }
                } catch (_: Exception) {
                    continue // the system has no route to it now
                }
            // the sort asks with port 0
            val source = sourceAddressFor(TcpAddress(a.address, 0, a.scopeId))
            assertEquals(expected, source?.let { it.bytes.toList() to it.scopeId }, "Source($a)")
        }
    }

    /** A zone no interface has: no source, not an exception out of the sort. */
    @Test fun negative_aZoneWithoutAnInterfaceHasNoSource() {
        assertNull(sourceAddressFor(TcpAddress(linkLocal, 443, scopeId = Int.MAX_VALUE)))
    }
}
