// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import platform.posix.AF_INET6

/**
 * The operating system's own sockets, bound to the literal `::1` (no name lookup; neither Kuicksilver's sockets nor
 * ktor-network's, which bind the wildcard `::` for an IPv6 address on Native, KTOR-10017).
 */
internal actual suspend fun ipv6LoopbackOnHost(udp: Boolean): Boolean =
    bindsIpv6Loopback(datagram = false) && (!udp || bindsIpv6Loopback(datagram = true))

/** Whether a socket of the platform (a TCP one, or with [datagram] a UDP one) binds `[::1]:0`; it is closed at once. */
internal expect fun bindsIpv6Loopback(datagram: Boolean): Boolean

/** A `sockaddr_in6` of `[::1]:0`; with [bsd] its first byte is the length and the family one byte (BSD, Apple). */
internal fun ipv6LoopbackSockaddr(bsd: Boolean): ByteArray {
    val b = ByteArray(28)
    if (bsd) {
        b[0] = b.size.toByte()
        b[1] = AF_INET6.toByte()
    } else {
        b[0] = AF_INET6.toByte()
        b[1] = (AF_INET6 shr 8).toByte()
    }
    b[23] = 1 // the address at offset 8: fifteen zero bytes, then 1
    return b
}

/** Every Kotlin/Native target has the accelerated socket since 0.2.0 (ADR-0006): a QUIC server runs on all of them. */
internal actual val quicServerExpected: Boolean = true

internal actual fun testHeapLimitBytes(): Long? = null
