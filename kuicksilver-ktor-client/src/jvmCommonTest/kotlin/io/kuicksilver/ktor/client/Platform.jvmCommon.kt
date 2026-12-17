// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

/** The JVM and Android run a QUIC server on every host (NIO or the accelerated socket, ADR-0006). */
internal actual val quicServerExpected: Boolean = true

/** A `java.net` UDP socket on [::1]:0: the platform's own, not this library's. */
internal actual fun platformIpv6LoopbackBinds(): Boolean =
    try {
        val loopback = java.net.Inet6Address.getByAddress(null, ByteArray(16).also { it[15] = 1 }, 0)
        java.net.DatagramSocket(java.net.InetSocketAddress(loopback, 0)).close()
        true
    } catch (_: java.io.IOException) {
        false
    }
