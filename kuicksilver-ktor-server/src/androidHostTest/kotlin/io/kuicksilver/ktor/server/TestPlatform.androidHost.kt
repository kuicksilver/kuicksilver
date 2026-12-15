// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** java.net's own sockets, bound to the literal `::1` (no name lookup). */
internal actual suspend fun ipv6LoopbackOnHost(udp: Boolean): Boolean =
    withContext(Dispatchers.IO) {
        val loopback = java.net.InetAddress.getByAddress(ByteArray(16).also { it[15] = 1 })
        val tcp = runCatching { java.net.ServerSocket().use { it.bind(java.net.InetSocketAddress(loopback, 0)) } }.isSuccess
        if (!tcp || !udp) {
            tcp
        } else {
            runCatching { java.net.DatagramSocket(java.net.InetSocketAddress(loopback, 0)).close() }.isSuccess
        }
    }

/** The JVM and Android always run a QUIC server. */
internal actual val quicServerExpected: Boolean = true

internal actual fun testHeapLimitBytes(): Long? = Runtime.getRuntime().maxMemory().takeIf { it != Long.MAX_VALUE }
