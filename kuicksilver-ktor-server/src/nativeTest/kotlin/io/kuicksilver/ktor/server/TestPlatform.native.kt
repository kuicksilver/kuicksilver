// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.aSocket
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO

/** ktor-network's own sockets (not Kuicksilver's), bound to the literal `::1`. */
internal actual suspend fun ipv6LoopbackOnHost(udp: Boolean): Boolean {
    val selector = SelectorManager(Dispatchers.IO)
    try {
        val tcp = runCatching { aSocket(selector).tcp().bind(InetSocketAddress("::1", 0)).close() }.isSuccess
        if (!tcp || !udp) return tcp
        return runCatching { aSocket(selector).udp().bind(InetSocketAddress("::1", 0)).close() }.isSuccess
    } finally {
        selector.close()
    }
}

/** Every Kotlin/Native target has the accelerated socket since 0.2.0 (ADR-0006): a QUIC server runs on all of them. */
internal actual val quicServerExpected: Boolean = true

internal actual fun testHeapLimitBytes(): Long? = null
