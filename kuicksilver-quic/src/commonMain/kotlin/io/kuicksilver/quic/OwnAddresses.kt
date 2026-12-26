// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi

/**
 * This host's addresses a connection shows: the address the peer reached on its current path (on a wildcard bind, the
 * one the accelerated socket reported; RFC 9000 section 9; after a move to the server's preferred address, that one), those of
 * its other paths, the one it was opened on, the endpoint's own when it is bound to a specific address, and the server's preferred
 * addresses of both families, whether the client moved there or not (section 9.6: it may stay). A wildcard address is left out, and
 * each address is there once. Read off the endpoint loop, as a hint: the path may change right after.
 */
@InternalKuicksilverApi
@OptIn(ExperimentalKuicksilverApi::class)
public val QuicConnection.ownAddresses: List<InetSocketAddress>
    get() {
        val out = LinkedHashSet<InetSocketAddress>(4)

        fun add(a: InetSocketAddress?) {
            if (a != null && !isWildcard(a)) out += a
        }
        add(runCatching { core.paths.active.local }.getOrNull())
        for (p in info?.paths.orEmpty()) add(p.localAddress)
        for (p in paths) add(p.localAddress)
        (this as? io.kuicksilver.quic.runtime.ConnectionRuntime)?.let {
            add(it.openedOn)
            add(it.endpointAddress)
            it.endpointPreferredAddresses.forEach(::add)
        }
        return out.toList()
    }

private fun isWildcard(a: InetSocketAddress): Boolean {
    val b = a.ipBytesNoDns() ?: return false
    return b.all { it == 0.toByte() }
}
