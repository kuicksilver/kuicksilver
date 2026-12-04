// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket

internal actual fun kernelEnds(
    client: Socket,
    server: Socket,
): KernelEnds {
    val unknown = KernelEnds(KernelEnds.UNKNOWN, KernelEnds.UNKNOWN)
    val c = ports(client) ?: return unknown
    val s = ports(server) ?: return unknown
    val lines = netstatTcpLines() ?: return unknown
    return KernelEnds(endState(lines, c), endState(lines, s))
}

/** A socket's local and remote port (a TLS socket: its TCP socket's), or null when they cannot be read. */
private fun ports(s: Socket): Pair<Int, Int>? =
    runCatching {
        val raw = if (s is TlsSocket) s.rawSocket else s
        val local = (raw.localAddress as? InetSocketAddress)?.port ?: return null
        val remote = (raw.remoteAddress as? InetSocketAddress)?.port ?: return null
        local to remote
    }.getOrNull()

/** The state of the loopback end with these local and remote ports in netstat's lines, or ABSENT. */
private fun endState(
    lines: List<String>,
    ports: Pair<Int, Int>,
): String {
    for (line in lines) {
        val f = line.trim().split(Regex("\\s+"))
        // tcp4 Recv-Q Send-Q Local Foreign State
        if (f.size >= 6 && f[3].endsWith(".${ports.first}") && f[4].endsWith(".${ports.second}")) return f[5]
    }
    return KernelEnds.ABSENT
}
