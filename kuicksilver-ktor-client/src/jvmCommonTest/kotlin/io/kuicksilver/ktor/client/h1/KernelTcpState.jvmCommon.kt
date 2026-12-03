// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.h1

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import java.util.concurrent.TimeUnit

/** Both loopback ends on [s]'s local port (state, Recv-Q, Send-Q), from macOS's netstat; other systems: not read. */
internal actual fun kernelTcpStateForTest(s: Socket): String {
    if (!System.getProperty("os.name").orEmpty().startsWith("Mac")) return "not read off macOS"
    val port = runCatching { (s.localAddress as? InetSocketAddress)?.port }.getOrNull() ?: return "no local port"
    return runCatching {
        val p = ProcessBuilder("/usr/sbin/netstat", "-an", "-p", "tcp").redirectErrorStream(true).start()
        val lines = p.inputStream.bufferedReader().readLines()
        p.waitFor(5, TimeUnit.SECONDS)
        lines
            .filter { line -> line.split(Regex("\\s+")).any { it.endsWith(".$port") } }
            .joinToString(" | ") { it.trim().replace(Regex("\\s+"), " ") }
            .ifEmpty { "no connection on port $port" }
    }.getOrElse { "netstat failed: $it" }
}
