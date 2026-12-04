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
    val lines = netstatTcpLines() ?: return "netstat gave no answer within 5 s"
    return lines
        .filter { line -> line.split(Regex("\\s+")).any { it.endsWith(".$port") } }
        .joinToString(" | ") { it.trim().replace(Regex("\\s+"), " ") }
        .ifEmpty { "no connection on port $port" }
}

internal actual fun kernelEnds(
    client: Socket,
    server: Socket,
): Pair<String, String> {
    val unknown = "unknown" to "unknown"
    val c = ports(client) ?: return unknown
    val s = ports(server) ?: return unknown
    val lines = netstatTcpLines() ?: return unknown
    return endState(lines, c) to endState(lines, s)
}

private fun ports(s: Socket): Pair<Int, Int>? =
    runCatching {
        val local = (s.localAddress as? InetSocketAddress)?.port ?: return null
        val remote = (s.remoteAddress as? InetSocketAddress)?.port ?: return null
        local to remote
    }.getOrNull()

/** The state of the loopback end with these local and remote ports, or "absent". */
private fun endState(
    lines: List<String>,
    ports: Pair<Int, Int>,
): String {
    for (line in lines) {
        val f = line.trim().split(Regex("\\s+"))
        // tcp4 Recv-Q Send-Q Local Foreign State
        if (f.size >= 6 && f[3].endsWith(".${ports.first}") && f[4].endsWith(".${ports.second}")) return f[5]
    }
    return "absent"
}

/**
 * The lines of macOS's `netstat -an -p tcp`, or null off macOS, when it gave no answer within 5 s, or when it failed.
 * The output goes to a file and the wait is bounded first, so a stalled netstat can never hang a test's failure path.
 */
private fun netstatTcpLines(): List<String>? {
    if (!System.getProperty("os.name").orEmpty().startsWith("Mac")) return null
    return runCatching {
        val out = java.io.File.createTempFile("ksl-netstat", ".txt")
        try {
            val p =
                ProcessBuilder("/usr/sbin/netstat", "-an", "-p", "tcp")
                    .redirectErrorStream(true)
                    .redirectOutput(out)
                    .start()
            if (!p.waitFor(5, TimeUnit.SECONDS)) {
                p.destroyForcibly()
                return@runCatching null
            }
            out.readLines()
        } finally {
            out.delete()
        }
    }.getOrNull()
}
