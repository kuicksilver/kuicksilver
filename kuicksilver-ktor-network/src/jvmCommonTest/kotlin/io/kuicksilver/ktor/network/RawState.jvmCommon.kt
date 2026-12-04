// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import java.util.concurrent.TimeUnit

internal actual fun rawStateForTest(s: Socket): String =
    when (s) {
        is TlsSocket -> "tls[${s.closeStateForTest()}] raw[${rawStateForTest(s.rawSocket)}]"
        is KslNioSocket -> "job=${s.socketContext} bytesSent=${s.rawBytesSent()} ${channelStateOf(s)}"
        else -> "job=${s.socketContext} bytesSent=${s.rawBytesSent()}"
    }

/** Whether the JDK closed the channel and dropped its selector key (it defers a registered channel's close), and the kernel's view. */
private fun channelStateOf(s: KslNioSocket): String =
    "channelOpen=${s.isOpen} registered=${s.isRegisteredForTest} kernel[${kernelTcpStateOf(s)}]"

/**
 * The kernel's view of the connections on [s]'s local port, both ends on loopback (state, Recv-Q, Send-Q), from macOS's
 * netstat: the JVM does not hand out the descriptor. Other systems: not read.
 */
private fun kernelTcpStateOf(s: KslNioSocket): String {
    if (!System.getProperty("os.name").orEmpty().startsWith("Mac")) return "not read off macOS"
    val port = (s.localAddress as? InetSocketAddress)?.port ?: return "no local port"
    return runCatching {
        val lines = netstatTcpLines() ?: return@runCatching "netstat gave no answer within 5 s"
        lines
            .filter { line -> line.split(Regex("\\s+")).any { it.endsWith(".$port") } }
            .joinToString(" | ") { it.trim().replace(Regex("\\s+"), " ") }
            .ifEmpty { "no connection on port $port" }
    }.getOrElse { "netstat failed: $it" }
}

/**
 * The lines of macOS's `netstat -an -p tcp`, or null off macOS, when it gave no answer within 5 s, or when it failed.
 * The output goes to a file and the wait is bounded first, so a stalled netstat can never hang a test's failure path.
 */
internal fun netstatTcpLines(): List<String>? {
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
