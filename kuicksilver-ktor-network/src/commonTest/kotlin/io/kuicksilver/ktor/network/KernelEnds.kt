// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.sockets.Socket

/**
 * The kernel's TCP state of each end of a loopback connection as a test reads it: a state name (as the platform spells
 * it), [ABSENT] (the kernel no longer has that end), or [UNKNOWN] (not readable here).
 */
internal class KernelEnds(
    val client: String,
    val server: String,
) {
    override fun toString(): String = "kernel: client end $client, server end $server"

    companion object {
        const val ABSENT = "absent"
        const val UNKNOWN = "unknown"
    }
}

/**
 * Both ends of the connection between [client] and [server] (TLS sockets: their TCP sockets'), each found by its own
 * local and remote port. macOS on the JVM reads both from netstat; Kotlin/Native reads the server's end from its
 * descriptor and cannot read a client's whose descriptor is closed ([KernelEnds.UNKNOWN]); elsewhere both are unknown.
 */
internal expect fun kernelEnds(
    client: Socket,
    server: Socket,
): KernelEnds

/** The states of an end that has sent a FIN (Linux spells FIN_WAIT1, macOS FIN_WAIT_1). */
private val SENT_FIN = setOf("FIN_WAIT_1", "FIN_WAIT1", "FIN_WAIT_2", "FIN_WAIT2", "CLOSING", "TIME_WAIT", "LAST_ACK")

/** The states of an end that has taken the peer's FIN. */
private val TOOK_FIN = setOf("CLOSE_WAIT", "LAST_ACK", "CLOSING", "TIME_WAIT")

/**
 * Why [ends], read as the server sent its byte, show a FIN rather than a lost reset, or null: a client's end that sent a
 * FIN (an orderly close whose tail waited behind the server's window; XNU answers the server's byte to it with a reset,
 * which the server would take for the client's), or a server's end that took one.
 */
internal fun finShownBy(ends: KernelEnds): String? =
    when {
        ends.client in SENT_FIN -> "the client's end was ${ends.client}: it had sent a FIN"
        ends.server in TOOK_FIN -> "the server's end was ${ends.server}: it had taken a FIN"
        else -> null
    }
