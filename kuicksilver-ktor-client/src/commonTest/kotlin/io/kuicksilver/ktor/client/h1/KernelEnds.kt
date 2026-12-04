// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.h1

import io.ktor.network.sockets.Socket

/**
 * The kernel's TCP state of the client's and the server's end of a loopback connection, each found by its own local and
 * remote port: a state name, "absent" (the kernel no longer has that end), or "unknown". macOS's JVM reads both from
 * netstat; elsewhere both are unknown (ktor-network's tests read a native server's end from its descriptor).
 */
internal expect fun kernelEnds(
    client: Socket,
    server: Socket,
): Pair<String, String>

/**
 * Why [ends] (client's, server's), read as the server sent its byte, show a FIN rather than a lost reset, or null: a
 * client's end that sent a FIN (XNU answers the byte to it with a reset), or a server's end that took one.
 */
internal fun finShownBy(ends: Pair<String, String>): String? =
    when {
        ends.first in SENT_FIN -> "the client's end was ${ends.first}: it had sent a FIN"
        ends.second in TOOK_FIN -> "the server's end was ${ends.second}: it had taken a FIN"
        else -> null
    }

private val SENT_FIN = setOf("FIN_WAIT_1", "FIN_WAIT_2", "CLOSING", "TIME_WAIT", "LAST_ACK")
private val TOOK_FIN = setOf("CLOSE_WAIT", "LAST_ACK", "CLOSING", "TIME_WAIT")
