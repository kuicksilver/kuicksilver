// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.sockets.Socket

/** The server's end from its descriptor; a client's whose descriptor is closed cannot be read (EBADF, or a reused number). */
internal actual fun kernelEnds(
    client: Socket,
    server: Socket,
): KernelEnds = KernelEnds(KernelEnds.UNKNOWN, stateOf(server))

private fun stateOf(s: Socket): String {
    val raw = (if (s is TlsSocket) s.rawSocket else s) as? NativeTcpSocket ?: return KernelEnds.UNKNOWN
    if (raw.socketContext.isCompleted) return KernelEnds.UNKNOWN
    val state = kernelTcpStateOf(raw.descriptor).substringBefore(' ')
    return if (state.all { it.isUpperCase() || it == '_' || it.isDigit() } && state.isNotEmpty()) state else KernelEnds.UNKNOWN
}
