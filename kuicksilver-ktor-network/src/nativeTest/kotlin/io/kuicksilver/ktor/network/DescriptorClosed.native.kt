// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.Selectable
import io.ktor.network.sockets.ASocket
import io.ktor.network.sockets.ServerSocket
import kotlinx.coroutines.delay
import kotlin.time.Duration.Companion.milliseconds

// the selector closes the descriptor on its own thread after notifyClosed; until then getsockname still answers. The caller
// opens no descriptor meanwhile, so the number is not reused under the check; were it reused, getsockname would keep
// answering and the wait would fail at the caller's timeout, never pass wrongly
internal actual suspend fun awaitDescriptorClosed(socket: ASocket) {
    val fd = (socket as Selectable).descriptor
    while (runCatching { tcpAddressOf(fd, peer = false) }.isSuccess) delay(1.milliseconds)
}

// a number another socket of the process took meanwhile has another address: nothing else here is bound to the listener's
// but the connections it accepted, whose descriptors were open beside its own
internal actual fun listenerReleased(listener: ServerSocket): Boolean =
    runCatching { tcpAddressOf((listener as Selectable).descriptor, peer = false).toInet() }.getOrNull() != listener.localAddress
