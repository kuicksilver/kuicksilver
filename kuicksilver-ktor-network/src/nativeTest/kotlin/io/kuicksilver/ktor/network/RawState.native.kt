// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.sockets.Socket

internal actual fun rawStateForTest(s: Socket): String =
    when (s) {
        is TlsSocket -> "tls[${s.closeStateForTest()}] raw[${rawStateForTest(s.rawSocket)}]"
        is NativeTcpSocket -> "${s.stateForTest()} kernel[fd ${s.descriptor}: ${kernelTcpStateOf(s.descriptor)}]"
        else -> "not one of the engines' sockets: $s"
    }

/**
 * The kernel's view of the TCP connection on [fd] (its state, what it holds and has moved), or why it cannot be read: a
 * closed descriptor answers EBADF. The number may have been reused by then; the state then is another socket's.
 */
internal expect fun kernelTcpStateOf(fd: Int): String
