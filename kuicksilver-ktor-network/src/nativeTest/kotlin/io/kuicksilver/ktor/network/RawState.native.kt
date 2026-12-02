// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.sockets.Socket

internal actual fun rawStateForTest(s: Socket): String =
    when (s) {
        is TlsSocket -> "tls[${s.closeStateForTest()}] raw[${rawStateForTest(s.rawSocket)}]"
        is NativeTcpSocket -> s.stateForTest()
        else -> "not one of the engines' sockets: $s"
    }
