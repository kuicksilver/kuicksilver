// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.convert
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import platform.posix.AF_INET6
import platform.posix.SOCK_DGRAM
import platform.posix.SOCK_STREAM
import platform.posix.bind
import platform.posix.close
import platform.posix.socket

@OptIn(ExperimentalForeignApi::class)
internal actual fun bindsIpv6Loopback(datagram: Boolean): Boolean {
    val fd = socket(AF_INET6, if (datagram) SOCK_DGRAM else SOCK_STREAM, 0)
    if (fd < 0) return false
    try {
        val at = ipv6LoopbackSockaddr(bsd = false)
        return at.usePinned { bind(fd, it.addressOf(0).reinterpret(), at.size.convert()) } == 0
    } finally {
        close(fd)
    }
}
