// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import platform.posix.AF_INET6
import platform.posix.INVALID_SOCKET
import platform.posix.SOCK_DGRAM
import platform.posix.SOCK_STREAM
import platform.posix.WSACleanup
import platform.posix.WSADATA
import platform.posix.WSAStartup
import platform.posix.bind
import platform.posix.closesocket
import platform.posix.socket

@OptIn(ExperimentalForeignApi::class)
internal actual fun bindsIpv6Loopback(datagram: Boolean): Boolean {
    // reference-counted: this WSAStartup and its WSACleanup change nothing for the library's own
    if (memScoped { WSAStartup(0x0202u, alloc<WSADATA>().ptr) } != 0) return false
    try {
        val s = socket(AF_INET6, if (datagram) SOCK_DGRAM else SOCK_STREAM, 0)
        if (s == INVALID_SOCKET) return false
        try {
            val at = ipv6LoopbackSockaddr(bsd = false)
            return at.usePinned { bind(s, it.addressOf(0).reinterpret(), at.size.convert()) } == 0
        } finally {
            closesocket(s)
        }
    } finally {
        WSACleanup()
    }
}
