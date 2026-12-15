// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package io.kuicksilver.ktor.client

import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import platform.posix.AF_INET6
import platform.posix.INVALID_SOCKET
import platform.posix.SOCK_DGRAM
import platform.posix.WSACleanup
import platform.posix.WSADATA
import platform.posix.WSAStartup
import platform.posix.bind
import platform.posix.closesocket
import platform.posix.socket

/**
 * A Winsock UDP socket (`socket`, `bind`) on [::1]:0: the platform's own, not this library's. The headers Kotlin/Native
 * binds have no `sockaddr_in6`, so the address is its 28 bytes: the family (little-endian), port 0, flow info 0, the
 * address `::1` at offset 8, scope 0.
 */
internal actual fun platformIpv6LoopbackBinds(): Boolean {
    // reference-counted: this WSAStartup and its WSACleanup change nothing for the library's own
    if (memScoped { WSAStartup(0x0202u, alloc<WSADATA>().ptr) } != 0) return false
    try {
        val s = socket(AF_INET6, SOCK_DGRAM, 0)
        if (s == INVALID_SOCKET) return false
        try {
            val at = ByteArray(28)
            at[0] = AF_INET6.toByte()
            at[8 + 15] = 1
            return at.usePinned { bind(s, it.addressOf(0).reinterpret(), at.size) } == 0
        } finally {
            closesocket(s)
        }
    } finally {
        WSACleanup()
    }
}
