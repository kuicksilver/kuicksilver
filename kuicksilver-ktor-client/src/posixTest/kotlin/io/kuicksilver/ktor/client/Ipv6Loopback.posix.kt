// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package io.kuicksilver.ktor.client

import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.alloc
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.set
import kotlinx.cinterop.sizeOf
import platform.posix.AF_INET6
import platform.posix.SOCK_DGRAM
import platform.posix.bind
import platform.posix.close
import platform.posix.memset
import platform.posix.sockaddr_in6
import platform.posix.socket

/** A system UDP socket (`socket`, `bind`) on [::1]:0: the platform's own, not this library's. */
internal actual fun platformIpv6LoopbackBinds(): Boolean =
    memScoped {
        val fd = socket(AF_INET6, SOCK_DGRAM, 0)
        if (fd < 0) return false
        try {
            val at = alloc<sockaddr_in6>()
            memset(at.ptr, 0, sizeOf<sockaddr_in6>().convert())
            at.sin6_family = AF_INET6.convert()
            at.sin6_addr.ptr.reinterpret<ByteVar>()[15] = 1 // ::1, the port 0 (memset)
            bind(fd, at.ptr.reinterpret(), sizeOf<sockaddr_in6>().convert()) == 0
        } finally {
            close(fd)
        }
    }
