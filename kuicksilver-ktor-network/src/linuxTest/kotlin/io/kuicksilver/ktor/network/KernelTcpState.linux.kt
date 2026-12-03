// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.alloc
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.convert
import kotlinx.cinterop.get
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.toKString
import kotlinx.cinterop.value
import platform.posix.IPPROTO_TCP
import platform.posix.errno
import platform.posix.getsockopt
import platform.posix.socklen_tVar
import platform.posix.strerror

/** Linux's TCP_INFO (linux/tcp.h): struct tcp_info, whose first byte is the state. */
private const val TCP_INFO = 11
private const val INFO_SIZE = 104
private val STATES =
    "UNKNOWN ESTABLISHED SYN_SENT SYN_RECV FIN_WAIT1 FIN_WAIT2 TIME_WAIT CLOSE CLOSE_WAIT LAST_ACK LISTEN CLOSING".split(" ")

@OptIn(ExperimentalForeignApi::class)
internal actual fun kernelTcpStateOf(fd: Int): String =
    memScoped {
        val b = allocArray<ByteVar>(INFO_SIZE)
        val size = alloc<socklen_tVar>()
        size.value = INFO_SIZE.convert()
        if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, b, size.ptr) != 0) {
            return@memScoped "getsockopt(TCP_INFO) failed: ${strerror(errno)?.toKString()}"
        }
        val state = b[0].toInt() and 0xff
        STATES.getOrElse(state) { "state $state" }
    }
