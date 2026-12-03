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

/** Darwin's TCP_CONNECTION_INFO (netinet/tcp.h): struct tcp_connection_info, 112 bytes. */
private const val TCP_CONNECTION_INFO = 0x106
private const val INFO_SIZE = 112
private val STATES =
    "CLOSED LISTEN SYN_SENT SYN_RECEIVED ESTABLISHED CLOSE_WAIT FIN_WAIT_1 CLOSING LAST_ACK FIN_WAIT_2 TIME_WAIT".split(" ")

@OptIn(ExperimentalForeignApi::class)
internal actual fun kernelTcpStateOf(fd: Int): String =
    memScoped {
        val b = allocArray<ByteVar>(INFO_SIZE)
        val size = alloc<socklen_tVar>()
        size.value = INFO_SIZE.convert()
        if (getsockopt(fd, IPPROTO_TCP, TCP_CONNECTION_INFO, b, size.ptr) != 0) {
            return@memScoped "getsockopt(TCP_CONNECTION_INFO) failed: ${strerror(errno)?.toKString()}"
        }
        val u32 = { at: Int -> (0 until 4).fold(0L) { v, i -> v or ((b[at + i].toLong() and 0xff) shl (8 * i)) } }
        val u64 = { at: Int -> (0 until 8).fold(0L) { v, i -> v or ((b[at + i].toLong() and 0xff) shl (8 * i)) } }
        val state = b[0].toInt() and 0xff
        "${STATES.getOrElse(state) { "state $state" }} sndWnd=${u32(28)} sndBuffered=${u32(32)} rcvWnd=${u32(36)} " +
            "rto=${u32(12)} txPackets=${u64(56)} txBytes=${u64(64)} retransmittedBytes=${u64(72)} rxPackets=${u64(80)} " +
            "rxBytes=${u64(88)}"
    }
