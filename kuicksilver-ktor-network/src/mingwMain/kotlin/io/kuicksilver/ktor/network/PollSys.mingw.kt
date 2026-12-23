// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalForeignApi::class)

package io.kuicksilver.ktor.network

import io.ktor.utils.io.errors.PosixException
import io.kuicksilver.ktor.network.wsa.ksl_wsa_poll
import io.kuicksilver.ktor.network.wsa.ksl_wsa_recv
import io.kuicksilver.ktor.network.wsa.ksl_wsa_send
import io.kuicksilver.ktor.network.wsa.ksl_wsa_wake
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.IntVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import platform.posix.INVALID_SOCKET
import platform.posix.WSAEINTR

internal actual val systemPoller: Poller =
    object : Poller {
        override val limit: Int get() = Int.MAX_VALUE

        // a wake-up is a datagram, which the system may drop: the commands behind it wait this long at most
        override val longestWait: Int get() = 1000

        override val hangupEndsWrites: Boolean get() = false

        override fun poll(
            count: Int,
            descriptors: IntArray,
            wanted: IntArray,
            ready: IntArray,
            timeoutMillis: Int,
        ) {
            val (n, e) =
                memScoped {
                    val err = alloc<IntVar>()
                    descriptors.usePinned { d ->
                        wanted.usePinned { w ->
                            ready.usePinned { r ->
                                ksl_wsa_poll(d.addressOf(0), w.addressOf(0), r.addressOf(0), count, timeoutMillis, err.ptr)
                            }
                        }
                    } to err.value
                }
            if (n < 0 && e != WSAEINTR) throw PosixException.forErrno(e, "WSAPoll")
        }

        override fun openWake(): Wake? {
            tcpStartup()
            val s = memScoped { ksl_wsa_wake(alloc<IntVar>().ptr) }
            return if (s == INVALID_SOCKET) null else SocketWake(s.toInt())
        }
    }

/** A UDP socket connected to itself (`ksl_wsa_wake`): a byte sent makes it readable. */
private class SocketWake(
    override val descriptor: Int,
) : Wake {
    override fun signal(): Boolean =
        memScoped { byteArrayOf(1).usePinned { ksl_wsa_send(descriptor.convert(), it.addressOf(0), 1, alloc<IntVar>().ptr) } == 1 }

    override fun drain() {
        val byte = ByteArray(1)
        memScoped {
            val err = alloc<IntVar>()
            byte.usePinned { while (ksl_wsa_recv(descriptor.convert(), it.addressOf(0), 1, err.ptr) == 1) { } }
        }
    }

    override fun close() = tcpClose(descriptor)
}
