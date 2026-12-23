// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalForeignApi::class, UnsafeNumber::class)

package io.kuicksilver.ktor.network

import io.ktor.utils.io.errors.PosixException
import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.IntVar
import kotlinx.cinterop.UnsafeNumber
import kotlinx.cinterop.alloc
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.convert
import kotlinx.cinterop.get
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.value
import kotlinx.io.IOException
import platform.posix.EINTR
import platform.posix.FD_CLOEXEC
import platform.posix.F_GETFL
import platform.posix.F_SETFD
import platform.posix.F_SETFL
import platform.posix.O_NONBLOCK
import platform.posix.POLLERR
import platform.posix.POLLHUP
import platform.posix.POLLIN
import platform.posix.POLLNVAL
import platform.posix.POLLOUT
import platform.posix.close
import platform.posix.errno
import platform.posix.fcntl
import platform.posix.pipe
import platform.posix.poll
import platform.posix.pollfd
import platform.posix.read
import platform.posix.write

/** The most descriptors one `poll` takes: Darwin refuses more than `OPEN_MAX` (10240), Linux only more than may be open. */
internal expect val pollLimit: Int

internal actual val systemPoller: Poller =
    object : Poller {
        override val limit: Int get() = pollLimit

        override val longestWait: Int get() = -1

        override val hangupEndsWrites: Boolean get() = true

        override fun poll(
            count: Int,
            descriptors: IntArray,
            wanted: IntArray,
            ready: IntArray,
            timeoutMillis: Int,
        ) = memScoped {
            val fds = allocArray<pollfd>(count)
            for (i in 0 until count) {
                fds[i].fd = descriptors[i]
                var events = 0
                if (wanted[i] and POLL_READ != 0) events = events or POLLIN
                if (wanted[i] and POLL_WRITE != 0) events = events or POLLOUT
                fds[i].events = events.convert()
                fds[i].revents = 0
            }
            val n = poll(fds, count.convert(), timeoutMillis)
            if (n < 0) {
                val e = errno
                if (e != EINTR) throw PosixException.forErrno(e, "poll")
            }
            for (i in 0 until count) {
                val revents = if (n > 0) fds[i].revents.toInt() else 0
                var state = 0
                if (revents and POLLIN != 0) state = state or POLL_READ
                if (revents and POLLOUT != 0) state = state or POLL_WRITE
                if (revents and POLLHUP != 0) state = state or POLL_HANGUP
                if (revents and POLLERR != 0) state = state or POLL_ERROR
                if (revents and POLLNVAL != 0) state = state or POLL_INVALID
                ready[i] = state
            }
        }

        override fun openWake(): Wake = PipeWake()
    }

/** A pipe: a byte written makes its read end readable. */
private class PipeWake : Wake {
    override val descriptor: Int
    private val writeEnd: Int

    init {
        val (r, w) =
            memScoped {
                val ends = allocArray<IntVar>(2)
                if (pipe(ends) != 0) throw IOException("the selector's pipe", PosixException.forErrno(errno, "pipe"))
                ends[0] to ends[1]
            }
        for (fd in intArrayOf(r, w)) {
            if (fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) or O_NONBLOCK) < 0 || fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
                val e = errno
                close(r)
                close(w)
                throw IOException("the selector's pipe", PosixException.forErrno(e, "fcntl"))
            }
        }
        descriptor = r
        writeEnd = w
    }

    override fun signal(): Boolean =
        memScoped {
            val one = alloc<ByteVar>()
            one.value = 1
            write(writeEnd, one.ptr, 1.convert()).toInt() == 1
        }

    override fun drain() {
        memScoped {
            val bytes = allocArray<ByteVar>(DRAIN)
            while (read(descriptor, bytes, DRAIN.convert()).toInt() == DRAIN) { }
        }
    }

    override fun close() {
        close(writeEnd)
        close(descriptor)
    }
}

private const val DRAIN = 64
