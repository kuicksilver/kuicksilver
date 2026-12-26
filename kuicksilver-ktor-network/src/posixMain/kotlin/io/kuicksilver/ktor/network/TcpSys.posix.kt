// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalForeignApi::class, UnsafeNumber::class)

package io.kuicksilver.ktor.network

import io.ktor.utils.io.errors.PosixException
import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.CPointerVar
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.IntVar
import kotlinx.cinterop.UnsafeNumber
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.plus
import kotlinx.cinterop.pointed
import kotlinx.cinterop.ptr
import kotlinx.cinterop.readBytes
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.sizeOf
import kotlinx.cinterop.toKString
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import kotlinx.io.IOException
import platform.posix.AF_INET
import platform.posix.AF_INET6
import platform.posix.AF_UNSPEC
import platform.posix.AI_NUMERICHOST
import platform.posix.AI_NUMERICSERV
import platform.posix.EAGAIN
import platform.posix.ECONNABORTED
import platform.posix.ECONNREFUSED
import platform.posix.EINPROGRESS
import platform.posix.EINTR
import platform.posix.EWOULDBLOCK
import platform.posix.FD_CLOEXEC
import platform.posix.F_GETFL
import platform.posix.F_SETFD
import platform.posix.F_SETFL
import platform.posix.IPPROTO_IPV6
import platform.posix.IPPROTO_TCP
import platform.posix.IPV6_V6ONLY
import platform.posix.O_NONBLOCK
import platform.posix.SOCK_DGRAM
import platform.posix.SOCK_STREAM
import platform.posix.SOL_SOCKET
import platform.posix.SO_ERROR
import platform.posix.SO_LINGER
import platform.posix.SO_RCVBUF
import platform.posix.SO_REUSEADDR
import platform.posix.TCP_NODELAY
import platform.posix.addrinfo
import platform.posix.bind
import platform.posix.close
import platform.posix.connect
import platform.posix.dup
import platform.posix.errno
import platform.posix.fcntl
import platform.posix.freeaddrinfo
import platform.posix.gai_strerror
import platform.posix.getaddrinfo
import platform.posix.getpeername
import platform.posix.getsockname
import platform.posix.getsockopt
import platform.posix.linger
import platform.posix.listen
import platform.posix.recv
import platform.posix.send
import platform.posix.setsockopt
import platform.posix.shutdown
import platform.posix.sockaddr
import platform.posix.socket
import platform.posix.socklen_tVar
import kotlin.time.Duration

internal actual val afInet: Int = AF_INET
internal actual val afInet6: Int = AF_INET6

internal actual val tcpReadRecheck: Duration? = null

internal actual fun tcpStartup() {}

internal actual fun tcpResolve(
    host: String,
    port: Int,
    numericHost: Boolean,
): List<Sockaddr> =
    memScoped {
        val hints = alloc<addrinfo>()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        hints.ai_flags = if (numericHost) AI_NUMERICSERV or AI_NUMERICHOST else AI_NUMERICSERV
        val result = alloc<CPointerVar<addrinfo>>()
        val rc = getaddrinfo(host, port.toString(), hints.ptr, result.ptr)
        if (rc != 0) throw IOException("Failed to resolve address for $host: ${gai_strerror(rc)?.toKString()} ($rc)")
        try {
            val out = ArrayList<Sockaddr>()
            var ai = result.value
            while (ai != null) {
                val a = ai.pointed
                val sa = a.ai_addr
                if (sa != null && (a.ai_family == AF_INET || a.ai_family == AF_INET6)) {
                    out += Sockaddr(sa.reinterpret<ByteVar>().readBytes(a.ai_addrlen.convert()))
                }
                ai = a.ai_next
            }
            out
        } finally {
            freeaddrinfo(result.value)
        }
    }

internal actual fun tcpOpen(family: Int): Int {
    val fd = socket(family, SOCK_STREAM or tcpAtomicFlags, 0)
    if (fd < 0) throw PosixException.forErrno(errno, "socket")
    if (tcpAtomicFlags == 0 && (fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) or O_NONBLOCK) < 0 || fcntl(fd, F_SETFD, FD_CLOEXEC) < 0)) {
        val e = errno
        close(fd)
        throw PosixException.forErrno(e, "fcntl")
    }
    try {
        tcpNoSigpipe(fd)
        tcpNoDelay(fd)
    } catch (e: Throwable) {
        close(fd)
        throw e
    }
    return fd
}

/** errno when [failed], read at once (runtime code after the call may change it); 0 otherwise. */
private fun errnoIf(failed: Boolean): Int = if (failed) errno else 0

internal actual fun tcpConnect(
    fd: Int,
    to: Sockaddr,
): Boolean {
    // errno is read inside the pinned block, right after the call: unpinning may run runtime code that changes it
    val (rc, e) =
        to.bytes.usePinned {
            val r = connect(fd, it.addressOf(0).reinterpret(), to.bytes.size.convert())
            r to errnoIf(r != 0)
        }
    if (rc == 0) return true
    if (e == EINPROGRESS || e == EINTR) return false
    throw PosixException.forErrno(e, "connect")
}

internal actual fun tcpPendingError(fd: Int): Int =
    memScoped {
        val value = alloc<IntVar>()
        val size = alloc<socklen_tVar>()
        size.value = sizeOf<IntVar>().convert()
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, value.ptr, size.ptr) != 0) throw PosixException.forErrno(errno, "getsockopt")
        value.value
    }

internal actual fun tcpConnectedNow(fd: Int): Boolean = runCatching { tcpAddressOf(fd, peer = true) }.isSuccess

internal actual fun tcpWouldBlock(error: Int): Boolean = error == EAGAIN || error == EWOULDBLOCK || error == EINPROGRESS

internal actual fun tcpRefused(error: Int): Boolean = error == ECONNREFUSED

internal actual fun tcpDualStack(fd: Int) {
    memScoped {
        val off = alloc<IntVar>()
        off.value = 0
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, off.ptr, sizeOf<IntVar>().convert()) != 0) {
            throw PosixException.forErrno(errno, "setsockopt(IPV6_V6ONLY)")
        }
    }
}

/**
 * `SO_REUSEADDR` on the listening [fd], before its bind (after it for a port the system picks): a server that stopped can listen on its port again while the
 * kernel still remembers the connections it closed first (TIME_WAIT). The JDK sets it on every listener on POSIX. The
 * address and port another socket listens on stay refused. Linux refuses any address that overlaps with it as well; Apple's
 * kernels let a wildcard address and a specific one hold the same port side by side. Windows gives the option another
 * meaning (it shares the port): never there.
 */
private fun tcpReuseAddress(fd: Int) {
    memScoped {
        val one = alloc<IntVar>()
        one.value = 1
        if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, one.ptr, sizeOf<IntVar>().convert()) != 0) {
            throw PosixException.forErrno(errno, "setsockopt(SO_REUSEADDR)")
        }
    }
}

internal actual fun tcpBindListen(
    fd: Int,
    to: Sockaddr,
    backlog: Int,
) {
    // for a port the system picks only after the bind: it takes a free one, and with the option it may pick one in use on
    // another address
    if (to.port != 0) tcpReuseAddress(fd)
    val (bound, bindError) =
        to.bytes.usePinned {
            val r = bind(fd, it.addressOf(0).reinterpret(), to.bytes.size.convert())
            r to
                errnoIf(r != 0)
        }
    if (bound != 0) throw PosixException.forErrno(bindError, "bind")
    // accepted connections inherit it, and Linux lets a later listener past those in TIME_WAIT only when they have it too
    if (to.port == 0) tcpReuseAddress(fd)
    if (listen(fd, backlog) != 0) throw PosixException.forErrno(errno, "listen")
}

internal actual fun tcpAccept(
    fd: Int,
    peer: ByteArray,
): Int? {
    val (client, e) =
        memScoped {
            val size = alloc<socklen_tVar>()
            size.value = peer.size.convert()
            peer.usePinned {
                val c = tcpAcceptFd(fd, it.addressOf(0).reinterpret(), size.ptr)
                c to errnoIf(c < 0)
            }
        }
    if (client < 0) {
        // a connection reset before it was accepted is not the listener's failure
        if (tcpWouldBlock(e) || e == EINTR || e == ECONNABORTED) return null
        throw PosixException.forErrno(e, "accept")
    }
    if (tcpAtomicFlags == 0 &&
        (fcntl(client, F_SETFL, fcntl(client, F_GETFL) or O_NONBLOCK) < 0 || fcntl(client, F_SETFD, FD_CLOEXEC) < 0)
    ) {
        close(client)
        return null
    }
    // what fails from here on is the accepted connection, which is dropped, never the listener
    try {
        tcpNoSigpipe(client)
        tcpNoDelay(client)
    } catch (_: PosixException) {
        close(client)
        return null
    } catch (e: Throwable) {
        close(client)
        throw e
    }
    return client
}

internal actual fun tcpRecv(
    fd: Int,
    buffer: ByteArray,
): Int {
    val (n, e) =
        buffer.usePinned {
            val r = recv(fd, it.addressOf(0), buffer.size.convert(), 0).toInt()
            r to errnoIf(r < 0)
        }
    if (n >= 0) return n
    if (tcpWouldBlock(e) || e == EINTR) return -1
    throw PosixException.forErrno(e, "recv")
}

internal actual fun tcpSend(
    fd: Int,
    buffer: ByteArray,
    offset: Int,
    length: Int,
): Int {
    val (n, e) =
        buffer.usePinned {
            val r = send(fd, it.addressOf(offset), length.convert(), tcpSendFlags).toInt()
            r to errnoIf(r < 0)
        }
    if (n >= 0) return n
    if (tcpWouldBlock(e) || e == EINTR) return -1
    throw PosixException.forErrno(e, "send")
}

internal actual fun tcpAddressOf(
    fd: Int,
    peer: Boolean,
): Sockaddr {
    val storage = ByteArray(SOCKADDR_STORAGE)
    val (rc, e) =
        memScoped {
            val size = alloc<socklen_tVar>()
            size.value = storage.size.convert()
            storage.usePinned {
                val r =
                    if (peer) {
                        getpeername(fd, it.addressOf(0).reinterpret(), size.ptr)
                    } else {
                        getsockname(fd, it.addressOf(0).reinterpret(), size.ptr)
                    }
                r to errnoIf(r != 0)
            }
        }
    if (rc != 0) throw PosixException.forErrno(e, if (peer) "getpeername" else "getsockname")
    return Sockaddr(storage)
}

internal actual fun tcpShutdown(
    fd: Int,
    how: Int,
) {
    shutdown(fd, how)
}

internal actual fun tcpNoDelay(fd: Int) {
    memScoped {
        val one = alloc<IntVar>()
        one.value = 1
        if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, one.ptr, sizeOf<IntVar>().convert()) != 0) {
            throw PosixException.forErrno(errno, "setsockopt(TCP_NODELAY)")
        }
    }
}

internal actual fun tcpReceiveBuffer(
    fd: Int,
    size: Int,
) {
    memScoped {
        val v = alloc<IntVar>()
        v.value = size
        if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, v.ptr, sizeOf<IntVar>().convert()) != 0) {
            throw PosixException.forErrno(errno, "setsockopt(SO_RCVBUF)")
        }
    }
}

internal actual fun tcpLingerZero(fd: Int) {
    memScoped {
        val l = alloc<linger>()
        l.l_onoff = 1
        l.l_linger = 0
        if (setsockopt(fd, SOL_SOCKET, SO_LINGER, l.ptr, sizeOf<linger>().convert()) != 0) {
            throw PosixException.forErrno(errno, "setsockopt(SO_LINGER)")
        }
    }
}

internal actual fun tcpClose(fd: Int) {
    close(fd)
}

internal actual fun tcpDupForClose(fd: Int): Int? = dup(fd).takeIf { it >= 0 }

/** Keeps a write to a closed connection from raising SIGPIPE (SO_NOSIGPIPE on Apple; Linux passes MSG_NOSIGNAL to every send). */
internal expect fun tcpNoSigpipe(fd: Int)

/**
 * `SOCK_NONBLOCK | SOCK_CLOEXEC` where `socket` and `accept4` take them (Linux): a descriptor is then never open without
 * close-on-exec, not even between the call and an `fcntl`, where a fork and exec in another thread of the process inherited
 * it (a kept-open connection or listening port in the child). 0 where they do not exist (Apple): `fcntl` right after.
 */
internal expect val tcpAtomicFlags: Int

/** `accept4` with [tcpAtomicFlags] (Linux), else `accept`. */
internal expect fun tcpAcceptFd(
    fd: Int,
    addr: CPointer<sockaddr>?,
    len: CPointer<socklen_tVar>?,
): Int

/** The flags of every `send`: MSG_NOSIGNAL on Linux, 0 on Apple. */
internal expect val tcpSendFlags: Int

internal actual fun udpSourceAddress(to: Sockaddr): Sockaddr? {
    val fd = socket(to.family, SOCK_DGRAM, 0)
    if (fd < 0) return null
    try {
        val connected = to.bytes.usePinned { connect(fd, it.addressOf(0).reinterpret(), to.bytes.size.convert()) == 0 }
        return if (connected) tcpAddressOf(fd, peer = false) else null
    } finally {
        close(fd)
    }
}
