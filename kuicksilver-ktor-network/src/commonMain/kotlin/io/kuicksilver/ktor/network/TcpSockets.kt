// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.ServerSocket
import io.ktor.network.sockets.Socket
import io.kuicksilver.annotations.InternalKuicksilverApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.StateFlow
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * Opens a TCP connection to [remote]: on the JVM and Android to the one address `java.net.InetSocketAddress` resolves,
 * on Kotlin/Native to each address its host resolves to in turn. The engines' HTTP/1.1 connects use [connectTcpRacing]
 * (Happy Eyeballs) instead.
 *
 * On the JVM and Android this is ktor-network's `aSocket(selector).tcp().connect(remote)`, writing through Kuicksilver's own
 * writer (ktor-network 3.6.0's spun at 100 % CPU while the peer's window was closed, KTOR-9959, fixed in 3.6.1; ours also
 * counts the bytes sent and bounds the close; threat model 3.21). On Kotlin/Native it is a socket of
 * this module on [selector] that connects to the resolved address itself, instead of ktor-network's native connect (Ktor
 * issue KTOR-10017, security, under coordinated disclosure). An IPv4-mapped IPv6 address
 * (`::ffff:a.b.c.d`) is connected over IPv4, as the JVM does. A positive [receiveBufferSize] sets `SO_RCVBUF` before the
 * connect (tests of slow readers bound what the kernel takes for them); 0 keeps the system's default.
 *
 * Closing: the socket's [Socket.close] ends the write channel opened with `openWriteChannel()`. A channel without autoFlush
 * is ended with ktor-io's close(), which sends what was written and not yet flushed but moves the channel's write buffer
 * without a lock: close the socket only after the coroutine that writes that channel has ended (joined, or it is the one
 * closing), or name that coroutine with [guardWriteChannel], which then ends the channel without the move while it runs (a
 * close beside a running write is unsafe; see the Security entry of the changelog). An auto-flushing channel and [abort]
 * never move.
 */
@InternalKuicksilverApi
public expect suspend fun connectTcp(
    selector: SelectorManager,
    remote: InetSocketAddress,
    receiveBufferSize: Int = 0,
): Socket

/**
 * Binds a listening TCP socket on the first address [host] resolves to and [port] (0: the OS picks), for the engines'
 * connectors. On the JVM and Android this is ktor-network's `aSocket(selector).tcp().bind(host, port)`, its accepted sockets
 * writing through Kuicksilver's own writer as [connectTcp]'s do; on Kotlin/Native a
 * socket of this module that binds the exact address (a connector on `::1` listens on `::1` only), instead of ktor-network's
 * native bind (Ktor issue KTOR-10017, security, under coordinated disclosure). On every platform `0.0.0.0` is every IPv4
 * address and no IPv6 one (an AF_INET socket; on Android, whose class library opens none by family, a connection of an IPv6
 * client is closed as it is accepted), and `::` every address of both families.
 *
 * Closing: the socket's [Socket.close] ends the write channel opened with `openWriteChannel()`. A channel without autoFlush
 * is ended with ktor-io's close(), which sends what was written and not yet flushed but moves the channel's write buffer
 * without a lock: close the socket only after the coroutine that writes that channel has ended (joined, or it is the one
 * closing), or name that coroutine with [guardWriteChannel], which then ends the channel without the move while it runs (a
 * close beside a running write is unsafe; see the Security entry of the changelog). An auto-flushing channel and [abort]
 * never move.
 */
@InternalKuicksilverApi
public expect suspend fun bindTcp(
    selector: SelectorManager,
    host: String,
    port: Int,
): ServerSocket

/**
 * Closes this listening socket ([bindTcp]'s) and suspends until the system has closed its descriptor: from then on the port
 * binds again. [ServerSocket.close] alone starts that: the descriptor of a socket its selector knows is closed on the
 * selector's thread. Connections that were accepted are not waited for. The caller bounds the wait.
 */
@InternalKuicksilverApi
public suspend fun ServerSocket.closeAndJoin() {
    close()
    awaitReleased()
}

/** Suspends until the descriptor of this listener, which is closed, is closed in the system ([closeAndJoin]). */
internal expect suspend fun ServerSocket.awaitReleased()

/**
 * Whether a TCP socket can be bound to the IPv6 unspecified address `::` here: false on a host without IPv6 (a kernel with it
 * disabled) or a JVM told to use IPv4 alone (`java.net.preferIPv4Stack`). [bindTcp] on `::` binds a dual-stack socket
 * (`IPV6_V6ONLY` off: the JVM's default on every platform, set explicitly on Kotlin/Native, where Windows defaults to on), so
 * the engines bind a connector without a host there, and `0.0.0.0` where this is false.
 */
@InternalKuicksilverApi
public expect fun ipv6Bindable(): Boolean

/**
 * Sets how long [Socket.close] may let what is queued drain to the peer before it drops the rest and closes the socket (a
 * TCP socket with a reset, so the peer sees that the stream was cut); null: as long as the peer takes. For the engines, which
 * own the bound of the sockets they open: [connectTcp]'s sockets and [Socket.tls] start at 3 s, [bindTcp]'s accepted sockets
 * and [Socket.tlsServer] with none, so a server's close does not cut a slow reader's last response short (whoever accepted
 * the socket bounds it instead). Applies to a [TlsSocket] and to the engines' TCP sockets on every platform. Governs a
 * [Socket.close] not yet started: a close in progress keeps the bound it started with.
 */
@InternalKuicksilverApi
public fun Socket.setCloseTimeout(timeout: Duration?) {
    if (this is TlsSocket) closeTimeout = timeout else setRawCloseTimeout(timeout)
}

internal expect fun Socket.setRawCloseTimeout(timeout: Duration?)

/** The close bound a socket made by [connectTcp] starts with ([setCloseTimeout]). */
internal val CLIENT_CLOSE_TIMEOUT: Duration = 3.seconds

/**
 * A [TlsSocket]'s [Socket.close] sends everything queued and its close_notify, then waits up to 3 s for the peer's
 * close_notify; once [job] completes it stops waiting (also a wait already in progress) and the socket closes. For a
 * stopping server: an HTTP/1.1 client that keeps its idle connection in a pool reads nothing until its next request, so
 * it never answers, and every such connection held the stop for 3 s. RFC 8446 section 6.1 lets the closing side close
 * its read side without the peer's close_notify. No effect on a plain TCP socket, which does not wait for its peer.
 */
@InternalKuicksilverApi
public fun Socket.stopAwaitingPeerCloseOn(job: Job) {
    if (this is TlsSocket) stopAwaitingPeer = job
}

/**
 * Bytes this socket has handed to the kernel so far (of a [TlsSocket], its raw socket's, TLS records included), or null
 * where the socket does not count them (a socket not opened by [connectTcp] or [bindTcp]). An engine watches it to tell
 * a close that drains slowly from one that does not drain at all.
 */
@InternalKuicksilverApi
public val Socket.bytesSent: Long?
    get() = if (this is TlsSocket) rawSocket.rawBytesSent() else rawBytesSent()

internal expect fun Socket.rawBytesSent(): Long?

/**
 * Holds the read side of this platform TCP socket in [hook] once it has read the peer's end of stream, before it asks what
 * that end stands for ([SendFailures]); null removes it (tests: a send that fails in between). No-op on other sockets.
 */
internal expect fun Socket.holdReadEndForTest(hook: (suspend () -> Unit)?)

/** The [SendFailures] of this platform TCP socket, or null for any other socket (tests). */
internal expect fun Socket.sendFailuresForTest(): SendFailures?

/**
 * Runs [hook] in this platform TCP socket's abort once the application's write channel has ended, on the aborting thread:
 * before the abort's close, or after a reset or close that came first. Null removes it (tests: the write loop's end, which
 * that channel's end completes, sends no FIN ahead of the reset). No-op on other sockets.
 */
internal expect fun Socket.afterAbortChannelEndForTest(hook: (() -> Unit)?)

/**
 * Called, when set, by an attach of an engine TCP socket once its loop is the socket's, before it looks at the close flag
 * again (tests: a close that lands inside the attach, on each platform's socket).
 */
internal expect fun Socket.inAttachForTest(hook: (() -> Unit)?)

/** The peer's bytes this platform TCP socket read and dropped ([READ_DROP_LIMIT]), or null for any other socket (tests). */
internal expect fun Socket.inputDroppedForTest(): StateFlow<Long>?

/** Whether this platform TCP socket's write loop (ktor's reader job) has ended, or null for any other socket (tests). */
internal expect fun Socket.writeLoopEndedForTest(): Boolean?
