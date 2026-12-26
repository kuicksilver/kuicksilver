// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.ServerSocket
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.aSocket
import io.kuicksilver.annotations.InternalKuicksilverApi
import kotlinx.coroutines.flow.StateFlow
import java.net.ProtocolFamily
import java.net.StandardProtocolFamily
import java.nio.channels.DatagramChannel
import java.nio.channels.Pipe
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.nio.channels.spi.AbstractSelector
import java.nio.channels.spi.SelectorProvider
import kotlin.time.Duration

// The JDK's sockets carry the full address: ktor-network connects and binds as it is, but writes through KslNioSocket
// (ktor 3.6.0's writer spun at 100 % CPU while a peer's window was closed, KTOR-9959, fixed in 3.6.1; KslNioSocket also counts
// the bytes sent and bounds the close).
@InternalKuicksilverApi
public actual suspend fun connectTcp(
    selector: SelectorManager,
    remote: InetSocketAddress,
    receiveBufferSize: Int,
): Socket {
    require(receiveBufferSize >= 0) { "receiveBufferSize $receiveBufferSize is negative" }
    val socket =
        selectorClosedAsIo(selector) {
            aSocket(selector).tcp().connect(remote) { if (receiveBufferSize > 0) this.receiveBufferSize = receiveBufferSize }
        }
    return KslNioSocket(socket, selector, CLIENT_CLOSE_TIMEOUT)
}

@InternalKuicksilverApi
public actual suspend fun connectTcpAddress(
    selector: SelectorManager,
    address: TcpAddress,
): Socket =
    // a literal: java.net.InetSocketAddress parses it without a lookup
    KslNioSocket(
        selectorClosedAsIo(selector) { aSocket(selector).tcp().connect(InetSocketAddress(address.hostText, address.port)) },
        selector,
        CLIENT_CLOSE_TIMEOUT,
    )

internal actual fun platformResolveTcp(
    name: String,
    port: Int,
    numericHost: Boolean,
): List<TcpAddress> {
    // getAllByName parses a host that starts with a hex digit or ':' and contains ':' as an IPv6 literal and fails on an
    // invalid one without a lookup; any other host with a ':' would be looked up, so it is refused here
    if (numericHost && !(name.isNotEmpty() && (name[0] == ':' || Character.digit(name[0], 16) >= 0) && ':' in name)) {
        throw java.net.UnknownHostException("$name: not an IP address literal")
    }
    return java.net.InetAddress.getAllByName(name).map { a ->
        TcpAddress(a.address, port, (a as? java.net.Inet6Address)?.scopeId ?: 0)
    }
}

internal actual fun platformResolveFamily(
    name: String,
    ipv6: Boolean,
): List<TcpAddress> {
    // the JDK opens IPv4 sockets only: an IPv6 address could not be connected to
    if (ipv6 && !platformOpensIpv6()) return emptyList()
    if (!jdkResolverReplaced) kslResolveFamily(name, ipv6)?.let { return it }
    // the application's resolver (or no native library): one lookup answers both families, filtered here
    return platformResolveTcp(name, 0, numericHost = false).filter { it.isIpv6 == ipv6 }
}

internal actual fun platformOpensIpv6(): Boolean = !System.getProperty("java.net.preferIPv4Stack").toBoolean()

/**
 * What `InetAddress` would keep: `networkaddress.cache.ttl` and `networkaddress.cache.negative.ttl` (security properties,
 * or the `sun.net.inetaddr` system properties), 30 s and 10 s by default as the JDK has them; Android keeps 2 s.
 */
internal actual fun platformLookupCacheTtl(): LookupTtl {
    fun read(
        security: String,
        system: String,
        default: Long,
    ): Long =
        try {
            java.security.Security
                .getProperty(security)
                ?.trim()
                ?.toLongOrNull() ?: System.getProperty(system)?.trim()?.toLongOrNull() ?: default
        } catch (_: SecurityException) {
            default
        }
    val android = System.getProperty("java.vm.name").orEmpty().contains("Dalvik", ignoreCase = true)
    return if (android) {
        LookupTtl(2, 2)
    } else {
        LookupTtl(
            read("networkaddress.cache.ttl", "sun.net.inetaddr.ttl", 30),
            read("networkaddress.cache.negative.ttl", "sun.net.inetaddr.negative.ttl", 10),
        )
    }
}

/**
 * Whether the application replaced the JDK's resolver: a hosts file of its own (`jdk.net.hosts.file`) or an
 * `InetAddressResolverProvider` (JDK 18+). Name lookups then go through `InetAddress`, as the application expects.
 */
private val jdkResolverReplaced: Boolean by lazy {
    System.getProperty("jdk.net.hosts.file") != null ||
        try {
            val spi = Class.forName("java.net.spi.InetAddressResolverProvider")
            java.util.ServiceLoader
                .load(spi, ClassLoader.getSystemClassLoader())
                .iterator()
                .hasNext()
        } catch (_: Throwable) {
            false // no such SPI (before JDK 18, Android), or a provider that cannot be loaded: the JDK ignores it too
        }
}

@InternalKuicksilverApi
public actual suspend fun bindTcp(
    selector: SelectorManager,
    host: String,
    port: Int,
): ServerSocket {
    if (!isIpv4Wildcard(host)) return KslNioServerSocket(aSocket(selector).tcp().bind(host, port), selector)
    // the JDK's plain server socket channel is AF_INET6 where the system has IPv6, and on it 0.0.0.0 is :: (sun.nio.ch.Net):
    // 0.0.0.0 would take IPv6 clients too
    val seam = inetProviderForTest
    val inet = if (seam != null) seam(selector.provider) else InetServerProvider.of(selector.provider)
    val listener = aSocket(if (inet == null) selector else InetBinding(selector, inet)).tcp().bind(host, port)
    return KslNioServerSocket(listener, selector, refuseIpv6 = inet == null)
}

/** Whether [host] is every IPv4 address, `0.0.0.0` (a name or a short form that resolves to it included); false when it does not resolve. */
private fun isIpv4Wildcard(host: String): Boolean =
    try {
        val ip = java.net.InetAddress.getByName(host)
        ip is java.net.Inet4Address && ip.isAnyLocalAddress
    } catch (_: java.net.UnknownHostException) {
        false // the bind reports it
    }

/** Tests: [InetServerProvider.of]'s answer (its value null: no such channel here), instead of asking; null asks. */
@Volatile
internal var inetProviderForTest: ((SelectorProvider) -> SelectorProvider?)? = null

/** [selector] with the channel provider a bind is to use: ktor-network opens the listening channel with it. */
private class InetBinding(
    selector: SelectorManager,
    override val provider: SelectorProvider,
) : SelectorManager by selector

/** [base], whose server socket channels are AF_INET. */
internal class InetServerProvider private constructor(
    private val base: SelectorProvider,
    private val openInet: () -> ServerSocketChannel,
) : SelectorProvider() {
    override fun openServerSocketChannel(): ServerSocketChannel = openInet()

    override fun openDatagramChannel(): DatagramChannel = base.openDatagramChannel()

    override fun openDatagramChannel(family: ProtocolFamily): DatagramChannel = base.openDatagramChannel(family)

    override fun openPipe(): Pipe = base.openPipe()

    override fun openSelector(): AbstractSelector = base.openSelector()

    override fun openSocketChannel(): SocketChannel = base.openSocketChannel()

    companion object {
        /**
         * `SelectorProvider.openServerSocketChannel(ProtocolFamily)` (JDK 15 and later), by name because Android's class library
         * does not have it; null there.
         */
        private val openWithFamily: java.lang.reflect.Method? by lazy {
            try {
                SelectorProvider::class.java.getMethod("openServerSocketChannel", ProtocolFamily::class.java)
            } catch (_: NoSuchMethodException) {
                null
            }
        }

        /** [base] with AF_INET server socket channels, or null where it opens none by family. */
        fun of(base: SelectorProvider): SelectorProvider? {
            val method = openWithFamily ?: return null
            val open = {
                try {
                    method.invoke(base, StandardProtocolFamily.INET) as ServerSocketChannel
                } catch (e: java.lang.reflect.InvocationTargetException) {
                    throw e.targetException
                }
            }
            return try {
                open().close()
                InetServerProvider(base, open)
            } catch (_: UnsupportedOperationException) {
                null // a provider of the application's own that knows no families
            }
        }
    }
}

internal actual suspend fun ServerSocket.awaitReleased() {
    if (this is KslNioServerSocket) released()
}

@InternalKuicksilverApi
public actual fun ipv6Bindable(): Boolean =
    try {
        java.nio.channels.ServerSocketChannel
            .open()
            .use { it.bind(java.net.InetSocketAddress(java.net.InetAddress.getByName("::"), 0)) }
        true
    } catch (_: Exception) {
        false // UnsupportedAddressTypeException under preferIPv4Stack, a SocketException where the kernel has no IPv6
    }

internal actual fun Socket.rawBytesSent(): Long? = (this as? KslNioSocket)?.bytesWritten?.get()

internal actual fun Socket.setRawCloseTimeout(timeout: Duration?) {
    if (this is KslNioSocket) closeTimeout = timeout
}

internal actual fun Socket.abortTcp() {
    if (this is KslNioSocket) {
        abort()
    } else {
        close()
        socketContext.cancel()
    }
}

internal actual fun Socket.guardTcpWriteChannel(guard: WriterGuard) {
    if (this is KslNioSocket) writerGuard = guard
}

internal actual fun Socket.holdReadEndForTest(hook: (suspend () -> Unit)?) {
    if (this is KslNioSocket) atReadEndForTest = hook
}

internal actual fun Socket.tcpReadDelivery(): ReadDelivery? = (this as? KslNioSocket)?.readDelivery

internal actual fun Socket.sendFailuresForTest(): SendFailures? = (this as? KslNioSocket)?.sendFailures

internal actual fun Socket.afterAbortChannelEndForTest(hook: (() -> Unit)?) {
    if (this is KslNioSocket) afterAbortChannelEndForTest = hook
}

internal actual fun Socket.inputDroppedForTest(): StateFlow<Long>? = (this as? KslNioSocket)?.inputDropped

internal actual fun Socket.writeLoopEndedForTest(): Boolean? = (this as? KslNioSocket)?.writeLoopEnded

internal actual fun Socket.inAttachForTest(hook: (() -> Unit)?) {
    if (this is KslNioSocket) inAttachForTest = hook
}

/** This address without its port; a link-local IPv6 one keeps its zone, without which the system may know no route to it. */
internal fun TcpAddress.toInetAddress(): java.net.InetAddress =
    if (isIpv6 && scopeId != 0) {
        java.net.Inet6Address.getByAddress(null, bytes, scopeId)
    } else {
        java.net.InetAddress.getByAddress(bytes)
    }

internal actual fun platformSourceAddress(destination: TcpAddress): TcpAddress? =
    java.net.DatagramSocket(null as java.net.SocketAddress?).use { s ->
        // connect only selects the route and the source address (no packet); without one it throws, or stays unconnected
        s.connect(java.net.InetSocketAddress(destination.toInetAddress(), destination.port))
        val local = s.localAddress
        if (!s.isConnected || local == null || local.isAnyLocalAddress) {
            null
        } else {
            TcpAddress(local.address, 0, (local as? java.net.Inet6Address)?.scopeId ?: 0) // a link-local source keeps its zone
        }
    }

internal actual fun hasRefusedCode(e: Throwable): Boolean = false
