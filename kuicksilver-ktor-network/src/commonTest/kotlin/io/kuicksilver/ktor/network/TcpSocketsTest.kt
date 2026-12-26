// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.ServerSocket
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import kotlinx.io.readByteArray
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

// Every test selector of this module runs on Dispatchers.IO, as ktor-network wants it: an ActorSelectorManager blocks its
// thread in select() (up to 500 ms) while a read is pending, and on Dispatchers.Default (two threads on a two-core device,
// the CI emulators) a few of them starve the TLS pumps and the other coroutines that run there.

/**
 * The engines' TCP sockets ([connectTcp], [bindTcp]) bind and connect the exact address: a listener on `::1` listens on
 * `::1` only, and a connect goes to exactly the address asked for.
 */
class TcpSocketsTest {
    private fun tcpTest(block: suspend (SelectorManager) -> Unit) =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                withTimeout(30.seconds) { block(selector) }
            } finally {
                selector.close()
            }
        }

    /** A listener on `::1`, or null (and a note) where the host has no IPv6 loopback. */
    private suspend fun ipv6Listener(selector: SelectorManager): ServerSocket? =
        runCatching { bindTcp(selector, "::1", 0) }.getOrElse {
            println("skipped: needs an IPv6 loopback ($it)")
            null
        }

    /** The system's own refusal of a loopback port nobody listens on, whatever its text (Windows has another one). */
    @Test fun aRefusedConnectIsAnAnswer() =
        tcpTest { selector ->
            val closed = bindTcp(selector, "127.0.0.1", 0).let { s -> s.boundPort.also { s.closeAndJoin() } }
            val e = assertFailsWith<IOException> { connectTcpAddress(selector, TcpAddress(byteArrayOf(127, 0, 0, 1), closed)).close() }
            assertTrue(refusedByPeer(e), "$e, caused by ${e.cause}")
        }

    @Test fun negative_anUnreachableNetworkIsNoAnswer() {
        assertTrue(refusedByPeer(IOException("Failed to connect to 192.0.2.1:1.", IllegalStateException("Connection refused"))))
        assertFalse(refusedByPeer(IOException("Network is unreachable")))
        assertFalse(refusedByPeer(IOException()))
    }

    private val ServerSocket.boundPort: Int get() = (localAddress as InetSocketAddress).port

    /** Sends [payload] over [client] (then half-closes it) and returns what the accepted end of [server] read. */
    private suspend fun transfer(
        server: ServerSocket,
        client: Socket,
        payload: ByteArray,
    ): Pair<Socket, ByteArray> =
        coroutineScope {
            val accepted = async { server.accept() }
            val out = client.openWriteChannel()
            out.writeFully(payload)
            out.flushAndClose()
            val peer = accepted.await()
            peer to peer.openReadChannel().readBuffer().readByteArray()
        }

    /** A listener on the wildcard [host] at a port no socket held on 127.0.0.1 (tools/check/wildcard-binds.py says why). */
    private suspend fun everyInterfaceListener(
        selector: SelectorManager,
        host: String,
    ): ServerSocket {
        repeat(16) {
            val free = bindTcp(selector, "127.0.0.1", 0)
            val port = free.boundPort
            free.close()
            runCatching { bindTcp(selector, host, port) }.onSuccess { return it }
        }
        throw AssertionError("no wildcard port free on 127.0.0.1 after 16 tries")
    }

    /**
     * `0.0.0.0` is every IPv4 address and no IPv6 one, on every platform (the JDK's plain channel is dual-stack there); `::` is
     * both. An IPv6 client connects first, or tries to: what the listener then accepts first tells whether it reached it.
     */
    @Test fun everyIpv4AddressTakesNoIpv6Client() =
        tcpTest { selector ->
            ipv6Listener(selector)?.close() ?: return@tcpTest
            for ((host, first) in listOf("0.0.0.0" to "127.0.0.1", "::" to "::1")) {
                val server = everyInterfaceListener(selector, host)
                val clients =
                    listOf("::1", "127.0.0.1").associateWith {
                        runCatching { connectTcp(selector, InetSocketAddress(it, server.boundPort)) }.getOrNull()
                    }
                val accepted = server.accept()
                val expected = assertNotNull(clients[first]).localAddress as InetSocketAddress
                assertEquals(expected.port, (accepted.remoteAddress as InetSocketAddress).port, host)
                (clients.values + accepted).forEach { it?.close() }
                server.close()
            }
        }

    @Test fun connectReachesTheIpv6Listener() =
        tcpTest { selector ->
            val server = ipv6Listener(selector) ?: return@tcpTest
            server.use {
                val payload = ByteArray(300_000) { i -> (i * 31).toByte() }
                val client = connectTcp(selector, InetSocketAddress("::1", server.boundPort))
                client.use {
                    val (peer, received) = transfer(server, client, payload)
                    peer.use { assertContentEquals(payload, received) }
                }
            }
        }

    @Test fun bracketedLiteralConnects() =
        tcpTest { selector ->
            val server = ipv6Listener(selector) ?: return@tcpTest
            server.use {
                connectTcp(selector, InetSocketAddress("[::1]", server.boundPort)).use { client ->
                    transfer(server, client, byteArrayOf(1, 2, 3)).first.close()
                }
            }
        }

    @Test fun ipv4WorksAsBefore() =
        tcpTest { selector ->
            bindTcp(selector, "127.0.0.1", 0).use { server ->
                connectTcp(selector, InetSocketAddress("127.0.0.1", server.boundPort)).use { client ->
                    val (peer, received) = transfer(server, client, "hello".encodeToByteArray())
                    peer.use { assertEquals("hello", received.decodeToString()) }
                }
            }
        }

    /**
     * A listener on `::1` and a decoy listener of ours on 127.0.0.1 at the same port number, or null where the host has no
     * IPv6 loopback. The negative tests below connect to 127.0.0.1 on the listener's port: with nothing of ours there, any
     * other process listening on that number answered and failed them; with the decoy they own the address they connect to.
     * The attempts alternate which side binds a free port, the other taking the number, a new pair when that is taken:
     * one order only can keep landing on taken twins where the OS hands out free ports one after the other (Windows).
     * Only a failure that may be a taken port is retried.
     */
    private suspend fun ipv6ListenerWithIpv4Decoy(selector: SelectorManager): Pair<ServerSocket, ServerSocket>? {
        ipv6Listener(selector)?.close() ?: return null
        var last: Throwable? = null
        repeat(20) { attempt ->
            val (freeHost, twinHost) = if (attempt % 2 == 0) "127.0.0.1" to "::1" else "::1" to "127.0.0.1"
            val free = bindTcp(selector, freeHost, 0)
            try {
                val twin = bindTcp(selector, twinHost, free.boundPort)
                return if (attempt % 2 == 0) twin to free else free to twin
            } catch (e: kotlinx.coroutines.CancellationException) {
                runCatching { free.close() }
                throw e
            } catch (e: Throwable) {
                runCatching { free.close() }.exceptionOrNull()?.let(e::addSuppressed)
                // a taken port only (no common type: BindException, PosixException, IOException); a refusal fails at once
                if (e is IllegalArgumentException || e is IllegalStateException) throw e
                last = e
            }
        }
        throw IllegalStateException("no port free on both 127.0.0.1 and ::1 after 20 attempts", last)
    }

    /** [address] on the listener's port reached our decoy and not the `::1` listener. */
    private suspend fun assertReachesTheDecoyOnly(
        selector: SelectorManager,
        address: String,
    ) {
        val (server, decoy) = ipv6ListenerWithIpv4Decoy(selector) ?: return
        server.use {
            decoy.use {
                connectTcp(selector, InetSocketAddress(address, server.boundPort)).use {
                    withTimeout(5.seconds) { decoy.accept() }.close()
                    val reached = withTimeoutOrNull(300.milliseconds) { server.accept() }
                    reached?.close()
                    assertNull(reached, "a connect to $address:${server.boundPort} reached the listener on ::1")
                }
            }
        }
    }

    /** Another address of this host (IPv4 loopback) on the port of the `::1` listener is not that listener. */
    @Test fun negative_ipv6ListenerDoesNotAcceptIpv4() = tcpTest { selector -> assertReachesTheDecoyOnly(selector, "127.0.0.1") }

    /** A connect goes to the address asked for: `::ffff:127.0.0.1` (our IPv4 decoy) never reaches the `::1` listener. */
    @Test fun negative_connectToAnotherIpv6AddressDoesNotReachTheListener() =
        tcpTest { selector -> assertReachesTheDecoyOnly(selector, "::ffff:127.0.0.1") }

    /** An IPv4-mapped literal reaches the IPv4 listener (as on the JVM), also on Windows, whose IPv6 sockets are IPv6-only. */
    @Test fun ipv4MappedLiteralReachesTheIpv4Listener() =
        tcpTest { selector ->
            bindTcp(selector, "127.0.0.1", 0).use { server ->
                connectTcp(selector, InetSocketAddress("::ffff:127.0.0.1", server.boundPort)).use { client ->
                    val (peer, received) = transfer(server, client, byteArrayOf(42))
                    peer.use { assertContentEquals(byteArrayOf(42), received) }
                }
            }
        }

    /**
     * A connect that fails throws (an IOException naming the address) instead of returning a socket. Port 0 fails at once on
     * every platform; a just-closed port is no test on Windows, where a listener stays open until the selector has closed it.
     */
    @Test fun failedConnectThrows() =
        tcpTest { selector ->
            assertFailsWith<IOException> { connectTcp(selector, InetSocketAddress("127.0.0.1", 0)).close() }
        }
}
