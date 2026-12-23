// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.network.sockets.toJavaAddress
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.InternalKuicksilverApi
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.net.SocketException
import java.nio.channels.SocketChannel
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** The JVM listener's own accept: a connection that cannot be set up is closed and passed over, the listener goes on. */
@OptIn(InternalKuicksilverApi::class)
class ListenerAcceptJvmTest {
    private fun test(block: suspend CoroutineScope.(KslNioServerSocket, suspend () -> Socket) -> Unit) =
        runBlocking {
            val selector = engineSelector(Dispatchers.IO)
            val server = bindTcp(selector, "127.0.0.1", 0) as KslNioServerSocket
            val clients = mutableListOf<Socket>()
            try {
                withTimeout(30.seconds) {
                    block(server) {
                        connectTcp(selector, InetSocketAddress("127.0.0.1", (server.localAddress as InetSocketAddress).port))
                            .also { clients += it }
                    }
                }
            } finally {
                clients.forEach { it.close() }
                server.close()
                selector.close()
            }
        }

    private fun Socket.localPort() = (localAddress as InetSocketAddress).port

    private fun Socket.remotePort() = (remoteAddress as InetSocketAddress).port

    @Test fun negative_aConnectionThatCannotBeSetUpIsClosedAndTheNextOneAccepted() =
        test { server, connect ->
            val seen = mutableListOf<SocketChannel>()
            server.acceptedForTest = {
                seen += it
                if (seen.size <= 2) throw SocketException("Invalid argument")
            }
            connect()
            connect()
            val third = connect()
            val accepted = server.accept()
            assertEquals(third.localPort(), accepted.remotePort(), "the connection accepted")
            assertEquals(listOf(false, false, true), seen.map { it.isOpen }, "the refused ones are closed, the accepted one open")
            assertTrue(server.isOpen, "the listener is open")
            accepted.close()
        }

    /** The same when the accept had to wait first. */
    @Test fun negative_aWaitingAcceptPassesOverAConnectionThatCannotBeSetUp() =
        test { server, connect ->
            var seen = 0
            server.acceptedForTest = { if (seen++ == 0) throw java.io.IOException("gone") }
            val accepted = async(start = CoroutineStart.UNDISPATCHED) { server.accept() }
            assertFalse(accepted.isCompleted, "the accept waits")
            connect()
            val second = connect()
            accepted.await().let {
                assertEquals(second.localPort(), it.remotePort())
                it.close()
            }
        }

    @Test fun negative_aFailureThatIsNotTheConnectionsIsThrownAndLeavesNoChannelOpen() =
        test { server, connect ->
            var channel: SocketChannel? = null
            val failure = IllegalStateException("not I/O")
            server.acceptedForTest = {
                channel = it
                throw failure
            }
            connect()
            assertSame(failure, assertFails { server.accept() })
            assertEquals(false, channel?.isOpen, "the channel")
        }

    @Test fun anAcceptGivenUpLeavesTheListenerUsable() =
        test { server, connect ->
            val waiting = async(start = CoroutineStart.UNDISPATCHED) { server.accept() }
            waiting.cancelAndJoin()
            val client = connect()
            val accepted = server.accept()
            assertEquals(client.localPort(), accepted.remotePort())
            accepted.close()
        }

    @Test fun negative_aCloseFailsTheWaitingAccept() =
        test { server, _ ->
            val waiting = async(Dispatchers.Unconfined, CoroutineStart.UNDISPATCHED) { runCatching { server.accept() } }
            server.close()
            assertIs<Throwable>(waiting.await().exceptionOrNull(), "an accept of a closed listener returned")
            assertFails { server.accept() }
        }

    /** The accepted socket answers with both addresses, without Nagle, moves bytes both ways and gives its descriptor up. */
    @Test fun anAcceptedSocketIsAWholeSocket() =
        test { server, connect ->
            var channel: SocketChannel? = null
            server.acceptedForTest = { channel = it }
            val client = connect()
            val accepted = server.accept()
            assertEquals(client.localAddress.toJavaAddress(), accepted.remoteAddress.toJavaAddress())
            assertEquals(client.remoteAddress.toJavaAddress(), accepted.localAddress.toJavaAddress())
            assertEquals(true, channel?.getOption(java.net.StandardSocketOptions.TCP_NODELAY), "TCP_NODELAY")
            val toClient = accepted.openWriteChannel(autoFlush = true)
            val toServer = client.openWriteChannel(autoFlush = true)
            val b = ByteArray(1)
            toClient.writeFully(byteArrayOf(1))
            assertEquals(1, client.openReadChannel().readAvailable(b, 0, 1))
            toServer.writeFully(byteArrayOf(2))
            assertEquals(1, accepted.openReadChannel().readAvailable(b, 0, 1))
            assertEquals(2, b[0])
            accepted.close()
            accepted.close() // twice is once
            accepted.socketContext.join()
            awaitDescriptorClosed(accepted)
        }

    @Test fun aScopedAddressKeepsItsScope() {
        val linkLocal =
            ByteArray(16).also {
                it[0] = 0xfe.toByte()
                it[1] = 0x80.toByte()
                it[15] = 1
            }
        val scoped = java.net.InetSocketAddress(java.net.Inet6Address.getByAddress(null, linkLocal, 7), 443)
        val kept = ktorAddress(scoped).toJavaAddress() as java.net.InetSocketAddress
        assertEquals(7, (kept.address as java.net.Inet6Address).scopeId)
        assertEquals(443, kept.port)
        val plain = java.net.InetSocketAddress(java.net.InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), 80)
        assertEquals(plain, ktorAddress(plain).toJavaAddress())
        assertFails { ktorAddress(null) }
    }
}
