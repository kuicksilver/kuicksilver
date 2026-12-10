// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.ServerSocket
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/**
 * What the engines' TCP socket promises on every platform, run against each actual (the JVM's `KslNioSocket`, Kotlin/Native's
 * socket): the two are separate implementations of one contract, and a behaviour fixed in one stayed broken in the other
 * until it was found again. A rule both must keep belongs here, not in a platform's own tests.
 */
class TcpSocketContractTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun ServerSocket.port() = (localAddress as InetSocketAddress).port

    private fun pair(block: suspend CoroutineScope.(client: Socket, peer: Socket) -> Unit) =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            val server = bindTcp(selector, "127.0.0.1", 0)
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            try {
                val accepted = scope.async { server.accept() }
                val client = connectTcp(selector, InetSocketAddress("127.0.0.1", server.port()))
                val peer = withTimeout(10.seconds) { accepted.await() }
                try {
                    scope.block(client, peer)
                } finally {
                    client.close()
                    peer.close()
                }
            } finally {
                scope.cancel()
                server.close()
                selector.close()
            }
        }

    /** A close with [bound] under a writer whose peer reads nothing: how long until the socket and its descriptor are gone. */
    private fun closeUnderAFullConnection(bound: (Socket) -> Unit): Duration {
        var took = Duration.ZERO
        pair { client, peer ->
            bound(client)
            val out = client.openWriteChannel(autoFlush = true)
            val writer = fillUntilStuck(out) { kernelBufferBytes(client, peer) } // the peer never reads
            val started = TimeSource.Monotonic.markNow()
            client.close()
            val released = withTimeoutOrNull(20.seconds) { client.socketContext.join() }
            assertNotNull(released, "close() did not release the socket although its bound passed: the peer never reads")
            withTimeout(10.seconds) { awaitDescriptorClosed(client) }
            took = started.elapsedNow()
            assertNotNull(withTimeout(10.seconds) { writer.await() }, "the application's write ended with a failure")
        }
        return took
    }

    /**
     * [Socket.close] lets what is queued drain for the socket's close bound and then drops the rest: a peer that stopped
     * reading must not hold the socket, its descriptor and its coroutines for as long as it likes.
     */
    @Test fun negative_aCloseIsBoundedWhileThePeerDoesNotRead() {
        val took = closeUnderAFullConnection { it.setCloseTimeout(300.milliseconds) }
        assertTrue(took >= 250.milliseconds, "the drain was given its bound ($took)")
    }

    /** A socket [connectTcp] made starts with the 3 s bound the engines' clients rely on. */
    @Test fun negative_aConnectedSocketsCloseIsBoundedByDefault() {
        val took = closeUnderAFullConnection { }
        assertTrue(took >= 2.seconds, "about the 3 s default ($took)")
    }

    /** A bound set after the close began does not replace the one that close started with; one set before it does. */
    @Test fun aLaterBoundReplacesAnEarlierOne() {
        val took =
            closeUnderAFullConnection {
                it.setCloseTimeout(null)
                it.setCloseTimeout(200.milliseconds)
            }
        assertTrue(took < 15.seconds, "$took")
    }

    /**
     * A read loop cancelled on its own, without a close or an abort of the socket, fails the application's read channel
     * with a cancellation after what was received before it: never a clean end, which the peer did not send.
     */
    @Test fun negative_aReadLoopCancelledOnItsOwnFailsTheReadSide() =
        pair { client, peer ->
            val out = peer.openWriteChannel(autoFlush = true)
            out.writeFully("hello".encodeToByteArray())
            out.flush()
            val inbound = ByteChannel()
            val loop = client.attachForReading(inbound)
            val b = ByteArray(64)
            var read = 0
            withTimeout(10.seconds) { while (read < 5) read += inbound.readAvailable(b, read, b.size - read).also { check(it >= 0) } }
            loop.job.cancel()
            val failure =
                withTimeout(10.seconds) {
                    runCatching {
                        var n = 0
                        while (n >= 0) n = inbound.readAvailable(b, 0, b.size)
                    }.exceptionOrNull()
                }
            // ktor-io answers a read of a channel closed with a cause with -1 or with the cause, by timing: the cause tells
            val cause = inbound.closedCause
            assertTrue(failure != null || cause != null, "the read side of a cancelled read loop ended cleanly")
            assertIs<CancellationException>(cause, "the read side's cause")
        }

    /**
     * A close racing an attach (a pool or a server closing a connection from one coroutine while another still opens its
     * channels) always ends with the descriptor closed, whichever of the two the other finds done.
     */
    @Test fun negative_aCloseRacingAnAttachReleasesTheDescriptor() =
        repeat(40) { round ->
            pair { client, _ ->
                val closer = launch(Dispatchers.Default) { client.close() }
                val reading = round % 2 == 0
                runCatching { if (reading) client.openReadChannel() else client.openWriteChannel() }
                runCatching { if (reading) client.openWriteChannel() else client.openReadChannel() }
                closer.join()
                assertNotNull(
                    withTimeoutOrNull(10.seconds) { awaitDescriptorClosed(client) },
                    "round $round: the descriptor stayed open after a close that raced an attach",
                )
            }
        }
}
