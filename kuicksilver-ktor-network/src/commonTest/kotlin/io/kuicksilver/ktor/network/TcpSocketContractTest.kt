// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.ServerSocket
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.io.ConnectionEndedException
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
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
            val selector = engineSelector(Dispatchers.IO)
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
            // the socket's job completes once its loops ended and its descriptor was released
            val released = withTimeoutOrNull(20.seconds) { client.socketContext.join() }
            assertNotNull(released, "close() did not release the socket although its bound passed: the peer never reads")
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
        assertTrue(took >= 300.milliseconds, "the drain was given its bound ($took)")
    }

    /** A socket [connectTcp] made starts with the 3 s bound the engines' clients rely on. */
    @Test fun negative_aConnectedSocketsCloseIsBoundedByDefault() {
        val took = closeUnderAFullConnection { }
        assertTrue(took >= 3.seconds, "the 3 s default ($took)")
    }

    /**
     * The bound that counts is the one in place when the close begins: one set after "none" applies. It is longer than the
     * default, so a drain that lasts that long tells it from the default as well, however slow the host is.
     */
    @Test fun aBoundSetAfterNoneApplies() {
        val took =
            closeUnderAFullConnection {
                it.setCloseTimeout(null)
                it.setCloseTimeout(CLIENT_CLOSE_TIMEOUT + 2.seconds)
            }
        assertTrue(took >= CLIENT_CLOSE_TIMEOUT + 2.seconds, "the drain was given the bound set last ($took)")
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
     * A close that lands inside an attach (a pool or a server closing a connection from one coroutine while another
     * still opens its channels: after the loop became the socket's, before the attach looks at the close flag again)
     * always ends with the socket released: its job complete, both loops ended, the descriptor given up. The attach
     * fails as on a closed socket. [first] attaches the other direction beforehand.
     */
    private fun closeInsideAttach(
        abort: Boolean,
        first: (Socket) -> Unit = {},
        attach: (Socket) -> Unit,
    ) = pair { client, _ ->
        first(client)
        var ran = false
        client.inAttachForTest {
            client.inAttachForTest(null)
            ran = true
            if (abort) client.abort() else client.close()
        }
        assertFailsWith<ConnectionEndedException.LocalClose> { attach(client) }
        assertTrue(ran, "the attach never reached its second look at the close flag")
        assertNotNull(
            withTimeoutOrNull(10.seconds) { client.socketContext.join() },
            "the socket was not released after a close inside an attach",
        )
    }

    @Test fun negative_aCloseInsideAttachForReadingReleasesTheSocket() = closeInsideAttach(abort = false) { it.openReadChannel() }

    @Test fun negative_aCloseInsideAttachForWritingReleasesTheSocket() = closeInsideAttach(abort = false) { it.openWriteChannel() }

    @Test fun negative_anAbortInsideAttachForReadingReleasesTheSocket() = closeInsideAttach(abort = true) { it.openReadChannel() }

    @Test fun negative_anAbortInsideAttachForWritingReleasesTheSocket() = closeInsideAttach(abort = true) { it.openWriteChannel() }

    @Test fun negative_aCloseInsideTheSecondAttachReleasesTheSocket() =
        closeInsideAttach(abort = false, first = { it.openWriteChannel() }) { it.openReadChannel() }

    @Test fun negative_aCloseInsideTheSecondAttachForWritingReleasesTheSocket() =
        closeInsideAttach(abort = false, first = { it.openReadChannel() }) { it.openWriteChannel() }

    /**
     * What ends a connection before it is accepted is that connection's, not the listener's: `accept` goes on to the next.
     */
    @Test fun negative_theAcceptGoesOnPastConnectionsThatAreGone() =
        runBlocking {
            val selector = engineSelector(Dispatchers.IO)
            val server = bindTcp(selector, "127.0.0.1", 0)
            try {
                val to = InetSocketAddress("127.0.0.1", server.port())
                repeat(3) {
                    val gone = connectTcp(selector, to)
                    gone.abort()
                    withTimeout(10.seconds) { awaitDescriptorClosed(gone) }
                }
                val client = connectTcp(selector, to)
                val port = (client.localAddress as InetSocketAddress).port
                withTimeout(10.seconds) {
                    // a system may still hand the others out (Linux does); every accept answers with a connection
                    while (true) {
                        val accepted = server.accept()
                        accepted.close()
                        if ((accepted.remoteAddress as InetSocketAddress).port == port) break
                    }
                }
                client.close()
            } finally {
                server.close()
                selector.close()
            }
        }

    /**
     * The output's channel may be cancelled by someone else than the closer (the handler that writes it, its scope), at any
     * moment around the close: before it, or between the close's look at the writer and the end of the channel ([inClose],
     * the named writer's getter runs there). The close keeps its bound and releases the socket all the same, with a writer
     * that waits on a full connection.
     */
    private fun closeOfOutputAnotherOwnerCancels(
        autoFlush: Boolean,
        inClose: Boolean,
    ) = pair { client, peer ->
        client.setCloseTimeout(200.milliseconds)
        val out = client.openWriteChannel(autoFlush)
        val writer = fillUntilStuck(out) { kernelBufferBytes(client, peer) } // the peer never reads
        val cancelOutput = { out.cancel(CancellationException("the handler was cancelled")) }
        var asked = false
        client.guardWriteChannel(
            writer = {
                asked = true
                if (inClose) cancelOutput()
                null
            },
        )
        if (!inClose) cancelOutput()
        client.close()
        assertNotNull(
            withTimeoutOrNull(10.seconds) { client.socketContext.join() },
            "the socket was not released after a close of output another owner cancelled",
        )
        withTimeout(10.seconds) {
            awaitDescriptorClosed(client)
            writer.await()
        }
        assertEquals(inClose && !autoFlush, asked, "the close looked at the writer")
    }

    @Test fun negative_aCloseAfterAnotherOwnerCancelledTheOutputIsBounded() {
        for (autoFlush in listOf(false, true)) closeOfOutputAnotherOwnerCancels(autoFlush, inClose = false)
    }

    @Test fun negative_aCloseWhileAnotherOwnerCancelsTheOutputIsBounded() {
        for (autoFlush in listOf(false, true)) closeOfOutputAnotherOwnerCancels(autoFlush, inClose = true)
    }

    /** Ending a channel from the socket's close never throws what another owner ended it with. */
    @Test fun aCloseOfACancelledChannelDoesNotThrow() {
        for (autoFlush in listOf(false, true)) {
            for (cause in listOf(null, CancellationException("the handler was cancelled"), IllegalStateException("failed"))) {
                ByteChannel(autoFlush).also { it.cancel(cause) }.closeFromSocketClose(null)
                val inClose = ByteChannel(autoFlush)
                inClose.closeFromSocketClose(WriterGuard({ null.also { _ -> inClose.cancel(cause) } }, null))
            }
        }
    }
}
