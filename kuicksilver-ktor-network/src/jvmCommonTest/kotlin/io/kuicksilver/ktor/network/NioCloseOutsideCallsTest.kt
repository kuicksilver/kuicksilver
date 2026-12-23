// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.io.ChannelCalls
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The descriptors of the engines' TCP sockets and listeners are closed while no thread is inside a system call on them: a
 * close that meets one is made by the thread that leaves it. Real sockets; the call is held by a hook.
 */
class NioCloseOutsideCallsTest {
    /** Holds the first call of [calls] before it leaves, until [release]. */
    private class Held(
        calls: ChannelCalls,
    ) {
        private val entered = CompletableDeferred<Unit>()
        private val go = CountDownLatch(1)
        private val first = AtomicBoolean(true)

        init {
            calls.insideForTest = {
                if (first.getAndSet(false)) {
                    entered.complete(Unit)
                    check(go.await(30, TimeUnit.SECONDS)) { "the call was never released" }
                }
            }
        }

        suspend fun awaitInside() = withTimeout(10.seconds) { entered.await() }

        fun release() = go.countDown()
    }

    private class Connection(
        val socket: KslNioSocket,
        val peer: KslNioSocket,
    )

    private fun test(block: suspend CoroutineScope.(Connection) -> Unit) =
        listening { server, connect ->
            val peer = connect()
            val socket = server.accept() as KslNioSocket
            try {
                block(Connection(socket, peer))
            } finally {
                socket.abort()
                peer.abort()
            }
        }

    private fun listening(block: suspend CoroutineScope.(KslNioServerSocket, suspend () -> KslNioSocket) -> Unit) =
        runBlocking {
            val selector = engineSelector(Dispatchers.IO)
            val server = bindTcp(selector, "127.0.0.1", 0) as KslNioServerSocket
            try {
                withTimeout(30.seconds) {
                    block(server) {
                        val port = (server.localAddress as InetSocketAddress).port
                        connectTcp(selector, InetSocketAddress("127.0.0.1", port)) as KslNioSocket
                    }
                }
            } finally {
                server.close()
                selector.close()
            }
        }

    /** [close] while the read loop is inside its read: the descriptor stays open under it and closes, with a reset, after it. */
    private fun closesAfterTheRead(close: suspend (Connection, ByteChannel) -> Unit) =
        test { pair ->
            val s = pair.socket
            val held = Held(s.calls)
            val inbound = ByteChannel()
            val outbound = ByteChannel(autoFlush = true)
            try {
                s.attachForReading(inbound)
                held.awaitInside()
                val writer = s.attachForWriting(outbound)
                close(pair, outbound)
                writer.job.join()
                assertTrue(s.isOpen, "the descriptor was closed under a read")
            } finally {
                held.release()
            }
            withTimeout(10.seconds) { awaitDescriptorClosed(s) }
            assertNotNull(
                runCatching { inbound.readAvailable(ByteArray(1), 0, 1) }.exceptionOrNull() ?: inbound.closedCause,
                "the reader took the cut for the end of the stream",
            )
            s.close()
            withTimeout(10.seconds) { s.socketContext.join() }
        }

    @Test fun anAbortUnderAReadClosesTheDescriptorAfterIt() = closesAfterTheRead { pair, _ -> pair.socket.abort() }

    @Test fun abortsAndACloseUnderAReadCloseTheDescriptorAfterIt() =
        closesAfterTheRead { pair, _ ->
            pair.socket.abort()
            pair.socket.close()
            pair.socket.abort()
        }

    @Test fun negative_aCancelledSocketDoesNotCloseTheDescriptorUnderARead() =
        closesAfterTheRead { pair, _ ->
            pair.socket.socketContext.cancel()
        }

    /** The peer's reset fails the writer, which closes the descriptor. */
    @Test fun negative_aFailedWriterDoesNotCloseTheDescriptorUnderARead() =
        closesAfterTheRead { pair, outbound ->
            pair.peer.openReadChannel()
            pair.peer.attachForWriting(ByteChannel())
            pair.peer.abort()
            awaitDescriptorClosed(pair.peer)
            val chunk = ByteArray(1024)
            assertIs<IOException>(runCatching { while (true) outbound.writeFully(chunk, 0, chunk.size) }.exceptionOrNull())
        }

    /** The close a call held back is still a cut's: the peer sees a reset, not the end of the stream. */
    @Test fun negative_aHeldCloseResetsTheConnection() =
        test { pair ->
            val held = Held(pair.socket.calls)
            val fromSocket = pair.peer.openReadChannel()
            try {
                pair.socket.attachForReading(ByteChannel())
                held.awaitInside()
                val writer = pair.socket.attachForWriting(ByteChannel())
                pair.socket.socketContext.cancel()
                writer.job.join()
                assertTrue(pair.socket.isOpen, "the descriptor was closed under a read")
            } finally {
                held.release()
            }
            val end = runCatching { fromSocket.readAvailable(ByteArray(1), 0, 1) }
            assertIs<IOException>(end.exceptionOrNull() ?: fromSocket.closedCause, "the peer read the end of a stream that was cut")
        }

    /** The writer inside its write: the descriptor closes once it has ended. */
    @Test fun anAbortClosesTheDescriptorAfterAWrite() =
        test { pair ->
            val s = pair.socket
            val held = Held(s.calls)
            val outbound = ByteChannel(autoFlush = true)
            try {
                s.attachForWriting(outbound)
                val writing = async(start = CoroutineStart.UNDISPATCHED) { runCatching { outbound.writeFully(ByteArray(1), 0, 1) } }
                held.awaitInside()
                s.abort()
                assertTrue(s.isOpen, "the descriptor was closed under a write")
                held.release()
                writing.await()
            } finally {
                held.release()
            }
            withTimeout(10.seconds) { awaitDescriptorClosed(s) }
            withTimeout(10.seconds) { s.socketContext.join() }
        }

    /** The listener closed while an accept is inside its call: closed after it, and only then released. */
    @Test fun negative_aListenerIsNotClosedUnderAnAccept() =
        listening { server, _ ->
            val held = Held(server.calls)
            try {
                val accepting = async(Dispatchers.IO) { runCatching { server.accept() } }
                held.awaitInside()
                val closing = async(start = CoroutineStart.UNDISPATCHED) { server.closeAndJoin() }
                assertTrue(server.isOpen, "the listener was closed under an accept")
                assertFalse(closing.isCompleted, "released while an accept is inside its call")
                held.release()
                closing.await()
                assertTrue(listenerReleased(server))
                assertIs<IOException>(accepting.await().exceptionOrNull(), "the accept of a closed listener")
            } finally {
                held.release()
            }
        }

    /** A connection the held accept takes is the caller's; the listener closes all the same. */
    @Test fun anAcceptThatMeetsTheCloseReturnsItsConnection() =
        listening { server, connect ->
            val held = Held(server.calls)
            try {
                val peer = connect()
                val accepting = async(Dispatchers.IO) { server.accept() }
                held.awaitInside()
                server.close()
                held.release()
                val accepted = accepting.await() as KslNioSocket
                assertTrue(accepted.isOpen)
                awaitDescriptorClosed(server)
                accepted.close()
                peer.close()
            } finally {
                held.release()
            }
        }
}
