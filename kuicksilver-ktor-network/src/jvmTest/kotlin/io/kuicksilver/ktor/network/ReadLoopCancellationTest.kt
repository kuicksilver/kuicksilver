// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ClosedByteChannelException
import io.ktor.utils.io.WriterJob
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.SessionCache
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CopyableThrowable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A socket's read loop (the TCP socket's and the TLS socket's relay) cancelled on its own, without a close or an abort of
 * the socket, fails the application's read channel with its cancellation, never with a clean end. Ktor's `writer {}`
 * (ktor-io 3.6.1) cancels the channel with the block's failure, or with the job's cancellation, and then closes it: the
 * JobCancellationException is dropped on Android and a JVM without -ea (createCopy() is null), so the reader took this
 * side's cancellation for the peer's FIN. In the debug mode the JVM tests run in, the cause's
 * type tells (a CancellationException that is not copyable); with `-Dkotlinx.coroutines.debug=off` the clean end itself.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class ReadLoopCancellationTest {
    @BeforeTest fun load() {
        KslLoader.ensureLoaded()
        runBlocking { SessionCache.Default.clear() }
    }

    /** Reads [inbound] to its end after its job was cancelled once "hello" arrived: the read's failure, if one threw. */
    private suspend fun cancelAfterHello(
        inbound: ByteReadChannel,
        loop: WriterJob,
    ): Throwable? {
        val b = ByteArray(64)
        var read = 0
        withTimeout(10.seconds) { while (read < 5) read += inbound.readAvailable(b, read, b.size - read).also { check(it >= 0) } }
        loop.job.cancel()
        return withTimeout(10.seconds) {
            runCatching { while (inbound.readAvailable(b, 0, b.size) >= 0) { } }.exceptionOrNull()
        }
    }

    private fun assertKept(
        failure: Throwable?,
        cause: Throwable?,
    ) {
        // ktor-io answers a read of a channel closed with a cause with -1 or with the cause, by timing: the cause is what
        // tells a failed end from a clean one
        assertTrue(failure != null || cause != null, "the read side of a cancelled read loop ended cleanly")
        assertIs<CancellationException>(cause, "the read side's cause")
        assertFalse(cause is CopyableThrowable<*>, "a cause re-created through createCopy(), null outside the debug mode: $cause")
    }

    /** A plain TCP peer that sends "hello" and then holds the connection until the test ends. */
    private suspend fun helloPeer(
        scope: CoroutineScope,
        done: CompletableDeferred<Unit>,
    ): Pair<SelectorManager, Int> {
        val selector = SelectorManager(Dispatchers.IO)
        val server = bindTcp(selector, "127.0.0.1", 0)
        scope.launch {
            try {
                val s: Socket = server.accept()
                try {
                    val w = s.openWriteChannel(autoFlush = true)
                    w.writeFully("hello".encodeToByteArray())
                    w.flush()
                    done.await()
                } finally {
                    s.close()
                }
            } finally {
                server.close()
            }
        }
        return selector to (server.localAddress as InetSocketAddress).port
    }

    @Test fun negative_aCancelledTcpReadLoopFailsTheReadSide(): Unit =
        runBlocking {
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
            val done = CompletableDeferred<Unit>()
            val (selector, port) = helloPeer(scope, done)
            try {
                val c = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                try {
                    val inbound = ByteChannel()
                    val loop = c.attachForReading(inbound)
                    assertKept(cancelAfterHello(inbound, loop), inbound.closedCause)
                } finally {
                    c.close()
                }
            } finally {
                done.complete(Unit)
                withTimeout(10.seconds) { scope.coroutineContext[kotlinx.coroutines.Job]!!.children.forEach { it.join() } }
                scope.cancel()
                selector.close()
            }
        }

    @Test fun negative_aCancelledTlsRelayFailsTheReadSide(): Unit =
        runBlocking {
            val done = CompletableDeferred<Unit>()
            val srv =
                LoopbackServer.start { s ->
                    val w = s.openWriteChannel(autoFlush = true)
                    w.writeFully("hello".encodeToByteArray())
                    w.flush()
                    s.openReadChannel().readAvailable(ByteArray(1), 0, 1) // held until the client goes
                    done.await()
                }
            try {
                val c = withTimeout(20.seconds) { srv.client() }
                try {
                    // the socket's own read channel (a TlsSocket attaches no other); its failure comes under the
                    // ClosedByteChannelException every read past the delivered bytes throws
                    var started: WriterJob? = null
                    c.afterReadRelayStartForTest = { started = it }
                    val inbound = c.openReadChannel()
                    val relay = checkNotNull(started) { "the relay started" }
                    val failure = cancelAfterHello(inbound, relay)
                    assertIs<ClosedByteChannelException>(inbound.closedCause, "the read side's failure")
                    assertKept(failure, inbound.closedCause?.cause)
                } finally {
                    done.complete(Unit)
                    c.close()
                }
            } finally {
                srv.close()
            }
        }
}
