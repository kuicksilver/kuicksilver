// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.isClosed
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A socket whose ktor-network selector closed under it, while its owner still runs: every wait on that selector ends with
 * an IOException, as on a closed socket, and the listener closes. ktor's `ActorSelectorManager` (3.6.1) resumes a wait
 * that was registered with `ClosedSelectorCancellationException`, a CancellationException that is not the waiter's own (the
 * waiting coroutine ended as cancelled, silently), and answers a wait that comes after the close with
 * `java.nio.channels.ClosedSelectorException`, an IllegalStateException: the engine's accept loop rethrew it and nothing
 * handled it, which killed the Android process (CI 19, API 24).
 */
class SelectorClosedTest {
    private fun newSelector(job: Job) = engineSelector(Dispatchers.IO + job)

    @Test fun negative_anAcceptAfterTheSelectorClosedFailsWithAnIOExceptionAndClosesTheListener(): Unit =
        runBlocking {
            val job = Job()
            val selector = newSelector(job)
            val server = bindTcp(selector, "127.0.0.1", 0)
            try {
                selector.close()
                // no client waits: the accept goes to the selector, whose queue the close shut at once
                val failure = withTimeout(10.seconds) { runCatching { server.accept() }.exceptionOrNull() }
                assertIs<IOException>(failure, "the accept's failure")
                assertTrue(server.isClosed, "the listener of a closed selector stays open")
            } finally {
                server.close()
                job.cancel()
            }
        }

    @Test fun negative_aListenerBoundOnAClosedSelectorFailsItsAcceptWithAnIOException(): Unit =
        runBlocking {
            val job = Job()
            val selector = newSelector(job)
            selector.close()
            // binding needs no selection: it succeeds, and the first accept that waits finds the selector closed
            val server = bindTcp(selector, "127.0.0.1", 0)
            try {
                val failure = withTimeout(10.seconds) { runCatching { server.accept() }.exceptionOrNull() }
                assertIs<IOException>(failure, "the accept's failure")
                assertTrue(server.isClosed, "the listener of a closed selector stays open")
            } finally {
                server.close()
                job.cancel()
            }
        }

    @Test fun anAcceptOnAListenerClosedBeforeItsSelectorFailsWithAnIOException(): Unit =
        runBlocking {
            val job = Job()
            val selector = newSelector(job)
            val server = bindTcp(selector, "127.0.0.1", 0)
            try {
                server.close()
                selector.close()
                val failure = withTimeout(10.seconds) { runCatching { server.accept() }.exceptionOrNull() }
                assertIs<IOException>(failure, "the accept's failure")
            } finally {
                job.cancel()
            }
        }

    @Test fun negative_anAcceptWaitingWhenTheSelectorClosesFailsWithAnIOException(): Unit =
        runBlocking {
            val job = Job()
            val selector = newSelector(job)
            val server = bindTcp(selector, "127.0.0.1", 0)
            try {
                coroutineScope {
                    // started undispatched: it has published its interest when async returns
                    val accept = async(Dispatchers.IO, start = CoroutineStart.UNDISPATCHED) { runCatching { server.accept() } }
                    selector.close()
                    val failure = withTimeout(10.seconds) { accept.await() }.exceptionOrNull()
                    assertIs<IOException>(failure, "the waiting accept's failure")
                    assertTrue(server.isClosed, "the listener of a closed selector stays open")
                }
            } finally {
                server.close()
                job.cancel()
            }
        }

    @Test fun negative_anAcceptWhoseOwnJobIsCancelledStaysACancellation(): Unit =
        runBlocking {
            val job = Job()
            // the waiter's job before the selector, as the engine has them (its listener's job, then its selector): a cancel
            // of their scope reaches the waiter first, then closes the selector
            val owner = Job(job)
            val selector = newSelector(job)
            val server = bindTcp(selector, "127.0.0.1", 0)
            try {
                // the selector's own scope cancelled: the selector closes with it, and so does the waiting accept, as the
                // cancellation it is (the engine's stop), not as a failure of the listener
                val accept =
                    kotlinx.coroutines.CoroutineScope(Dispatchers.IO + owner).async(start = CoroutineStart.UNDISPATCHED) {
                        server.accept()
                    }
                job.cancel()
                val failure = withTimeout(10.seconds) { runCatching { accept.await() }.exceptionOrNull() }
                assertIs<kotlinx.coroutines.CancellationException>(failure, "the cancelled accept's end")
            } finally {
                server.close()
                job.cancel()
            }
        }

    @Test fun negative_aReadWaitingWhenTheSelectorClosesFailsTheChannelWithAnIOException(): Unit =
        runBlocking {
            val job = Job()
            val selector = newSelector(job)
            val server = bindTcp(selector, "127.0.0.1", 0)
            val port = (server.localAddress as InetSocketAddress).port
            var client: Socket? = null
            var accepted: Socket? = null
            try {
                coroutineScope {
                    val a = async(Dispatchers.IO) { server.accept() }
                    client = withTimeout(10.seconds) { connectTcp(selector, InetSocketAddress("127.0.0.1", port), 0) }
                    accepted = withTimeout(10.seconds) { a.await() }
                }
                val input = accepted!!.openReadChannel()
                val output = client!!.openWriteChannel()
                output.writeFully(byteArrayOf(1))
                output.flush()
                val b = ByteArray(8)
                // one byte read: the read loop runs, and waits on the selector for the next
                withTimeout(10.seconds) { check(input.readAvailable(b) == 1) }
                selector.close()
                val failure =
                    withTimeout(10.seconds) { runCatching { while (input.readAvailable(b) >= 0) { } }.exceptionOrNull() }
                assertTrue(failure != null || input.closedCause != null, "the read side ended cleanly: the peer sent no end")
                val cause = failure ?: input.closedCause
                assertFalse(cause is kotlinx.coroutines.CancellationException, "the read side's failure: $cause")
                assertTrue(cause is IOException || cause?.cause is IOException, "the read side's failure: $cause")
            } finally {
                runCatching { client?.close() }
                runCatching { accepted?.close() }
                server.close()
                job.cancel()
            }
        }

    @Test fun negative_aConnectAfterTheSelectorClosedFailsWithAnIOException(): Unit =
        runBlocking {
            val job = Job()
            val selector = newSelector(job)
            val listenerSelector = SelectorManager(Dispatchers.IO)
            val server = bindTcp(listenerSelector, "127.0.0.1", 0)
            val port = (server.localAddress as InetSocketAddress).port
            try {
                selector.close()
                // a loopback connect may complete at once, without the selector: then it is a socket, never an
                // IllegalStateException
                val outcome = withTimeout(10.seconds) { runCatching { connectTcp(selector, InetSocketAddress("127.0.0.1", port), 0) } }
                outcome.getOrNull()?.close()
                outcome.exceptionOrNull()?.let { assertIs<IOException>(it, "the connect's failure") }
            } finally {
                server.close()
                listenerSelector.close()
                job.cancel()
            }
        }
}
