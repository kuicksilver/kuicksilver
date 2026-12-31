// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectInterest
import io.ktor.network.selector.Selectable
import io.ktor.network.selector.SelectorManager
import io.ktor.network.selector.SelectorManagerSupport
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.aSocket
import io.ktor.network.sockets.isClosed
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.ClosedSendChannelException
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlinx.io.IOException
import java.nio.channels.ClosedSelectorException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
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
            val ktorServer = aSocket(selector).tcp().bind("127.0.0.1", 0)
            val listener = (ktorServer as Selectable).channel
            val server = KslNioServerSocket(ktorServer, selector)
            try {
                coroutineScope {
                    val accept = async(Dispatchers.IO, start = CoroutineStart.UNDISPATCHED) { runCatching { server.accept() } }
                    // registered with the selector: the selection loop applied the interest, so the close resumes this
                    // wait with ClosedSelectorCancellationException (not the queued or the after-close way)
                    withTimeout(10.seconds) { while (!listener.isRegistered) yield() }
                    selector.close()
                    val failure = withTimeout(10.seconds) { accept.await() }.exceptionOrNull()
                    assertIs<SelectorClosedException>(failure, "the waiting accept's failure")
                    assertIs<SelectorManagerSupport.ClosedSelectorCancellationException>(failure.cause, "the way it ended")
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
                // the read side's failure carries the selector's closure (ktor-io may wrap it once)
                val chain = generateSequence(failure ?: input.closedCause) { it.cause }.take(8).toList()
                assertTrue(chain.any { it is SelectorClosedException }, "the read side's failure: $chain")
            } finally {
                runCatching { client?.close() }
                runCatching { accepted?.close() }
                server.close()
                job.cancel()
            }
        }

    /** A wait ended by [wait] after the waiter's own job was cancelled: its end, as [selectorClosedAsIo] passes it on. */
    private fun ownCancellationOver(wait: Throwable): Throwable? =
        runBlocking {
            val selector = FakeSelector(dead = true) { wait }
            val waiter =
                async(Dispatchers.IO) {
                    selectorClosedAsIo(selector) {
                        coroutineContext[Job]!!.cancel() // the waiter's own cancellation, as the wait ends otherwise
                        throw wait
                    }
                }
            runCatching { waiter.await() }.exceptionOrNull()
        }

    @Test fun negative_theWaitersOwnCancellationWinsOverEveryWayTheSelectorEndsAWait() {
        val ways =
            listOf(
                SelectorManagerSupport.ClosedSelectorCancellationException(),
                ClosedSelectorException(),
                ClosedSendChannelException("selector closed"),
                IllegalStateException("the selection loop failed"),
                kotlinx.coroutines.CancellationException("someone else's"),
            )
        for (w in ways) {
            val end = ownCancellationOver(w)
            assertIs<kotlinx.coroutines.CancellationException>(end, "after ${w::class.simpleName}")
            assertFalse(end === w, "after ${w::class.simpleName}: the wait's own end passed on: $end")
        }
    }

    /** A listener on [selector] (bound for real) and its accept's end. */
    private fun acceptOn(selector: FakeSelector): Pair<Throwable?, Boolean> =
        runBlocking {
            val server = bindTcp(selector, "127.0.0.1", 0)
            try {
                val end = withTimeout(10.seconds) { runCatching { server.accept() }.exceptionOrNull() }
                end to server.isClosed
            } finally {
                server.close()
            }
        }

    @Test fun negative_aSelectionLoopThatDiedFailsTheWaitWithItsCauseAndClosesTheListener() {
        val died = IllegalStateException("the selection loop failed")
        val (end, closed) = acceptOn(FakeSelector(dead = true) { died })
        assertIs<SelectorClosedException>(end, "the accept's failure")
        assertSame(died, end.cause, "the death's cause")
        assertTrue(closed, "the listener of a dead selector stays open")
    }

    @Test fun negative_aForeignCancellationFromADeadSelectorIsAFailureNotASilentEnd() {
        val foreign = kotlinx.coroutines.CancellationException("the selector's scope was cancelled")
        val (end, closed) = acceptOn(FakeSelector(dead = true) { foreign })
        assertIs<SelectorClosedException>(end, "the accept's failure")
        assertSame(foreign, end.cause, "the wait's end")
        assertTrue(closed, "the listener of a dead selector stays open")
    }

    @Test fun aFailedWaitOnALiveSelectorPassesAsItIs() {
        val failed = IllegalStateException("one key failed")
        val (end, closed) = acceptOn(FakeSelector(dead = false) { failed })
        assertSame(failed, end, "the accept's failure")
        assertFalse(closed, "a listener whose selector lives was closed")
    }

    @Test fun negative_aDeathOfTheSelectionLoopIsReportedAndBecomesTheCauseOfLaterFailures() {
        val died = IllegalStateException("the selection loop failed")
        val selector = FakeSelector(dead = true) { if (it == SelectInterest.READ) died else ClosedSelectorException() }
        val reported = mutableListOf<Throwable>()
        keepSelecting(selector) { reported += it }
        assertEquals(listOf<Throwable>(died), reported, "what onDeath was told")
        assertSame(died, selectorDeathCause(selector), "the recorded cause")
        // a later accept meets the closed selector with ClosedSelectorException: its failure names the death
        val (end, closed) = acceptOn(selector)
        assertIs<SelectorClosedException>(end, "the accept's failure")
        assertSame(died, end.cause, "the death's cause")
        assertTrue(end.suppressedExceptions.single() is ClosedSelectorException, "the wait's own end: ${end.suppressedExceptions}")
        assertTrue(closed, "the listener of a dead selector stays open")
    }

    @Test fun theProbeFindsALiveEngineSelectorOpen(): Unit =
        runBlocking {
            val job = Job()
            val selector = newSelector(job)
            try {
                assertFalse(withTimeout(10.seconds) { selectorIsClosed(selector) }, "a live selector probed as closed")
            } finally {
                selector.close()
                job.cancel()
            }
        }

    @Test fun negative_theProbeFindsAClosedEngineSelectorClosed(): Unit =
        runBlocking {
            val job = Job()
            val selector = newSelector(job)
            try {
                selector.close()
                assertTrue(withTimeout(10.seconds) { selectorIsClosed(selector) }, "a closed selector probed as open")
            } finally {
                job.cancel()
            }
        }

    /** The closing selector never answered the probe's wait: the probe asks again and hears that it is closed. */
    @Test fun negative_theProbeFindsASelectorClosedThatLostItsFirstWait(): Unit =
        runBlocking {
            val closed = FakeSelector(dead = true) { ClosedSelectorException() }
            var asked = 0
            val selector =
                object : SelectorManager by closed {
                    override suspend fun select(
                        selectable: Selectable,
                        interest: SelectInterest,
                    ) {
                        if (++asked == 1) awaitCancellation()
                        closed.select(selectable, interest)
                    }
                }
            assertTrue(selectorIsClosed(selector), "a closed selector taken for an open one")
        }

    @Test fun anIllegalArgumentFromAWaitIsNotTakenForAClosedSelector() {
        // a dead fake: a probe would call the selector closed; an address the call refused is about the call
        val refused = java.nio.channels.UnresolvedAddressException()
        val (end, closed) = acceptOn(FakeSelector(dead = true) { refused })
        assertSame(refused, end, "the accept's failure")
        assertFalse(closed, "a listener closed for a failure of the call")
    }

    @Test fun aCloseOfTheSelectorIsNoDeath() {
        val selector = FakeSelector(dead = true) { SelectorManagerSupport.ClosedSelectorCancellationException() }
        val reported = mutableListOf<Throwable>()
        keepSelecting(selector) { reported += it }
        assertEquals(emptyList(), reported, "a close reported as a death")
        assertNull(selectorDeathCause(selector), "a close recorded as a death")
    }

    /**
     * A selector whose every wait ends at once: with [failure]'s answer for the wait's interest when [dead] (a probe's WRITE
     * included), and only the waits other than WRITE (the probe's) when alive; a WRITE wait on a live one is selected at once.
     */
    private class FakeSelector(
        private val dead: Boolean,
        private val failure: (SelectInterest) -> Throwable,
    ) : SelectorManager {
        override val coroutineContext = Dispatchers.IO
        override val provider: java.nio.channels.spi.SelectorProvider =
            java.nio.channels.spi.SelectorProvider
                .provider()

        override fun notifyClosed(selectable: Selectable) {}

        override suspend fun select(
            selectable: Selectable,
            interest: SelectInterest,
        ) {
            if (!dead && interest == SelectInterest.WRITE) return
            throw if (dead && interest == SelectInterest.WRITE) ClosedSelectorException() else failure(interest)
        }

        override fun close() {}
    }
}
