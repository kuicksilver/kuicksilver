// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectInterest
import io.ktor.network.selector.Selectable
import io.ktor.network.selector.SelectorManager
import io.ktor.network.selector.SelectorManagerSupport
import io.ktor.network.sockets.ServerSocket
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeout
import java.nio.channels.ClosedSelectorException
import java.nio.channels.ServerSocketChannel
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * NIO closes the descriptor of a channel its selector knows with the next selection only: [closeAndJoin] of a listener that
 * waited for a connection returns after that selection, not once the close was asked for.
 */
class NioListenerReleaseTest {
    /** A listener on [selector], and its channel, whose accept waited, so that the selector knows the channel ([accepts] has it). */
    private suspend fun listenerThatWaited(
        selector: SelectorManager,
        accepts: CompletableDeferred<ServerSocketChannel>,
    ): Pair<ServerSocket, ServerSocketChannel> =
        coroutineScope {
            val listener = bindTcp(selector, "127.0.0.1", 0)
            val accepting = async(start = CoroutineStart.UNDISPATCHED) { runCatching { listener.accept() } }
            val channel = accepts.await()
            withTimeout(10.seconds) { while (!channel.isRegistered) kotlinx.coroutines.yield() }
            accepting.cancelAndJoin()
            listener to channel
        }

    @Test fun negative_theWaitDoesNotEndBeforeTheSelectionThatReleasesTheListener(): Unit =
        runBlocking {
            val real = SelectorManager(Dispatchers.IO)
            val accepts = CompletableDeferred<ServerSocketChannel>()
            val asked = CompletableDeferred<Unit>()
            val go = CompletableDeferred<Unit>()
            val holding =
                object : SelectorManager by real {
                    override suspend fun select(
                        selectable: Selectable,
                        interest: SelectInterest,
                    ) {
                        (selectable.channel as? ServerSocketChannel)?.let { accepts.complete(it) }
                        if (interest == SelectInterest.WRITE) {
                            asked.complete(Unit)
                            go.await()
                        }
                        real.select(selectable, interest)
                    }
                }
            try {
                val (listener, channel) = listenerThatWaited(holding, accepts)
                val closing = async(start = CoroutineStart.UNDISPATCHED) { listener.closeAndJoin() }
                withTimeout(10.seconds) { asked.await() }
                assertFalse(closing.isCompleted, "the wait ended before the selection")
                go.complete(Unit)
                withTimeout(10.seconds) { closing.await() }
                assertTrue(!channel.isOpen && !channel.isRegistered, "the listener is still the selector's")
            } finally {
                real.close()
            }
        }

    /**
     * Closes a listener that waited for a connection on a selector that answers the release's first selection with [first]
     * alone, the others itself; returns the failures of those others (null: selected), once the listener was released.
     */
    private suspend fun closeOn(first: suspend (SelectorManager, Selectable) -> Unit): List<Throwable?> {
        val real = SelectorManager(Dispatchers.IO)
        val accepts = CompletableDeferred<ServerSocketChannel>()
        var asked = 0
        val answers = ArrayList<Throwable?>()
        val selector =
            object : SelectorManager by real {
                override suspend fun select(
                    selectable: Selectable,
                    interest: SelectInterest,
                ) {
                    (selectable.channel as? ServerSocketChannel)?.let { accepts.complete(it) }
                    if (interest != SelectInterest.WRITE) return real.select(selectable, interest)
                    if (++asked == 1) return first(real, selectable)
                    runCatching { real.select(selectable, interest) }.also { answers += it.exceptionOrNull() }.getOrThrow()
                }
            }
        try {
            val (listener, channel) = listenerThatWaited(selector, accepts)
            withTimeout(30.seconds) { listener.closeAndJoin() }
            assertTrue(!channel.isOpen && !channel.isRegistered, "the listener is still the selector's")
            return answers
        } finally {
            real.close()
        }
    }

    /**
     * ktor's selection loop can end without an answer for a wait that was being queued as the selector closed (a slot of its
     * queue is taken before it is filled, and the loop takes an unfilled one for the queue's end): the selection is asked for
     * again, and a closed selector refuses that one at once. Before, a listener's release, and with it a stopping server,
     * waited out the bound of the first (5 s).
     */
    @Test fun negative_aSelectionTheClosingSelectorNeverAnswersIsAskedForAgain(): Unit =
        runBlocking {
            val answers =
                closeOn { real, waker ->
                    real.close()
                    // the wait stands among the waker's, as ktor leaves it
                    suspendCancellableCoroutine { waker.suspensions.addSuspension(SelectInterest.WRITE, it) }
                }
            assertIs<ClosedSelectorException>(answers.single(), "the second selection's answer")
        }

    /** The selector's own end reaches a wait as a cancellation, which is not the waiter's: the release goes on to its end. */
    @Test fun negative_theClosingSelectorsCancellationDoesNotEndTheWaitForTheRelease(): Unit =
        runBlocking {
            val answers =
                closeOn { real, _ ->
                    real.close()
                    throw SelectorManagerSupport.ClosedSelectorCancellationException()
                }
            assertEquals(emptyList(), answers, "selections asked for after the selector's end")
        }
}
