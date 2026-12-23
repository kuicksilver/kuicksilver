// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, ExperimentalAtomicApi::class)

package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectInterest
import io.ktor.network.selector.Selectable
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.errors.PosixException
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.InternalKuicksilverApi
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** The engines' selector on Kotlin/Native: its rules against a scripted system call, then real sockets. */
class PollSelectorTest {
    /** One poll as the selector asked for it, without its wake-up: what each descriptor is wanted for. */
    private class Asked(
        val wanted: Map<Int, Int>,
        val timeoutMillis: Int,
    )

    /**
     * A system in memory: each descriptor's state is a level the test sets ([set]) and stays until it sets another. A poll
     * waits until something it looks at is ready, a wake-up came or a failure was queued ([fail]); one with a time limit
     * returns with nothing ready soon.
     */
    private class ScriptedPoller(
        override val limit: Int = Int.MAX_VALUE,
        override val hangupEndsWrites: Boolean = true,
        private val withWake: Boolean = true,
    ) : Poller {
        private class State(
            val levels: Map<Int, Int> = emptyMap(),
            val woken: Boolean = false,
            val failures: List<Throwable> = emptyList(),
        )

        override val longestWait: Int get() = -1
        val asked = Channel<Asked>(Channel.UNLIMITED)
        val closed = Channel<Int>(Channel.UNLIMITED)
        private val state = MutableStateFlow(State())
        val wakeClosed = AtomicBoolean(false)
        val lateSignal = AtomicBoolean(false)

        /** Runs once, as the loop has taken a wake-up and not looked at what it was for yet. */
        val onDrain = AtomicReference<(() -> Unit)?>(null)

        fun set(vararg levels: Pair<Int, Int>) = state.update { State(it.levels + levels, it.woken, it.failures) }

        fun fail(e: Throwable) = state.update { State(it.levels, it.woken, it.failures + e) }

        /** The next poll that wants [descriptor], or none of it with [present] false. */
        suspend fun pollWith(
            descriptor: Int,
            present: Boolean = true,
        ): Asked {
            while (true) asked.receive().let { if ((descriptor in it.wanted) == present) return it }
        }

        override fun poll(
            count: Int,
            descriptors: IntArray,
            wanted: IntArray,
            ready: IntArray,
            timeoutMillis: Int,
        ) {
            val sockets = (0 until count).filter { descriptors[it] != WAKE }
            asked.trySend(Asked(sockets.associate { descriptors[it] to wanted[it] }, timeoutMillis))

            // as poll: what is not wanted is not reported, but a hang-up, an error and a bad descriptor always are
            fun State.of(i: Int): Int = (levels[descriptors[i]] ?: 0) and (wanted[i] or POLL_HANGUP or POLL_ERROR or POLL_INVALID)
            val now =
                runBlocking {
                    withTimeoutOrNull(if (timeoutMillis < 0) 60.seconds else 1.milliseconds) {
                        state.first { s -> s.woken || s.failures.isNotEmpty() || sockets.any { s.of(it) != 0 } }
                    }
                } ?: State()
            now.failures.firstOrNull()?.let { e ->
                state.update { State(it.levels, it.woken, it.failures.drop(1)) }
                throw e
            }
            for (i in 0 until count) ready[i] = if (descriptors[i] == WAKE) (if (now.woken) POLL_READ else 0) else now.of(i)
        }

        override fun openWake(): Wake? =
            if (!withWake) {
                null
            } else {
                object : Wake {
                    override val descriptor: Int get() = WAKE

                    override fun signal(): Boolean {
                        if (wakeClosed.load()) lateSignal.store(true)
                        state.update { State(it.levels, true, it.failures) }
                        return true
                    }

                    override fun drain() {
                        state.update { State(it.levels, false, it.failures) }
                        onDrain.exchange(null)?.invoke()
                    }

                    override fun close() = check(wakeClosed.compareAndSet(expectedValue = false, newValue = true)) { "closed twice" }
                }
            }

        override fun close(descriptor: Int) {
            set(descriptor to 0)
            closed.trySend(descriptor)
        }
    }

    private class Fd(
        override val descriptor: Int,
    ) : Selectable

    /** A wait in a scope of its own: one still waiting at the test's end ends with the selector. */
    private fun wait(
        selector: SelectorManager,
        descriptor: Int,
        interest: SelectInterest,
    ): Deferred<Result<Unit>> =
        CoroutineScope(Dispatchers.Unconfined).async(start = CoroutineStart.UNDISPATCHED) {
            runCatching { selector.select(Fd(descriptor), interest) }
        }

    private fun scripted(
        poller: ScriptedPoller,
        onDeath: (Throwable) -> Unit = { throw AssertionError("the loop died", it) },
        block: suspend CoroutineScope.(PollSelector) -> Unit,
    ) = runBlocking {
        val job = Job()
        val selector = PollSelector(Dispatchers.IO + job, onDeath, poller)
        try {
            withTimeout(20.seconds) { block(selector) }
        } finally {
            selector.close()
            job.complete()
            withTimeout(20.seconds) { job.join() } // the loop has ended
        }
        assertFalse(poller.lateSignal.load(), "a closed wake-up was signalled")
    }

    @Test fun aReadyDescriptorEndsTheWaitsItAnswersAndNoOther() {
        val poller = ScriptedPoller()
        scripted(poller) { selector ->
            val read = wait(selector, 7, SelectInterest.READ)
            val write = wait(selector, 7, SelectInterest.WRITE)
            val accept = wait(selector, 8, SelectInterest.ACCEPT)
            while (poller.pollWith(8).wanted[7] != (POLL_READ or POLL_WRITE)) continue
            poller.set(7 to POLL_READ)
            read.await().getOrThrow()
            while (poller.pollWith(8).wanted != mapOf(7 to POLL_WRITE, 8 to POLL_READ)) continue
            assertFalse(write.isCompleted || accept.isCompleted)
            poller.set(7 to POLL_WRITE, 8 to POLL_HANGUP)
            write.await().getOrThrow()
            accept.await().getOrThrow()
        }
    }

    /** An error of the socket is every wait's: each then learns it from its own system call. */
    @Test fun anErrorEndsEveryWaitOfItsSocket() {
        val poller = ScriptedPoller()
        scripted(poller) { selector ->
            val waits = listOf(SelectInterest.READ, SelectInterest.WRITE, SelectInterest.CONNECT).map { wait(selector, 7, it) }
            val close = wait(selector, 7, SelectInterest.CLOSE)
            poller.set(7 to POLL_ERROR)
            for (w in waits) w.await().getOrThrow()
            assertFalse(close.isCompleted, "a wait for the close ends with the close")
        }
    }

    /**
     * On Windows a hang-up lasts from the peer's end of stream on, while a write still waits for room. It must neither end
     * that wait over and over nor turn the loop into a spin: the descriptor is left out of one short poll, then looked at again.
     */
    @Test fun negative_aStateThatEndsNoWaitDoesNotSpin() {
        val poller = ScriptedPoller(hangupEndsWrites = false)
        scripted(poller) { selector ->
            val write = wait(selector, 7, SelectInterest.WRITE)
            poller.pollWith(7)
            poller.set(7 to POLL_HANGUP)
            var without = poller.pollWith(7, present = false)
            repeat(3) {
                // every poll that sees it is followed by a short one that does not
                assertEquals(emptyMap(), without.wanted, "the descriptor is left out")
                assertEquals(HOLD_MILLIS, without.timeoutMillis)
                assertEquals(mapOf(7 to POLL_WRITE), poller.asked.receive().wanted, "and looked at again")
                assertFalse(write.isCompleted, "a write that still waits for room")
                without = poller.asked.receive()
            }
            poller.set(7 to (POLL_HANGUP or POLL_WRITE))
            write.await().getOrThrow()
        }
    }

    /** A socket closes in the loop, after what was asked before: its CLOSE wait ends, its other waits fail, once. */
    @Test fun aClosedSocketsWaitsEndWithItsDescriptor() {
        val poller = ScriptedPoller()
        scripted(poller) { selector ->
            val read = wait(selector, 7, SelectInterest.READ)
            val other = wait(selector, 8, SelectInterest.READ)
            val close = wait(selector, 7, SelectInterest.CLOSE)
            selector.notifyClosed(Fd(7))
            // its number again, on a new socket: that one's wait is not the closed one's
            val next = wait(selector, 7, SelectInterest.READ)
            assertEquals(7, poller.closed.receive())
            close.await().getOrThrow()
            assertIs<IOException>(read.await().exceptionOrNull())
            assertFalse(other.isCompleted || next.isCompleted)
            poller.set(7 to POLL_READ)
            next.await().getOrThrow()
            assertTrue(poller.closed.tryReceive().isFailure, "closed once")
        }
    }

    @Test fun negative_aSocketPastTheLimitFailsAlone() {
        val poller = ScriptedPoller(limit = 3) // the wake-up's descriptor and two sockets
        scripted(poller) { selector ->
            val first = wait(selector, 7, SelectInterest.READ)
            val second = wait(selector, 8, SelectInterest.READ)
            val third = wait(selector, 9, SelectInterest.READ)
            assertIs<IOException>(third.await().exceptionOrNull())
            assertFalse(first.isCompleted || second.isCompleted)
            poller.set(7 to POLL_READ, 8 to POLL_READ)
            first.await().getOrThrow()
            second.await().getOrThrow()
            val again = wait(selector, 9, SelectInterest.READ)
            poller.pollWith(9)
            poller.set(9 to POLL_READ)
            again.await().getOrThrow()
        }
    }

    @Test fun negative_aDescriptorThatIsNotOpenFailsItsWaitAlone() {
        val poller = ScriptedPoller()
        scripted(poller) { selector ->
            val gone = wait(selector, 7, SelectInterest.READ)
            val other = wait(selector, 8, SelectInterest.READ)
            poller.pollWith(8)
            poller.set(7 to POLL_INVALID)
            assertIs<IOException>(gone.await().exceptionOrNull())
            assertFalse(other.isCompleted)
        }
    }

    @Test fun aWaitGivenUpIsNoLongerPolled() {
        val poller = ScriptedPoller()
        scripted(poller) { selector ->
            val given = async(Dispatchers.Unconfined, CoroutineStart.UNDISPATCHED) { selector.select(Fd(7), SelectInterest.READ) }
            poller.pollWith(7)
            given.cancelAndJoin()
            val next = wait(selector, 8, SelectInterest.READ)
            while (poller.pollWith(8).wanted != mapOf(8 to POLL_READ)) continue
            next.cancelAndJoin()
        }
    }

    /** The system short of memory for a moment is not the selector's end. */
    @Test fun aPollThatFailsForAMomentIsTriedAgain() {
        val poller = ScriptedPoller()
        scripted(poller) { selector ->
            val read = wait(selector, 7, SelectInterest.READ)
            poller.pollWith(7)
            repeat(3) { poller.fail(PosixException.forErrno(12, "poll")) }
            repeat(3) { poller.pollWith(7) }
            poller.set(7 to POLL_READ)
            read.await().getOrThrow()
        }
    }

    /** A loop that fails ends like a closed selector, with its cause, and is reported once; no exception leaves it. */
    @Test fun negative_aLoopThatFailsFailsTheWaitsAndIsReported() {
        val poller = ScriptedPoller()
        val deaths = Channel<Throwable>(Channel.UNLIMITED)
        val cause = IllegalStateException("the system call is broken")
        scripted(poller, onDeath = {
            deaths.trySend(it)
            error("onDeath's own failure is dropped")
        }) { selector ->
            val read = wait(selector, 7, SelectInterest.READ)
            poller.pollWith(7)
            poller.fail(cause)
            assertSame(cause, assertIs<SelectorClosedException>(read.await().exceptionOrNull()).cause)
            assertSame(cause, deaths.receive())
            assertSame(cause, assertFailsWith<SelectorClosedException> { selector.select(Fd(7), SelectInterest.READ) }.cause)
            selector.notifyClosed(Fd(7)) // the loop is gone: closed at once
            assertEquals(7, poller.closed.tryReceive().getOrNull())
        }
        assertTrue(deaths.tryReceive().isFailure, "reported once")
    }

    @Test fun negative_aClosedSelectorFailsTheWaitsAndStillClosesDescriptors() {
        val poller = ScriptedPoller()
        scripted(poller) { selector ->
            val read = wait(selector, 7, SelectInterest.READ)
            val close = wait(selector, 8, SelectInterest.CLOSE)
            poller.pollWith(7)
            selector.close()
            selector.close()
            assertNull(assertIs<SelectorClosedException>(read.await().exceptionOrNull()).cause)
            assertIs<SelectorClosedException>(close.await().exceptionOrNull())
            assertFailsWith<SelectorClosedException> { selector.select(Fd(9), SelectInterest.READ) }
            selector.notifyClosed(Fd(8))
            assertEquals(8, poller.closed.receive())
        }
    }

    /** A close or a cancellation right after a wake-up was taken ends the loop: its own signal is not lost to that one. */
    @Test fun negative_anEndAsAWakeUpIsTakenEndsTheSelector() =
        runBlocking {
            for (cancel in listOf(false, true)) {
                val poller = ScriptedPoller()
                val job = Job()
                val selector = PollSelector(Dispatchers.IO + job, null, poller)
                val first = wait(selector, 7, SelectInterest.READ)
                withTimeout(20.seconds) { poller.pollWith(7) }
                poller.onDrain.store { if (cancel) job.cancel() else selector.close() }
                val second = wait(selector, 8, SelectInterest.READ)
                withTimeout(20.seconds) {
                    assertIs<SelectorClosedException>(first.await().exceptionOrNull())
                    assertIs<SelectorClosedException>(second.await().exceptionOrNull())
                    job.complete()
                    job.join()
                }
            }
        }

    /** The scope's cancellation ends the loop, also one that waits in the system call, or that never ran. */
    @Test fun negative_aCancelledScopeEndsTheSelector() =
        runBlocking {
            for (before in listOf(false, true)) {
                val poller = ScriptedPoller()
                val job = Job()
                if (before) job.cancel()
                val selector = PollSelector(Dispatchers.IO + job, { throw AssertionError("a cancellation is no death", it) }, poller)
                val read = wait(selector, 7, SelectInterest.READ)
                if (!before) {
                    withTimeout(20.seconds) { poller.pollWith(7) }
                    job.cancel()
                }
                withTimeout(20.seconds) {
                    assertIs<SelectorClosedException>(read.await().exceptionOrNull())
                    job.join()
                }
                selector.notifyClosed(Fd(7))
                assertEquals(7, poller.closed.tryReceive().getOrNull())
                assertTrue(poller.wakeClosed.load(), "the wake-up is closed")
                assertFalse(poller.lateSignal.load(), "a closed wake-up was signalled")
            }
        }

    /** Without a wake-up the loop looks for new work by itself, in short polls. */
    @Test fun aSystemWithoutAWakeUpIsPolledInShortWaits() {
        val poller = ScriptedPoller(withWake = false)
        scripted(poller) { selector ->
            val read = wait(selector, 7, SelectInterest.READ)
            assertEquals(HOLD_MILLIS, poller.pollWith(7).timeoutMillis)
            poller.set(7 to POLL_READ)
            read.await().getOrThrow()
        }
    }

    /** Many sockets on one selector, each waiting for data at once. */
    @Test fun manySocketsWaitOnOneSelector() =
        runBlocking {
            val deaths = Channel<Throwable>(Channel.UNLIMITED)
            val selector = engineSelector(Dispatchers.IO) { deaths.trySend(it) }
            val sockets = ArrayList<Socket>()
            try {
                withTimeout(60.seconds) {
                    val server = bindTcp(selector, "127.0.0.1", 0)
                    val to = InetSocketAddress("127.0.0.1", (server.localAddress as InetSocketAddress).port)
                    val reads =
                        List(100) {
                            val client = connectTcp(selector, to).also { sockets += it }
                            val accepted = server.accept().also { sockets += it }
                            val input = client.openReadChannel()
                            val read = async(start = CoroutineStart.UNDISPATCHED) { ByteArray(1).also { input.readAvailable(it, 0, 1) }[0] }
                            accepted to read
                        }
                    reads.forEachIndexed {
                        i,
                        (accepted, _),
                        ->
                        accepted.openWriteChannel(autoFlush = true).writeFully(byteArrayOf(i.toByte()))
                    }
                    reads.forEachIndexed { i, (_, read) -> assertEquals(i.toByte(), read.await(), "connection $i") }
                    server.close()
                }
            } finally {
                sockets.forEach { it.close() }
                selector.close()
            }
            assertTrue(deaths.tryReceive().isFailure, "the selection loop died")
        }

    /** A listener whose selector is closed can never accept again: it closes, as on the JVM. */
    @Test fun negative_aListenerOfAClosedSelectorCloses(): Unit =
        runBlocking {
            val selector = engineSelector(Dispatchers.IO)
            val server = bindTcp(selector, "127.0.0.1", 0)
            val accept = async(Dispatchers.Unconfined, CoroutineStart.UNDISPATCHED) { runCatching { server.accept() } }
            selector.close()
            withTimeout(20.seconds) {
                assertIs<SelectorClosedException>(accept.await().exceptionOrNull())
                server.socketContext.join()
                awaitDescriptorClosed(server)
            }
            assertFails { server.accept() }
        }

    private companion object {
        const val WAKE = 1_000_000
    }
}
