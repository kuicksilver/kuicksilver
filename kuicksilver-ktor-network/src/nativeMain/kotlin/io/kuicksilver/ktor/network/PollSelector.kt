// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectInterest
import io.ktor.network.selector.Selectable
import io.ktor.network.selector.SelectorManager
import io.ktor.utils.io.errors.PosixException
import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.yield
import kotlinx.io.IOException
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.decrementAndFetch
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.time.Duration.Companion.milliseconds

/** The [Poller] bits: what a descriptor is wanted for, and what it is ready for or in. */
internal const val POLL_READ = 1
internal const val POLL_WRITE = 2
internal const val POLL_HANGUP = 4
internal const val POLL_ERROR = 8
internal const val POLL_INVALID = 16

/** The system's side of [PollSelector]: `poll` on POSIX, `WSAPoll` on Windows (tests bring their own). */
internal interface Poller {
    /** The most descriptors one [poll] takes. */
    val limit: Int

    /** The longest wait of a [poll], in milliseconds; -1: until something is ready. */
    val longestWait: Int

    /**
     * Whether a hang-up alone means that a write no longer waits. On POSIX it does: the connection is over, or the peer's
     * end was reported to a read at the same time. Windows reports it from the peer's end of stream on, for as long as the
     * socket lives, while a write may still wait for room.
     */
    val hangupEndsWrites: Boolean

    /**
     * Waits up to [timeoutMillis] (-1: for good) until one of the first [count] of [descriptors] is ready for what it is
     * [wanted] for, or in a state of its own, and sets [ready] of each. Readiness is a level, reported for as long as it
     * lasts. An interrupted wait returns with nothing ready; a failure throws [PosixException].
     */
    fun poll(
        count: Int,
        descriptors: IntArray,
        wanted: IntArray,
        ready: IntArray,
        timeoutMillis: Int,
    )

    /** A new [Wake], or null where none can be had: the selector then looks for new work every [HOLD_MILLIS]. */
    fun openWake(): Wake?

    /** Closes a socket's descriptor. */
    fun close(descriptor: Int) = tcpClose(descriptor)
}

/** What ends a [Poller.poll] from another thread: [descriptor] becomes readable by [signal], until [drain]. */
internal interface Wake {
    val descriptor: Int

    /** False when the signal could not be sent. */
    fun signal(): Boolean

    fun drain()

    fun close()
}

/** `poll` or `WSAPoll`. */
internal expect val systemPoller: Poller

/**
 * A wait on a socket's selector that ended because the selector is closed ([death] null) or its loop failed: an I/O failure
 * of the socket, as on the JVM.
 */
internal class SelectorClosedException(
    death: Throwable?,
) : IOException(
        if (death == null) "the socket's selector is closed" else "the socket's selector is closed: its selection loop failed: $death",
        death,
    )

/** How long the selector leaves a descriptor alone whose state wakes it but ends no wait, and how often it looks without a [Wake]. */
internal const val HOLD_MILLIS = 50

/** How many polls may fail one after the other, 10 ms apart, before the loop gives up: the system may only be short of memory. */
internal const val POLL_FAILURES = 100

/**
 * The engines' selector on Kotlin/Native, over [Poller]: `poll` and `WSAPoll` take a descriptor of any number, as many as
 * [Poller.limit] (the selector's own wake-up included); a socket past that fails alone.
 *
 * One coroutine in [context] owns the waits and polls, on whatever thread it runs; the others hand it commands ([Command]), in
 * order, and wake it. A descriptor is closed there ([notifyClosed]), so its number is not reused while it is polled, and the
 * waits on it that came before end with it. After [close], a cancellation of [context] or the loop's own failure
 * ([onDeath] is told only of that one, after the waits failed) every wait fails with a [SelectorClosedException] and
 * [notifyClosed] closes the descriptor itself.
 */
@OptIn(ExperimentalAtomicApi::class)
internal class PollSelector(
    context: CoroutineContext,
    private val onDeath: ((Throwable) -> Unit)? = null,
    private val poller: Poller = systemPoller,
) : SelectorManager {
    override val coroutineContext: CoroutineContext = context + CoroutineName("selector")

    /** What the loop is asked for, newest first; [Command.Ended] once it takes nothing any more. */
    private val commands = AtomicReference<Command?>(null)
    private val closing = AtomicBoolean(false)

    @kotlin.concurrent.Volatile
    private var death: Throwable? = null
    private val wake: SharedWake? = poller.openWake()?.let { SharedWake(it) }

    /** The waits by descriptor, oldest descriptor first. The loop's own, as all below. */
    private val waits = LinkedHashMap<Int, MutableList<Command.Wait>>()
    private var descriptors = IntArray(16)
    private var wanted = IntArray(16)
    private var ready = IntArray(16)

    /** Descriptors the next poll leaves out: their state woke the last one and ended no wait. */
    private val held = HashSet<Int>()

    init {
        // ATOMIC: in a context cancelled already the loop still runs its end, or a descriptor given to it would stay open
        @OptIn(DelicateCoroutinesApi::class)
        val loop = launch(start = CoroutineStart.ATOMIC) { run() }
        // a cancellation of the context must reach a loop that waits in the system call
        launch(Dispatchers.Unconfined, start = CoroutineStart.UNDISPATCHED) {
            try {
                loop.join()
            } finally {
                wake?.signal()
            }
        }
    }

    override suspend fun select(
        selectable: Selectable,
        interest: SelectInterest,
    ): Unit =
        suspendCancellableCoroutine { continuation ->
            if (closing.load() || !post(Command.Wait(selectable.descriptor, interest, continuation))) {
                continuation.resumeWithException(SelectorClosedException(death))
            }
        }

    override fun notifyClosed(selectable: Selectable) {
        if (!post(Command.Close(selectable.descriptor))) poller.close(selectable.descriptor)
    }

    override fun close() {
        closing.store(true)
        wake?.signal()
    }

    /** Hands [command] to the loop; false once it has ended. */
    private fun post(command: Command): Boolean {
        while (true) {
            val last = commands.load()
            if (last === Command.Ended) return false
            command.previous = last
            if (commands.compareAndSet(last, command)) break
        }
        wake?.signal()
        return true
    }

    private suspend fun run() {
        try {
            loop()
        } catch (_: CancellationException) {
            // the context's: the selector ends with it, as closed
        } catch (e: Throwable) {
            death = e
        }
        end()
        death?.let { e -> runCatching { onDeath?.invoke(e) } }
    }

    private suspend fun loop() {
        var failures = 0
        while (true) {
            // before the commands are taken and the end is looked for: what comes after that signals again
            wake?.rearm()
            if (closing.load()) return
            commands.exchange(null).inOrder().forEach(::apply)
            val count = gather()
            val timeout = if (held.isNotEmpty() || wake == null) HOLD_MILLIS else poller.longestWait
            held.clear()
            yield() // the dispatcher's other work runs, and a cancellation ends the loop
            try {
                poller.poll(count, descriptors, wanted, ready, timeout)
            } catch (e: PosixException) {
                if (++failures >= POLL_FAILURES) throw e
                delay(10.milliseconds)
                continue
            }
            failures = 0
            report(count)
        }
    }

    /** Fills the arrays of the next poll, the wake-up first; returns how many descriptors it takes. */
    private fun gather(): Int {
        var count = 0
        if (wake != null) want(count++, wake.descriptor, POLL_READ)
        val iterator = waits.entries.iterator()
        while (iterator.hasNext()) {
            val (descriptor, list) = iterator.next()
            list.removeAll { !it.continuation.isActive } // given up meanwhile
            if (list.isEmpty()) {
                iterator.remove()
                continue
            }
            var bits = 0
            for (w in list) bits = bits or w.bits
            if (bits == 0 || descriptor in held) continue
            if (count >= poller.limit) {
                fail(list.filter { it.bits != 0 }, IOException("more than ${poller.limit} sockets wait on one selector"))
                list.removeAll { it.bits != 0 }
                continue
            }
            want(count++, descriptor, bits)
        }
        return count
    }

    private fun want(
        at: Int,
        descriptor: Int,
        bits: Int,
    ) {
        if (at == descriptors.size) {
            descriptors = descriptors.copyOf(2 * at)
            wanted = wanted.copyOf(2 * at)
            ready = ready.copyOf(2 * at)
        }
        descriptors[at] = descriptor
        wanted[at] = bits
    }

    /** Ends the waits the last poll answers. */
    private fun report(count: Int) {
        for (i in 0 until count) {
            val state = ready[i]
            if (state == 0) continue
            val descriptor = descriptors[i]
            if (wake != null && i == 0) {
                if (state and POLL_INVALID != 0) throw IOException("the selector's own descriptor $descriptor was closed")
                wake.drain()
                continue
            }
            val list = waits[descriptor] ?: continue
            val done = list.filter { it.endsAt(state) }
            if (done.isEmpty()) held += descriptor
            list.removeAll(done)
            if (state and POLL_INVALID != 0) {
                fail(done, IOException("descriptor $descriptor is not open"))
            } else {
                for (w in done) w.continuation.resume(Unit)
            }
        }
    }

    private fun Command.Wait.endsAt(state: Int): Boolean {
        if (state and (POLL_ERROR or POLL_INVALID) != 0) return bits != 0
        return when (interest) {
            SelectInterest.READ, SelectInterest.ACCEPT -> state and (POLL_READ or POLL_HANGUP) != 0
            SelectInterest.WRITE -> state and (if (poller.hangupEndsWrites) POLL_WRITE or POLL_HANGUP else POLL_WRITE) != 0
            SelectInterest.CONNECT -> state and (POLL_WRITE or POLL_HANGUP) != 0
            SelectInterest.CLOSE -> false
        }
    }

    private fun apply(command: Command) {
        when (command) {
            is Command.Wait -> {
                waits.getOrPut(command.descriptor) { ArrayList(2) } += command
            }

            is Command.Close -> {
                held -= command.descriptor
                poller.close(command.descriptor)
                val list = waits.remove(command.descriptor) ?: return
                for (w in list) {
                    if (w.interest == SelectInterest.CLOSE) w.continuation.resume(Unit)
                }
                fail(list.filter { it.interest != SelectInterest.CLOSE }, IOException("the socket is closed"))
            }

            Command.Ended -> {}
        }
    }

    /** The loop is over: what was handed to it is still closed, every wait fails, and nothing is taken any more. */
    private fun end() {
        commands.exchange(Command.Ended).inOrder().forEach(::apply)
        val left = waits.values.toList()
        waits.clear()
        for (list in left) fail(list, SelectorClosedException(death))
        wake?.release()
    }

    private fun fail(
        list: List<Command.Wait>,
        cause: IOException,
    ) {
        for (w in list) w.continuation.resumeWithException(cause)
    }

    /** What the loop is asked for; a command belongs to one selector, [previous] is set as it is posted. */
    private sealed class Command {
        var previous: Command? = null

        class Wait(
            val descriptor: Int,
            val interest: SelectInterest,
            val continuation: CancellableContinuation<Unit>,
        ) : Command() {
            /** What the descriptor is polled for; 0 for a wait for its close. */
            val bits: Int =
                when (interest) {
                    SelectInterest.READ, SelectInterest.ACCEPT -> POLL_READ
                    SelectInterest.WRITE, SelectInterest.CONNECT -> POLL_WRITE
                    SelectInterest.CLOSE -> 0
                }
        }

        class Close(
            val descriptor: Int,
        ) : Command()

        object Ended : Command()
    }

    /** The commands up to this one, oldest first, unlinked: a wait kept for long keeps no older command alive. */
    private fun Command?.inOrder(): List<Command> {
        val list = ArrayList<Command>()
        var c = this
        while (c != null) {
            list += c
            val previous = c.previous
            c.previous = null
            c = previous
        }
        return list.asReversed()
    }

    /**
     * [wake] shared by the loop and those who signal: closed by the last of them, so that no late signal reaches a descriptor
     * that has its number by then, and signalled once until the loop [rearm]s it.
     */
    private class SharedWake(
        private val wake: Wake,
    ) {
        private val users = AtomicInt(1) // the loop
        private val signalled = AtomicBoolean(false)

        val descriptor: Int get() = wake.descriptor

        fun signal() {
            if (!signalled.compareAndSet(expectedValue = false, newValue = true)) return
            while (true) {
                val n = users.load()
                if (n == 0) return
                if (users.compareAndSet(n, n + 1)) break
            }
            try {
                if (!wake.signal()) rearm()
            } finally {
                release()
            }
        }

        fun rearm() = signalled.store(false)

        fun drain() = wake.drain()

        fun release() {
            if (users.decrementAndFetch() == 0) wake.close()
        }
    }
}
