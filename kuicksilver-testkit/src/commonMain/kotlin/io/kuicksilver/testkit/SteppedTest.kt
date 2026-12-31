// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.testkit

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.tls.RuntimeSeams
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Runs [test] with a clock that only it moves ([SteppedTestScope.clock]), for components with real sockets (the Ktor engines):
 * they run on real threads, and their deadlines wait for the test. A test waits for the component to come to a wait
 * (`clock.awaitTimer(5.seconds)`), then lets it pass (`clock.advance(5.seconds)`). Another wait of the component may be as
 * long: where one is, the test first waits for an event only the right one follows (a connection the server took, a hook).
 *
 * Once the clock moved, the component works on its own threads: that something has not happened yet proves nothing right after
 * [SteppedClock.advance]. That a deadline is not shorter is what `awaitTimer` with all of it proves; that it is not longer,
 * the component's end with the clock standing still.
 *
 * QUIC endpoints do not go on it: their pacer needs the time to go on before the next burst leaves, and loss recovery before
 * anything is sent again. The engines keep theirs on real time.
 *
 * The test's own coroutines and whatever it does not give [SteppedTestScope.seams] (the server a client under test talks to)
 * stay on real time: a `delay` in [test] is a real one. After [test] the clock goes on by itself, so that components close.
 *
 * An exception that no one catches in a coroutine of a component, or anywhere in the process, while the test runs fails it. One
 * that comes after the end is reported by the next test that listens (`runTest`), as with any test: a test ends its components.
 *
 * [timeout] is real time, for a test that hangs; the failure lists the timers that were armed. A test whose own thread is blocked
 * is given up after twice that and ten seconds, and fails with its stack (the test runs on a thread of its own).
 *
 * A failed assertion is reported as itself, though the clean-up it unwinds through may wait for a timer that no one moves the clock
 * for any more (a `coroutineScope` whose other coroutine stops a server): the clock goes on by itself from then. So it does at the
 * [timeout], and what a test ends with after that is told with the hang.
 */
public fun steppedTest(
    timeout: Duration = 60.seconds,
    test: suspend SteppedTestScope.() -> Unit,
): Unit = withinRealTime(realLimit(timeout)) { runStepped(timeout, test) }

private fun runStepped(
    timeout: Duration,
    test: suspend SteppedTestScope.() -> Unit,
) {
    val clock = SteppedClock()
    // a view of its own size, as the components' blocking work must not wait for threads other tests' leftovers hold
    val dispatcher = SteppedDispatcher(clock, Dispatchers.IO.limitedParallelism(THREADS, "stepped-test"))
    val seams = RuntimeSeams(dispatcher, clock.time)
    // runTest for what it hears of: the uncaught exceptions of every coroutine. Its virtual time is not used, as nothing runs on it
    runTest(timeout = Duration.INFINITE) {
        runBlocking { stepped(clock, seams, timeout, test) }
    }
}

private suspend fun stepped(
    clock: SteppedClock,
    seams: RuntimeSeams,
    timeout: Duration,
    test: suspend SteppedTestScope.() -> Unit,
) {
    var stuck: String? = null
    try {
        coroutineScope {
            val body = async { SteppedTestScope(this, clock, seams).test() }
            val watchdog =
                launch {
                    val failed =
                        launch {
                            while (!body.failedAnAssertion()) delay(FAILURE_LOOK)
                            clock.letGo()
                        }
                    delay(timeout)
                    failed.cancel()
                    stuck = "${clock.armed()}${clock.describe()}"
                    // the test's own `finally` blocks close components, which may wait for a timer; a failure on its way out
                    // through one of them comes out now, where the cancellation would take its place
                    clock.letGo()
                    withTimeoutOrNull(clock.cleanUpWait) { body.join() }
                    body.cancel()
                }
            body.await()
            watchdog.cancel()
        }
    } catch (e: Throwable) {
        val then = if (e is CancellationException) "" else "\nonce they went on, it ended with $e"
        throw AssertionError("the test did not end within $timeout; timers armed: ${stuck ?: throw e}$then", e)
    } finally {
        clock.letGo()
    }
    stuck?.let { throw AssertionError("the test did not end within $timeout; timers armed: $it") } // it did once they went on
}

/** An assertion failed in this coroutine, or in a scope or coroutine of it, that is not over yet: it waits for its children. */
@OptIn(InternalCoroutinesApi::class) // getCancellationException
private fun Job.failedAnAssertion(): Boolean =
    (isCancelled && getCancellationException().cause is AssertionError) || children.any { it.failedAnAssertion() }

/** A [steppedTest]'s scope, on real time itself. */
public class SteppedTestScope internal constructor(
    scope: CoroutineScope,
    /** The clock of every component that was given [seams]. */
    public val clock: SteppedClock,
    /** The stepped dispatcher and clock: an engine takes them from its configuration (`seamsForTest`). */
    public val seams: RuntimeSeams,
) : CoroutineScope by scope {
    /**
     * [block], while whatever a component asks the system for every few milliseconds, for want of an event (a listener that
     * closes, whether its selector let go of it), goes on: such waits, of [POLL] at most, pass at their real pace.
     *
     * The whole clock moves with them: while something polls, every other deadline comes nearer at that pace, and one with [POLL]
     * or less left passes. So what is over once [block] returned may have waited for a deadline: a test that says it did not
     * bounds the time that went by on [clock].
     */
    public suspend fun <T> pollsPass(block: suspend () -> T): T {
        val polls =
            launch {
                while (true) {
                    val wait = clock.awaitTimerWithin(POLL)
                    delay(wait)
                    clock.advanceOverSeveral(wait)
                }
            }
        try {
            return block()
        } finally {
            polls.cancel()
        }
    }
}

private const val THREADS = 64

/** How often a stepped test is looked at for a failed assertion. */
private val FAILURE_LOOK = 100.milliseconds

/** The longest wait [SteppedTestScope.pollsPass] takes for a poll. */
private val POLL = 10.milliseconds
