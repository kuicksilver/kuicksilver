// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, ExperimentalCoroutinesApi::class)

package io.kuicksilver.testkit

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.tls.RuntimeSeams
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Delay
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlinx.coroutines.test.TestDispatcher
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlin.coroutines.CoroutineContext
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Runs [test] and every component it makes on one thread in virtual time: whatever can run does, and only then does the time
 * go on, by itself, to the next timer. So nothing in it can be late, and a wait of an hour takes none. For a component whose
 * network is in memory (`MemoryNetwork`); with real sockets the time would run off while a datagram is on its way
 * ([steppedTest] is for those).
 *
 * `QuicEndpoint.bind` in [test] takes the dispatcher and the clock ([RuntimeSeams]) from the context.
 *
 * The test fails when a coroutine of it ran on another dispatcher ([StrayCoroutines]): time would pass while that one still
 * works, and the test be a race again.
 *
 * Time that passes by itself also hides a wake-up that never comes: a component that is to act at once and does not still acts
 * at its next deadline. A test of a wake-up bounds the time ([VirtualTestScope.elapsed], or a `withTimeout` around the test).
 *
 * [timeout] is real time, for a test that hangs. A test never spins on `yield()`: that is work, and no time passes for it.
 * [VirtualTestScope.awaitUntil] lets it pass.
 */
public fun virtualTest(
    timeout: Duration = 60.seconds,
    test: suspend VirtualTestScope.() -> Unit,
) {
    val base = StandardTestDispatcher()
    val strays = StrayCoroutines { it is VirtualDispatcher || it === base }
    val dispatcher = VirtualDispatcher(base, strays)
    val seams = watchedSeams(dispatcher, base.scheduler.timeSource, strays)
    try {
        runTest(base, timeout) {
            withContext(dispatcher + seams) { VirtualTestScope(this, base.scheduler, seams).test() }
        }
    } catch (e: Throwable) {
        strays.failure()?.let { e.addSuppressed(it) }
        throw e
    }
    // after runTest, which also ran what the test left behind (an endpoint's close)
    strays.failure()?.let { throw it }
}

/** A [virtualTest]'s scope: what is launched in it runs in virtual time too. */
public class VirtualTestScope internal constructor(
    scope: CoroutineScope,
    private val scheduler: TestCoroutineScheduler,
    /** The dispatcher and the clock of the test; `bind` finds them in the context by itself. */
    public val seams: RuntimeSeams,
) : CoroutineScope by scope {
    /** Virtual time since the test began. */
    public val elapsed: Duration get() = seams.nanos().nanoseconds

    /** Lets [time] pass: everything due until then has run. */
    public suspend fun pass(time: Duration) {
        delay(time)
        scheduler.runCurrent()
    }

    /** Lets the time pass, a millisecond at a time, until [condition] holds; [timeout] of virtual time at most, then it fails with [what]. */
    public suspend fun awaitUntil(
        what: String,
        timeout: Duration = 1.hours,
        condition: suspend () -> Boolean,
    ) {
        val from = elapsed
        while (!condition()) {
            if (elapsed - from >= timeout) throw AssertionError("not within $timeout of virtual time: $what")
            delay(1.milliseconds)
        }
    }
}

/**
 * The test's own dispatcher: [base], and a look at who dispatches ([StrayCoroutines]). A class of its own, so a coroutine on
 * it is told from any other by its dispatcher; [base] runs one task at a time, so a view with a limit is the same thing.
 */
@OptIn(InternalCoroutinesApi::class)
private class VirtualDispatcher(
    private val base: TestDispatcher,
    private val strays: StrayCoroutines,
) : CoroutineDispatcher(),
    Delay by base {
    override fun dispatch(
        context: CoroutineContext,
        block: Runnable,
    ) {
        strays.look(context, block)
        base.dispatch(context, block)
    }

    override fun limitedParallelism(
        parallelism: Int,
        name: String?,
    ): CoroutineDispatcher = this

    override fun toString(): String = "VirtualDispatcher"
}
