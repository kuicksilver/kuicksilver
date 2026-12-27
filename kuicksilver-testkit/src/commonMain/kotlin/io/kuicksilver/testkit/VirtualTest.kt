// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, ExperimentalCoroutinesApi::class)

package io.kuicksilver.testkit

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.tls.RuntimeSeams
import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Delay
import kotlinx.coroutines.DisposableHandle
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.flow.updateAndGet
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlinx.coroutines.test.TestDispatcher
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield
import kotlin.coroutines.ContinuationInterceptor
import kotlin.coroutines.CoroutineContext
import kotlin.time.ComparableTimeMark
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/**
 * Runs [test] and every component it makes on one thread in virtual time: whatever can run does, and only then does the time
 * go on, by itself, to the next timer. So nothing in it can be late, and a wait of an hour takes none. For a component whose
 * network is in memory (`MemoryNetwork`); with real sockets the time would run off while a datagram is on its way
 * ([steppedTest] is for those).
 *
 * `QuicEndpoint.bind` in [test] takes the dispatcher and the clock ([RuntimeSeams]) from the context.
 *
 * The time does not wait for work on another thread: a component that names `Dispatchers.Default` or `Dispatchers.IO` makes the
 * test a race again, and a deadline may pass at once while that work is still running. The test fails when it sees such a
 * coroutine ([StrayCoroutines]), which is not always:
 *
 * - on every platform, one that comes back to the test's dispatcher (`withContext(loop) { }`), and those it is a part of;
 * - on the JVM and Android also one that has [RuntimeSeams] in its context, wherever it runs;
 * - on Kotlin/Native no other: one that only completes a `Deferred` the test's coroutines wait for is not seen;
 * - nowhere the work of a scope that has nothing of the test: a process-wide object's, `GlobalScope`'s, a callback of the
 *   system. Such a place has to take [RuntimeSeams] itself (the name lookup of an endpoint does).
 *
 * Time that passes by itself also hides a wake-up that never comes: a component that is to act at once and does not still acts
 * at its next deadline. A test of a wake-up bounds the time ([VirtualTestScope.elapsed], or a `withTimeout` around the test).
 *
 * What the test leaves behind (an endpoint that closes) runs on to its end, for ten minutes of virtual time. A coroutine that
 * still waits then, such as a periodic timer nobody stopped, has its wait cancelled and is named: the test fails with it, or its
 * own failure has it as a suppressed one. One that goes on all the same is no longer resumed.
 *
 * [timeout] is real time, for a test that hangs; one whose thread does not come back at all is given up after twice that and ten
 * seconds, and fails with its stack (the test runs on a thread of its own). A test never spins on `yield()`: that is work, and no time passes for it.
 * [VirtualTestScope.awaitUntil] lets it pass.
 */
public fun virtualTest(
    timeout: Duration = 60.seconds,
    test: suspend VirtualTestScope.() -> Unit,
): Unit = withinRealTime(realLimit(timeout)) { runVirtual(timeout, test) }

private fun runVirtual(
    timeout: Duration,
    test: suspend VirtualTestScope.() -> Unit,
) {
    val base = StandardTestDispatcher()
    val strays = StrayCoroutines { it is VirtualDispatcher || it === base }
    val leftBehind = LeftBehind(base.scheduler, timeout)
    val dispatcher = VirtualDispatcher(base, strays, leftBehind)
    val seams = watchedSeams(dispatcher, base.scheduler.timeSource, strays)
    try {
        runTest(base, timeout) {
            try {
                withContext(dispatcher + seams) { VirtualTestScope(this, base.scheduler, seams).test() }
            } finally {
                leftBehind.begins()
            }
        }
    } catch (e: Throwable) {
        strays.failure()?.let { e.addSuppressed(it) }
        leftBehind.failure()?.let { e.addSuppressed(it) }
        throw e
    }
    // after runTest, which also ran what the test left behind (an endpoint's close)
    strays.failure()?.let { throw it }
    leftBehind.failure()?.let { throw it }
}

/**
 * One turn of a loop that looks at a condition until it holds, for a helper that tests of both kinds call: a millisecond of a
 * [virtualTest]'s time, or `yield()` where the time is real.
 */
public suspend fun beforeNextLook() {
    if (currentCoroutineContext()[ContinuationInterceptor] is VirtualDispatcher) delay(1.milliseconds) else yield()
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
 * The end of a virtual test, whose `runTest` runs everything left until nothing is: for ever, with a periodic timer among it. So
 * from [LEFT_BEHIND] of virtual time after the test's body, or when all took twice its real [timeout], who asks for a timer has
 * that wait cancelled and is noted ([over]). Not its job: a coroutine that takes a cancellation for a failure and goes on would
 * find every further wait end at once, and spin without ever coming back here. After [ENOUGH] of them no one is resumed.
 */
private class LeftBehind(
    private val scheduler: TestCoroutineScheduler,
    private val timeout: Duration,
) {
    private val started = TimeSource.Monotonic.markNow()
    private val bodyEnded = MutableStateFlow<ComparableTimeMark?>(null)
    private val found = MutableStateFlow(emptyMap<String, String>())
    private val refused = MutableStateFlow(0)

    fun begins() {
        bodyEnded.compareAndSet(null, scheduler.timeSource.markNow())
    }

    fun over(): Boolean = (bodyEnded.value?.elapsedNow() ?: Duration.ZERO) > LEFT_BEHIND || started.elapsedNow() > timeout * 2

    /** Notes the coroutine of [context], which was to do [what] after the end. False: so many came that none is to go on. */
    fun refuse(
        context: CoroutineContext,
        what: String,
    ): Boolean {
        val who = context[CoroutineName]?.name ?: context[Job]?.let { it::class.simpleName } ?: "a coroutine"
        found.update { if (who in it) it else it + (who to "$who, for $what") }
        return !exhausted()
    }

    fun exhausted(): Boolean = refused.updateAndGet { it + 1 } > ENOUGH

    fun failure(): AssertionError? {
        val all = found.value.values
        if (all.isEmpty()) return null
        return AssertionError(
            "the test left work behind that did not end by itself, cancelled:\n" + all.joinToString("\n") { "  $it" },
        )
    }

    private companion object {
        val LEFT_BEHIND = 10.minutes
        const val ENOUGH = 10_000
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
    private val leftBehind: LeftBehind,
) : CoroutineDispatcher(),
    Delay {
    override fun dispatch(
        context: CoroutineContext,
        block: Runnable,
    ) {
        strays.look(context, block)
        // one that spins on `yield()` arms no timer
        if (leftBehind.over() && leftBehind.exhausted()) {
            leftBehind.refuse(context, "work without a wait")
            return
        }
        base.dispatch(context, block)
    }

    override fun scheduleResumeAfterDelay(
        timeMillis: Long,
        continuation: CancellableContinuation<Unit>,
    ) {
        if (!leftBehind.over()) {
            base.scheduleResumeAfterDelay(timeMillis, continuation)
        } else if (leftBehind.refuse(continuation.context, "a delay of ${timeMillis.milliseconds}")) {
            continuation.cancel()
        }
    }

    override fun invokeOnTimeout(
        timeMillis: Long,
        block: Runnable,
        context: CoroutineContext,
    ): DisposableHandle {
        if (!leftBehind.over()) return base.invokeOnTimeout(timeMillis, block, context)
        if (!leftBehind.refuse(context, "a timeout of ${timeMillis.milliseconds}")) return DisposableHandle { }
        // `withTimeout` hands in its own coroutine, which is the wait; a select's `onTimeout` runs out
        if (block !is Job) return base.invokeOnTimeout(0, block, context)
        block.cancel(CancellationException("the virtual test is over"))
        return DisposableHandle { }
    }

    override fun limitedParallelism(
        parallelism: Int,
        name: String?,
    ): CoroutineDispatcher = this

    override fun toString(): String = "VirtualDispatcher"
}
