// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.testkit

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.SpinLock
import kotlinx.coroutines.CancellableContinuation
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Delay
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.DisposableHandle
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.resume
import kotlin.time.AbstractLongTimeSource
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.DurationUnit
import kotlin.time.TimeMark
import kotlin.time.TimeSource

/**
 * A clock that stands still until the test moves it ([advance]), and the timers waiting on it. Code under test runs on real
 * threads at its own pace, however slow the host: no deadline of it passes meanwhile.
 */
public class SteppedClock internal constructor() {
    private class Timer(
        val at: Long,
        val fire: () -> Unit,
    )

    private val lock = SpinLock()
    private val timers = ArrayList<Timer>() // guarded by lock; few, so searched
    private var now = 0L

    /** Set once the test is over: the time goes on by itself from then, so that what the test left behind can end. */
    private var freeSince: TimeMark? = null

    /** Counts the timers armed: [awaitTimer] looks again at each. */
    private val armings = MutableStateFlow(0L)

    /** The clock the components read. */
    public val time: TimeSource.WithComparableMarks =
        object : AbstractLongTimeSource(DurationUnit.NANOSECONDS) {
            override fun read(): Long = lock.withLock { read0() }
        }

    private fun read0(): Long = now + (freeSince?.elapsedNow()?.inWholeNanoseconds ?: 0)

    /**
     * Moves the clock on by [time]. Every timer due by then fires, in order, each with the clock at its own time. Their work runs
     * on the components' threads and may still run when this returns, with the clock at its end: a timer such work arms counts
     * from there. To step through a chain of timers, wait for each ([awaitTimer]) and advance by it.
     */
    public fun advance(time: Duration) {
        require(!time.isNegative()) { "a clock does not go back: $time" }
        val to = lock.withLock { now + time.inWholeNanoseconds }
        while (true) {
            val due =
                lock.withLock {
                    val t = timers.minByOrNull { it.at }?.takeIf { it.at <= to }
                    if (t != null) timers -= t
                    now = maxOf(now, t?.at ?: to)
                    t
                } ?: return
            due.fire()
        }
    }

    /** Returns once [count] timers are armed that end in exactly [remaining]: the components have come to that wait. */
    public suspend fun awaitTimer(
        remaining: Duration,
        count: Int = 1,
    ) {
        armings.first { lock.withLock { timers.count { it.at - now == remaining.inWholeNanoseconds } } >= count }
    }

    /** What each armed timer has left, the next one first. */
    public fun armed(): List<Duration> = lock.withLock { timers.map { (it.at - now).nanoseconds } }.sorted()

    internal fun arm(
        millis: Long,
        fire: () -> Unit,
    ): DisposableHandle {
        val timer =
            lock.withLock {
                if (freeSince == null) {
                    val wait = millis.milliseconds.inWholeNanoseconds
                    Timer(if (now > Long.MAX_VALUE - wait) Long.MAX_VALUE else now + wait, fire).also { timers += it }
                } else {
                    null
                }
            } ?: return real(millis.milliseconds, fire)
        armings.update { it + 1 }
        return DisposableHandle { lock.withLock { timers -= timer } }
    }

    /** From here on the clock and the timers, those armed already too, follow real time. */
    internal fun letGo() {
        val left =
            lock.withLock {
                if (freeSince != null) return
                freeSince = TimeSource.Monotonic.markNow()
                timers.toList().also { timers.clear() }
            }
        for (t in left) real((t.at - now).nanoseconds, t.fire)
    }

    private fun real(
        wait: Duration,
        fire: () -> Unit,
    ): DisposableHandle {
        val job =
            CoroutineScope(Dispatchers.Default).launch {
                delay(wait)
                fire()
            }
        return DisposableHandle { job.cancel() }
    }
}

/** The threads of [real] with the timers of [clock]: what waits in `delay` or `withTimeout` on it, or on a view of it, waits for the test. */
@OptIn(InternalCoroutinesApi::class)
internal class SteppedDispatcher(
    private val clock: SteppedClock,
    private val real: CoroutineDispatcher,
) : CoroutineDispatcher(),
    Delay {
    override fun isDispatchNeeded(context: CoroutineContext): Boolean = real.isDispatchNeeded(context)

    override fun dispatch(
        context: CoroutineContext,
        block: Runnable,
    ) = real.dispatch(context, block)

    override fun limitedParallelism(
        parallelism: Int,
        name: String?,
    ): CoroutineDispatcher = SteppedDispatcher(clock, real.limitedParallelism(parallelism, name))

    override fun scheduleResumeAfterDelay(
        timeMillis: Long,
        continuation: CancellableContinuation<Unit>,
    ) {
        // resumed through the continuation's own dispatcher: a coroutine confined to a view of this one stays confined
        val timer = clock.arm(timeMillis) { continuation.resume(Unit) }
        continuation.invokeOnCancellation { timer.dispose() }
    }

    override fun invokeOnTimeout(
        timeMillis: Long,
        block: Runnable,
        context: CoroutineContext,
    ): DisposableHandle = clock.arm(timeMillis) { block.run() }

    override fun toString(): String = "SteppedDispatcher($real)"
}
