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
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.coroutines.resume
import kotlin.time.AbstractLongTimeSource
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.DurationUnit
import kotlin.time.TimeMark
import kotlin.time.TimeSource

/**
 * A clock that stands still until the test moves it ([advance]), and the timers waiting on it. Code under test runs on real
 * threads at its own pace, however slow the host: no deadline of it passes meanwhile.
 */
public class SteppedClock internal constructor() {
    /** Who armed a timer and when, in real time: for the failure that names it ([describe]). */
    private class Origin {
        val since = TimeSource.Monotonic.markNow()
        val stack = Throwable()
    }

    private class Timer(
        val at: Long,
        val armedAt: Long,
        val origin: Origin,
        val fire: () -> Unit,
    )

    private class Fired(
        val context: CoroutineContext,
        val millis: Long,
    )

    private val lock = SpinLock()
    private val timers = ArrayList<Timer>() // guarded by lock; few, so searched
    private var now = 0L

    /** The coroutines whose timeout fired and that nothing has resumed or disposed since, with how long it was; guarded by lock. */
    private val unanswered = ArrayList<Fired>()

    /** How long [awaitTimer] lets a timer more than named stay (real time). */
    internal var surplusWait = 5.seconds

    /** How long a test that did not end in time has to end once this clock goes on, before it is cancelled (real time). */
    internal var cleanUpWait = 5.seconds

    /** Set once the test is over: the time goes on by itself from then, so that what the test left behind can end. */
    private var freeSince: TimeMark? = null

    /** Counts the timers armed and the moves of the clock: [awaitTimer] looks again at each. */
    private val changes = MutableStateFlow(0L)

    /** The clock the components read. */
    public val time: TimeSource.WithComparableMarks =
        object : AbstractLongTimeSource(DurationUnit.NANOSECONDS) {
            override fun read(): Long = lock.withLock { read0() }
        }

    private fun read0(): Long = now + (freeSince?.elapsedNow()?.inWholeNanoseconds ?: 0)

    /**
     * Moves the clock on by [time] at once, then fires the timers due by then. Their work runs on the components' threads, sees
     * the clock at its new time, may still run when this returns, and a timer it arms counts from the new time: a host whose
     * threads were late by the rest of [time]. Fails when timers of more than one deadline are due, as a component seldom waits
     * for two at once and a test that jumps both does not say which it means: wait for each ([awaitTimer]) and advance by it,
     * or say so ([advanceOverSeveral]). Two calls at the same time add up.
     */
    public fun advance(time: Duration): Unit = move(time, several = false)

    /** [advance] over timers of several deadlines: they fire in order, all of them with the clock at its new time. */
    public fun advanceOverSeveral(time: Duration): Unit = move(time, several = true)

    private fun move(
        time: Duration,
        several: Boolean,
    ) {
        require(!time.isNegative()) { "a clock does not go back: $time" }
        val (due, deadlines) =
            lock.withLock {
                val to = now + time.inWholeNanoseconds
                val due = timers.filter { it.at <= to }.sortedBy { it.at }
                val deadlines = due.map { (it.at - now).nanoseconds }.distinct()
                if (deadlines.size <= 1 || several) {
                    now = to
                    timers.removeAll(due)
                }
                due to deadlines
            }
        if (deadlines.size > 1 && !several) {
            throw AssertionError(
                "advance($time) passes several deadlines, $deadlines: advance to each, or advanceOverSeveral; armed: ${describe(due)}",
            )
        }
        changes.update { it + 1 }
        for (t in due) t.fire()
    }

    /**
     * Returns once [count] timers are armed that end in exactly [remaining]: the components, or an [advance], have come to that.
     * One more of them is waited out, as its wait may just be over; when it stays, this fails: a test that waits for one of two
     * may move the clock before the one it means is armed.
     */
    public suspend fun awaitTimer(
        remaining: Duration,
        count: Int = 1,
    ): Unit = awaitTimer(remaining, count..count)

    /** As above, where one or more of the timers may be gone again by now: [counts] says how many there are at least and at most. */
    public suspend fun awaitTimer(
        remaining: Duration,
        counts: IntRange,
    ) {
        fun there() = lock.withLock { timers.count { it.at - now == remaining.inWholeNanoseconds } }
        while (true) {
            changes.first { there() >= counts.first }
            // on real time, whatever the caller's dispatcher
            withContext(Dispatchers.Default) { withTimeoutOrNull(surplusWait) { changes.first { there() <= counts.last } } }
            val all = there()
            if (all in counts) return
            if (all > counts.last) {
                throw AssertionError(
                    "$all timers end in $remaining, not ${counts.last}: name them all, or the test may miss its own; armed: ${describe()}",
                )
            }
        }
    }

    /**
     * Returns once a timer is armed that ends within [limit], with what the next one has left: for a wait whose end also depends
     * on real time (that of a QUIC endpoint), so that no test can say how long exactly it is.
     */
    public suspend fun awaitTimerWithin(limit: Duration): Duration {
        while (true) {
            val seen = changes.value
            armed().firstOrNull()?.takeIf { it <= limit }?.let { return it }
            changes.first { it != seen }
        }
    }

    /** What each armed timer has left, the next one first. */
    public fun armed(): List<Duration> = lock.withLock { timers.map { (it.at - now).nanoseconds } }.sorted()

    /** Each armed timer, the next one first: what it has left, since when (on this clock, and in real time) and who armed it. */
    internal fun describe(): String = describe(lock.withLock { timers.sortedBy { it.at } })

    private fun describe(all: List<Timer>): String {
        val now = lock.withLock { now }
        return all.joinToString("") {
            val real =
                it.origin.since
                    .elapsedNow()
                    .inWholeMilliseconds.milliseconds
            "\n  ${(it.at - now).nanoseconds}, armed ${(now - it.armedAt).nanoseconds} ago ($real of real time) ${armedBy(it.origin.stack)}"
        }
    }

    /** The first frames of [stack] in this project's code, without this clock's. */
    private fun armedBy(stack: Throwable): String =
        stack
            .stackTraceToString()
            .lineSequence()
            .map { it.trim() }
            .filter { "io.kuicksilver" in it && "SteppedClock" !in it && "SteppedDispatcher" !in it }
            .take(ARMED_BY_FRAMES)
            .joinToString(" ")
            .ifEmpty { "by an unknown caller" }

    /**
     * [arm] for the timeout of the coroutine of [context]. A `select` still adding its clauses when its `onTimeout` fires (the test
     * moved the clock as soon as the timer was armed) does not end by it but arms it anew, for the whole time: that wait is over, and
     * the clock would have to move twice. Such a timer comes for a coroutine whose last one fired and that nothing has resumed since
     * ([resumed]): it fires again, on [dispatcher], until the select takes it.
     */
    internal fun armTimeout(
        millis: Long,
        context: CoroutineContext,
        dispatcher: CoroutineDispatcher,
        block: Runnable,
    ): DisposableHandle {
        val fire = {
            lock.withLock { unanswered += Fired(context, millis) }
            block.run()
        }
        val again =
            lock.withLock {
                val at = unanswered.indexOfFirst { it.context === context && it.millis == millis }
                if (at >= 0) unanswered.removeAt(at)
                at >= 0
            }
        if (again) {
            dispatcher.dispatch(EmptyCoroutineContext, Runnable { fire() })
            return DisposableHandle { resumed(context) }
        }
        val timer = arm(millis, fire)
        return DisposableHandle {
            timer.dispose()
            resumed(context)
        }
    }

    /** The coroutine of [context] goes on, or its wait is over: the next timeout it arms is a new one. */
    internal fun resumed(context: CoroutineContext): Unit = lock.withLock { unanswered.removeAll { it.context === context } }

    internal fun arm(
        millis: Long,
        fire: () -> Unit,
    ): DisposableHandle {
        val origin = Origin() // a stack takes its time: not under the lock
        val timer =
            lock.withLock {
                if (freeSince == null) {
                    val wait = millis.milliseconds.inWholeNanoseconds
                    Timer(if (now > Long.MAX_VALUE - wait) Long.MAX_VALUE else now + wait, now, origin, fire).also { timers += it }
                } else {
                    null
                }
            } ?: return real(millis.milliseconds, fire)
        changes.update { it + 1 }
        return DisposableHandle {
            lock.withLock { timers -= timer }
            changes.update { it + 1 }
        }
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

    private companion object {
        const val ARMED_BY_FRAMES = 3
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
    ) {
        clock.resumed(context)
        real.dispatch(context, block)
    }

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
    ): DisposableHandle = clock.armTimeout(timeMillis, context, real, block)

    override fun toString(): String = "SteppedDispatcher($real)"
}
