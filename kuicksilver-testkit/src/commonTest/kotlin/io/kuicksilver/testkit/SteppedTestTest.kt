// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testkit

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.onTimeout
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Duration.Companion.seconds

class SteppedTestTest {
    @Test fun aDeadlineWaitsForTheTestHoweverLongTheHostTakes() =
        steppedTest {
            val component = CoroutineScope(Job() + seams.dispatcher)
            val never = CompletableDeferred<Unit>()
            val bounded = component.async { withTimeoutOrNull(5.seconds) { never.await() } }
            clock.awaitTimer(5.seconds)
            clock.advance(5.seconds - 1.nanoseconds)
            assertEquals(listOf(1.nanoseconds), clock.armed())
            assertFalse(bounded.isCompleted)
            clock.advance(1.nanoseconds)
            assertNull(bounded.await())
            assertEquals(5.seconds.inWholeNanoseconds, seams.nanos())
            assertEquals(emptyList(), clock.armed())
        }

    @Test fun severalDeadlinesArePassedInOrderAndByName() =
        steppedTest {
            val fired = Channel<Pair<Int, Duration>>(Channel.UNLIMITED)
            val from = seams.time.markNow()
            for (t in listOf(3, 1, 2)) clock.arm(t * 1000L) { fired.trySend(t to from.elapsedNow()) }
            clock.advanceOverSeveral(10.seconds)
            assertEquals(listOf(1, 2, 3).map { it to 10.seconds }, List(3) { fired.receive() })
        }

    /** A jump over two waits of the components at once is refused, and nothing has moved. */
    @Test fun negative_anAdvanceOverSeveralDeadlinesIsRefused() =
        steppedTest {
            val component = CoroutineScope(Job() + seams.dispatcher)
            val waits = listOf(1.seconds, 2.seconds).map { component.launch { delay(it) } }
            for (t in listOf(1.seconds, 2.seconds)) clock.awaitTimer(t)
            val e = assertFailsWith<AssertionError> { clock.advance(2.seconds) }
            val message = e.message.orEmpty()
            assertTrue("[1s, 2s]" in message, message)
            // and who waits
            assertEquals(2, message.lines().count { "armed 0s ago (" in it && "SteppedTestTest" in it }, message)
            assertEquals(listOf(1.seconds, 2.seconds), clock.armed())
            clock.advanceOverSeveral(2.seconds)
            waits.joinAll()
        }

    /** The work of a fired timer finds the clock where the advance ends, every time: the wait it goes on to counts from there. */
    @Test fun aTimerArmedByAFiredOneCountsFromTheEndOfTheAdvance() =
        steppedTest {
            repeat(200) {
                val chain =
                    CoroutineScope(Job() + seams.dispatcher).launch {
                        delay(1.seconds)
                        delay(5.seconds)
                    }
                clock.awaitTimer(1.seconds)
                clock.advance(10.seconds)
                clock.awaitTimer(5.seconds)
                chain.cancelAndJoin()
            }
        }

    @Test fun awaitTimerSeesATimerAnAdvanceBringsThere() =
        steppedTest(timeout = 20.seconds) {
            val waits = CoroutineScope(Job() + seams.dispatcher).launch { delay(5.seconds) }
            clock.awaitTimer(5.seconds)
            val seen = async(start = CoroutineStart.UNDISPATCHED) { clock.awaitTimer(3.seconds) } // looks once, then waits
            clock.advance(2.seconds)
            seen.await()
            waits.cancel()
        }

    /** Of two timers that end together a test names both: with one named, the clock might move before the other is armed. */
    @Test fun negative_aSecondTimerOfTheSameLengthIsNotPassedOver() =
        steppedTest {
            val waits = List(2) { launch(seams.dispatcher) { delay(10.milliseconds) } }
            clock.awaitTimer(10.milliseconds, count = 2)
            clock.surplusWait = 100.milliseconds
            val e = assertFailsWith<AssertionError> { clock.awaitTimer(10.milliseconds) }
            val message = e.message.orEmpty()
            assertTrue("2 timers end in 10ms, not 1" in message, message)
            // each with its age and the code that waits, which tells whose wait the test did not count on
            val armed = message.lines().filter { it.startsWith("  10ms, armed 0s ago (") }
            assertEquals(2, armed.size, message)
            assertTrue(armed.all { "SteppedTestTest" in it }, message)
            clock.advance(10.milliseconds)
            waits.joinAll()
        }

    /** A second timer whose wait is over, and only its coroutine has not said so yet, is no reason to fail. */
    @Test fun aSecondTimerAboutToGoIsWaitedOut() =
        steppedTest {
            val (stays, goes) = List(2) { launch(seams.dispatcher) { delay(10.milliseconds) } }
            clock.awaitTimer(10.milliseconds, count = 2)
            val seen = async(start = CoroutineStart.UNDISPATCHED) { clock.awaitTimer(10.milliseconds) }
            assertFalse(seen.isCompleted)
            goes.cancelAndJoin()
            seen.await()
            clock.advance(10.milliseconds)
            stays.join()
        }

    /** A wait of unknown length: one that is too long is not it, and one an advance brings within the limit is. */

    @Test fun awaitTimerWithinSaysWhatTheNextTimerHasLeft() =
        steppedTest(timeout = 20.seconds) {
            val component = CoroutineScope(Job() + seams.dispatcher)
            val waits = listOf(7.seconds, 9.seconds).map { component.launch { delay(it) } }
            for (t in listOf(7.seconds, 9.seconds)) clock.awaitTimer(t)
            val seen = async(start = CoroutineStart.UNDISPATCHED) { clock.awaitTimerWithin(5.seconds) }
            clock.advance(1.seconds)
            assertFalse(seen.isCompleted)
            clock.advance(2.seconds)
            assertEquals(4.seconds, seen.await())
            waits.forEach { it.cancel() }
        }

    /** A component that asks the system again every millisecond gets on, and a deadline beside it does not pass by itself. */
    @Test fun aPollPassesAndADeadlineDoesNot() =
        steppedTest {
            val component = CoroutineScope(Job() + seams.dispatcher)
            val deadline = component.launch { delay(1.seconds) }
            clock.awaitTimer(1.seconds)
            pollsPass { component.launch { repeat(3) { delay(1.milliseconds) } }.join() }
            assertEquals(listOf(997.milliseconds), clock.armed())
            clock.advance(997.milliseconds)
            deadline.join()
        }

    @Test fun advancesAtTheSameTimeAddUp() =
        steppedTest {
            val movers = List(8) { launch(Dispatchers.Default) { repeat(1_000) { clock.advance(1.milliseconds) } } }
            movers.joinAll()
            assertEquals(8.seconds.inWholeNanoseconds, seams.nanos())
        }

    /** A component's coroutine that dies fails this test, not the next one that asks for uncaught exceptions. */
    @Test fun negative_aComponentsUncaughtExceptionFailsTheTest() {
        val e =
            assertFailsWith<IllegalStateException> {
                steppedTest { CoroutineScope(Job() + seams.dispatcher).launch { error("component bug") }.join() }
            }
        assertEquals("component bug", e.message)
        steppedTest { }
        virtualTest { }
    }

    /** The views a loop is confined to keep both the time and the confinement: a timer's work does not run beside the view's own. */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class) // onTimeout
    @Test
    fun aViewHasTheSameTimeAndStaysConfined() =
        steppedTest {
            val view = seams.dispatcher.limitedParallelism(1)
            val component = CoroutineScope(Job() + view)
            var running = 0
            var most = 0
            val all =
                List(50) {
                    component.launch {
                        select { onTimeout(1.seconds) { } }
                        most = maxOf(most, ++running)
                        repeat(1_000) { running += 0 }
                        running--
                    }
                }
            clock.awaitTimer(1.seconds, count = 50)
            clock.advance(1.seconds)
            all.forEach { it.join() }
            assertEquals(1, most)
        }

    /** A test may move the clock as soon as a `select` armed its timeout, which is before the select waits: the timeout still counts. */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class) // onTimeout
    @Test
    fun aTimeoutThatFiresWhileItsSelectStillRegistersEndsTheSelect() =
        steppedTest {
            val component = CoroutineScope(Job() + seams.dispatcher)
            component
                .launch {
                    select {
                        onTimeout(1.seconds) { }
                        clock.advance(1.seconds)
                    }
                }.join()
            assertEquals(emptyList(), clock.armed())
            // the next wait of the same coroutine is a new one, as long as the last
            val twice =
                component.launch {
                    repeat(2) { select { onTimeout(1.seconds) { } } }
                }
            clock.awaitTimer(1.seconds)
            clock.advance(1.seconds)
            clock.awaitTimer(1.seconds)
            assertTrue(twice.isActive)
            clock.advance(1.seconds)
            twice.join()
        }

    @Test fun aCancelledWaitLeavesNoTimer() =
        steppedTest {
            val waits = CoroutineScope(Job() + seams.dispatcher).launch { delay(1.hours) }
            clock.awaitTimer(1.hours)
            waits.cancel()
            waits.join()
            assertEquals(emptyList(), clock.armed())
        }

    @Test fun afterTheTestTheTimeGoesOnByItself() {
        lateinit var left: Job
        steppedTest {
            left = CoroutineScope(Job() + seams.dispatcher).launch { repeat(2) { delay(10.milliseconds) } }
            clock.awaitTimer(10.milliseconds)
        }
        steppedTest { left.join() }
    }

    @Test fun negative_aHungTestNamesTheTimersItWaitsFor() {
        val e =
            assertFailsWith<AssertionError> {
                steppedTest(timeout = 200.milliseconds) {
                    clock.cleanUpWait = 100.milliseconds
                    val component = CoroutineScope(Job() + seams.dispatcher)
                    val waits = component.launch { delay(7.seconds) }
                    clock.awaitTimer(7.seconds)
                    try {
                        waits.join()
                    } finally {
                        waits.cancel()
                    }
                }
            }
        val message = e.message.orEmpty()
        assertTrue("timers armed: [7s]" in message, message)
        assertTrue(message.lines().any { it.startsWith("  7s, armed 0s ago (") && "SteppedTestTest" in it }, message)
    }

    /** The scope an assertion fails in waits for its other coroutine, and that one for a timer: the clock goes on for them. */
    @Test fun negative_aFailedAssertionIsReportedThoughItsScopeWaitsForATimer() {
        val e =
            assertFailsWith<AssertionError> {
                steppedTest(timeout = 20.seconds) {
                    coroutineScope {
                        launch { withContext(seams.dispatcher + NonCancellable) { delay(300.milliseconds) } }
                        clock.awaitTimer(300.milliseconds)
                        throw AssertionError("the first failure")
                    }
                }
            }
        assertEquals("the first failure", e.message)
    }

    /** A failure on its way out through a `finally` that waits for a timer is no scope's yet: the hang is told with it. */
    @Test fun negative_aHungTestTellsWhatItEndsWithOnceTheClockGoesOn() {
        val e =
            assertFailsWith<AssertionError> {
                steppedTest(timeout = 1.seconds) {
                    try {
                        error("the first failure")
                    } finally {
                        withContext(seams.dispatcher) { delay(50.milliseconds) }
                    }
                }
            }
        val message = e.message.orEmpty()
        assertTrue("timers armed: [50ms]" in message, message)
        assertTrue("the first failure" in message, message)
        assertTrue(e.cause is IllegalStateException, "${e.cause}")
    }

    @Test fun negative_aHungTestFailsThoughItEndsWellOnceTheClockGoesOn() {
        val e =
            assertFailsWith<AssertionError> {
                steppedTest(timeout = 1.seconds) { withContext(seams.dispatcher) { delay(50.milliseconds) } }
            }
        assertTrue("did not end within 1s; timers armed: [50ms]" in e.message.orEmpty(), e.message)
    }
}
