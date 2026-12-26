// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class)

package io.kuicksilver.testkit

import io.kuicksilver.tls.RuntimeSeams
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.onTimeout
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

class VirtualTestTest {
    @Test fun timeGoesOnByItselfAndTheClockWithIt() {
        val real = TimeSource.Monotonic.markNow()
        virtualTest {
            val order = ArrayList<String>()
            launch {
                delay(2.hours)
                order += "two at $elapsed"
            }
            // a view of the dispatcher, as a component confined to one task at a time has: the same time
            launch(seams.dispatcher.limitedParallelism(1)) {
                delay(1.hours)
                order += "one at $elapsed"
            }
            assertNull(withTimeoutOrNull(3.hours) { CompletableDeferred<Unit>().await() })
            assertEquals(listOf("one at 1h", "two at 2h"), order)
            assertEquals(3.hours, elapsed)
        }
        assertTrue(real.elapsedNow() < 1.minutes)
    }

    @Test fun aComponentFindsTheSeamsInTheContext() =
        virtualTest {
            assertSame(seams, currentCoroutineContext()[RuntimeSeams])
            pass(5.seconds)
            assertEquals(5.seconds.inWholeNanoseconds, seams.nanos())
        }

    @Test fun awaitUntilLetsTimePassAndGivesUp() =
        virtualTest {
            var there = false
            launch {
                delay(20.milliseconds)
                there = true
            }
            awaitUntil("the other coroutine") { there }
            assertEquals(20.milliseconds, elapsed)
            val e = assertFailsWith<AssertionError> { awaitUntil("nothing", 1.seconds) { false } }
            assertTrue("nothing" in e.message.orEmpty(), e.message)
        }

    @Test fun negative_aCoroutineOnAnotherDispatcherThatComesBackFailsTheTest() {
        val e =
            assertFailsWith<AssertionError> {
                virtualTest {
                    val home = seams.dispatcher
                    // as a component's `scope.launch(Dispatchers.Default) { answer = work(); withContext(loop) { apply(answer) } }`
                    val component = CoroutineScope(Job() + home + seams)
                    component.launch(Dispatchers.Default + CoroutineName("forgotten")) { withContext(home) { } }.join()
                }
            }
        assertTrue("forgotten on ${Dispatchers.Default}" in e.message.orEmpty(), e.message)
    }

    @Test fun negative_theTestsOwnFailureComesFirst() {
        val e =
            assertFailsWith<IllegalStateException> {
                virtualTest {
                    launch(Dispatchers.Default) { withContext(seams.dispatcher) { } }.join()
                    error("the test's own")
                }
            }
        assertEquals("the test's own", e.message)
    }

    /** A periodic timer that outlives the test would run in virtual time for ever: the test ends, with its own failure first. */
    @Test fun negative_aPeriodicTimerLeftBehindDoesNotHideTheTestsFailure() {
        val e =
            assertFailsWith<IllegalStateException> {
                virtualTest {
                    CoroutineScope(Job() + seams.dispatcher + CoroutineName("left ticking")).launch { while (true) delay(1.seconds) }
                    error("the test's own")
                }
            }
        assertEquals("the test's own", e.message)
        assertTrue(e.suppressedExceptions.any { "left ticking, for a delay of 1s" in it.message.orEmpty() }, "${e.suppressedExceptions}")
    }

    @Test fun negative_aPeriodicTimerLeftBehindFailsATestThatPassed() {
        var ended = false
        val e =
            assertFailsWith<AssertionError> {
                virtualTest {
                    CoroutineScope(Job() + seams.dispatcher + CoroutineName("left ticking")).launch {
                        try {
                            while (true) withTimeoutOrNull(1.seconds) { CompletableDeferred<Unit>().await() }
                        } finally {
                            ended = true
                        }
                    }
                }
            }
        assertTrue("left ticking, for a timeout of 1s" in e.message.orEmpty(), e.message)
        assertTrue(ended, "cancelled, not only left where it was")
    }

    /** A body that waits for an event that never comes, beside a periodic timer: the real timeout ends both. */
    @Test fun negative_aHungBodyEndsAtItsTimeoutThoughATimerTicks() {
        val e =
            assertFailsWith<AssertionError> {
                virtualTest(timeout = 300.milliseconds) {
                    CoroutineScope(Job() + seams.dispatcher + CoroutineName("left ticking")).launch { while (true) delay(1.seconds) }
                    CompletableDeferred<Unit>().await()
                }
            }
        assertTrue("300ms" in e.message.orEmpty(), e.message)
        assertTrue(e.suppressedExceptions.any { "left ticking" in it.message.orEmpty() }, "${e.suppressedExceptions}")
    }

    /** What takes its cancellation for a failure and goes on, by any kind of wait, is left where it is. */
    @OptIn(ExperimentalCoroutinesApi::class) // onTimeout
    @Test
    fun negative_workLeftBehindThatIgnoresItsCancellationEndsTheTestToo() {
        val never = CompletableDeferred<Unit>()
        val steps =
            listOf<suspend () -> Unit>(
                { delay(1.seconds) },
                { yield() },
                { withTimeoutOrNull(1.seconds) { never.await() } },
                { select { onTimeout(1.seconds) { } } },
            )
        for (step in steps) {
            val e =
                assertFailsWith<AssertionError> {
                    virtualTest(timeout = 500.milliseconds) {
                        CoroutineScope(Job() + seams.dispatcher + CoroutineName("stubborn")).launch {
                            withContext(NonCancellable) {
                                while (true) {
                                    try {
                                        step()
                                    } catch (_: CancellationException) {
                                        // goes on
                                    }
                                }
                            }
                        }
                    }
                }
            assertTrue("stubborn, for" in e.message.orEmpty(), e.message)
        }
    }

    /** The last bound: a thread that never comes back to a scheduler, here until the test lets it go. */
    @OptIn(ExperimentalAtomicApi::class)
    @Test
    fun negative_aTestWhoseThreadDoesNotComeBackIsGivenUp() {
        val go = AtomicBoolean(true)
        try {
            val e = assertFailsWith<AssertionError> { withinRealTime(200.milliseconds) { while (go.load()) { } } }
            assertTrue("did not come back within 200ms" in e.message.orEmpty(), e.message)
        } finally {
            go.store(false)
        }
    }

    @Test fun workLeftBehindRunsToItsEndAndIsLookedAtToo() {
        var closed = false
        virtualTest {
            CoroutineScope(Job() + seams.dispatcher).launch {
                delay(1.seconds)
                closed = true
            }
        }
        assertTrue(closed)
    }
}
