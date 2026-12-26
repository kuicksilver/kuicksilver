// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testkit

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.onTimeout
import kotlinx.coroutines.selects.select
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

    @Test fun timersFireInOrderEachAtItsOwnTime() =
        steppedTest {
            val fired = Channel<Duration>(Channel.UNLIMITED)
            val from = seams.time.markNow()
            for (t in listOf(3, 1, 2)) clock.arm(t * 1000L) { fired.trySend(from.elapsedNow()) }
            clock.advance(10.seconds)
            assertEquals(listOf(1.seconds, 2.seconds, 3.seconds), List(3) { fired.receive() })
            assertEquals(10.seconds, from.elapsedNow())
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
        assertTrue("timers armed: [7s]" in e.message.orEmpty(), e.message)
    }
}
