// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class)

package io.kuicksilver.testkit

import io.kuicksilver.tls.RuntimeSeams
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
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
