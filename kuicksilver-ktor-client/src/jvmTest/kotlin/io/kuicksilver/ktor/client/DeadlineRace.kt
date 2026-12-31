// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.kuicksilver.testkit.SteppedTestScope
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.yield
import kotlin.time.Duration

/**
 * The outcome of [work], whose bounded wait returns as its [deadline] fires. [work] runs on the component's real threads and
 * gets a hook that the component runs once the wait returned, still inside the deadline: it holds its thread there, the test's
 * thread lets the deadline pass (all of it must be left, so the wait is under it and nothing shortened it), and the hook
 * returns once the deadline cancelled the wait. Only the first run of the hook does so. From then on the clock stands still.
 */
internal suspend fun <T> SteppedTestScope.asDeadlineFires(
    deadline: Duration,
    work: suspend (hold: suspend () -> Unit) -> T,
): Result<T> {
    val held = CompletableDeferred<Unit>()
    val running =
        async(seams.dispatcher) {
            runCatching {
                work {
                    if (!held.isCompleted) {
                        yield() // returns through a resumption, as a wait for the network does
                        val job = currentCoroutineContext().job
                        held.complete(Unit)
                        while (!job.isCancelled) Thread.onSpinWait() // also ended as the test is given up
                    }
                }
            }
        }
    select {
        held.onAwait {}
        running.onAwait { throw AssertionError("the work ended before its deadline could fire: $it", it.exceptionOrNull()) }
    }
    clock.awaitTimer(deadline)
    clock.advanceOverSeveral(deadline)
    return running.await()
}
