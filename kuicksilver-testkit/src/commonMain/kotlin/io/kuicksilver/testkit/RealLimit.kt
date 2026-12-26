// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testkit

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.getAndUpdate
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.newSingleThreadContext
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * Runs [test] on a thread of its own and waits for it at most [limit] of real time: the bound on a test that no bound within it
 * can end, as its thread never comes back to a scheduler (a loop that takes its cancellation for a failure and goes on, a
 * call that blocks). Such a test fails here, with what its thread was doing where the platform can tell; the thread itself
 * cannot be stopped and is left.
 */
@OptIn(DelicateCoroutinesApi::class, ExperimentalCoroutinesApi::class)
internal fun withinRealTime(
    limit: Duration,
    test: () -> Unit,
) {
    val thread = idleThreads.take() ?: newSingleThreadContext("test")
    val stack = CompletableDeferred<() -> String>()
    val run =
        GlobalScope.async(thread) {
            stack.complete(currentStackReader())
            runCatching { test() } // as a value: the test's own exception reaches the runner, not a copy of it
        }
    val result =
        runBlocking { withTimeoutOrNull(limit) { run.await() } }
            ?: throw AssertionError(
                "the test's thread did not come back within $limit and is left behind; it was at\n${runBlocking { stack.await() }()}",
            )
    idleThreads.put(thread)
    result.getOrThrow()
}

/**
 * The threads of the tests that came back, for the next ones: on Kotlin/Native the end of a thread that ran something takes 0.1 s,
 * more than most virtual tests. One at a time is in use, more only where a test runs another; a test that never came back keeps its
 * own.
 */
private val idleThreads = IdleThreads()

private class IdleThreads {
    private val idle = MutableStateFlow(emptyList<CoroutineDispatcher>())

    fun take(): CoroutineDispatcher? = idle.getAndUpdate { it.drop(1) }.firstOrNull()

    fun put(thread: CoroutineDispatcher) = idle.update { it + thread }
}

/** The real time a test with [timeout] may take in all: its body, then as much for what it left behind, and room for a slow host. */
internal fun realLimit(timeout: Duration): Duration = timeout * 2 + 10.seconds

/** Reads the stack of the thread that calls this, later and from another one; and interrupts it, in case it is only blocked. */
internal expect fun currentStackReader(): () -> String
