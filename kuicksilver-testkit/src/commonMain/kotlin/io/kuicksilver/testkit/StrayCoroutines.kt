// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.testkit

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.tls.RuntimeSeams
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlin.coroutines.ContinuationInterceptor
import kotlin.coroutines.CoroutineContext
import kotlin.time.TimeSource

/**
 * The coroutines of a virtual test found on a dispatcher that is not the test's ([home] tells): a place in a component that
 * names `Dispatchers.Default` and was not given the test's. Two looks:
 *
 * - everywhere, when a coroutine is queued on the test's dispatcher: it and every coroutine it is a part of. This finds a
 *   stray one that comes back, as `launch(Dispatchers.Default) { ...; withContext(loop) { } }` does to deliver its result;
 * - on the JVM and Android also when any coroutine that inherited the test's [RuntimeSeams] gets a thread ([watchedSeams]).
 *
 * Neither sees a coroutine of a scope that has nothing from the test (a process-wide object's) unless it calls into the test's.
 */
internal class StrayCoroutines(
    private val home: (ContinuationInterceptor) -> Boolean,
) {
    private val found = MutableStateFlow(emptyMap<String, String>())

    /** Looks at the coroutine of [context], about to run [task] if known, and at those above it. Any thread. */
    @OptIn(ExperimentalCoroutinesApi::class)
    fun look(
        context: CoroutineContext,
        task: Any? = null,
    ) {
        note(context, task)
        var job = context[Job]?.parent
        while (job != null) {
            (job as? CoroutineScope)?.let { note(it.coroutineContext, task) }
            job = job.parent
        }
    }

    private fun note(
        context: CoroutineContext,
        task: Any?,
    ) {
        val on = context[ContinuationInterceptor] ?: return
        if (on === Dispatchers.Unconfined || home(on)) return
        val who = context[CoroutineName]?.name ?: context[Job]?.let { it::class.simpleName } ?: "a coroutine"
        found.update { m -> if (who + on in m) m else m + (who + on to "$who on $on" + if (task == null) "" else ", seen at $task") }
    }

    /** What the test fails with; null when every coroutine was at home. */
    fun failure(): AssertionError? {
        val all = found.value.values
        if (all.isEmpty()) return null
        return AssertionError(
            "ran on another dispatcher than the virtual test's, so time may have passed while it worked " +
                "(a place that takes no RuntimeSeams):\n" + all.joinToString("\n") { "  $it" },
        )
    }
}

/** [RuntimeSeams] that show [strays] every coroutine they are inherited by when it gets a thread, where the platform tells. */
internal expect fun watchedSeams(
    dispatcher: CoroutineDispatcher,
    time: TimeSource.WithComparableMarks,
    strays: StrayCoroutines,
): RuntimeSeams
