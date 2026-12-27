// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.testkit

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.tls.RuntimeSeams
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.ThreadContextElement
import kotlin.coroutines.CoroutineContext
import kotlin.time.TimeSource

internal actual fun watchedSeams(
    dispatcher: CoroutineDispatcher,
    time: TimeSource.WithComparableMarks,
    strays: StrayCoroutines,
): RuntimeSeams = WatchedSeams(dispatcher, time, strays)

private class WatchedSeams(
    dispatcher: CoroutineDispatcher,
    time: TimeSource.WithComparableMarks,
    private val strays: StrayCoroutines,
) : RuntimeSeams(dispatcher, time),
    ThreadContextElement<Unit> {
    override fun updateThreadContext(context: CoroutineContext) = strays.look(context)

    override fun restoreThreadContext(
        context: CoroutineContext,
        oldState: Unit,
    ) = Unit
}
