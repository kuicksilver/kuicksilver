// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.TimeMark
import kotlin.time.TimeSource

/** The clock of the engine's deadlines: the one its waits run on, a test's when it gave one ([KuicksilverEngineConfig.seamsForTest]). */
internal val KuicksilverEngineConfig.time: TimeSource.WithComparableMarks get() = seamsForTest?.time ?: TimeSource.Monotonic

/** Where the engine's own coroutines run: a test's dispatcher when it has one. */
internal val KuicksilverEngineConfig.ownDispatcher: CoroutineDispatcher get() = seamsForTest?.dispatcher ?: Dispatchers.Default

private val processStart = TimeSource.Monotonic.markNow()

/** [time] as nanoseconds from an arbitrary origin, for what every request reads: a [TimeMark] of it would be an object each. */
internal fun KuicksilverEngineConfig.nanos(): Long {
    val seams = seamsForTest
    return if (seams == null) processStart.elapsedNow().inWholeNanoseconds else seams.nanos()
}

/** The mark of [time] when [nanos] read [at]. */
internal fun KuicksilverEngineConfig.markAt(at: Long): TimeMark = time.markNow() - (nanos() - at).nanoseconds
