// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.testkit

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.tls.RuntimeSeams
import kotlinx.coroutines.CoroutineDispatcher
import kotlin.time.TimeSource

// Kotlin/Native has no thread context elements: the look on the test's own dispatcher is all there is
internal actual fun watchedSeams(
    dispatcher: CoroutineDispatcher,
    time: TimeSource.WithComparableMarks,
    strays: StrayCoroutines,
): RuntimeSeams = RuntimeSeams(dispatcher, time)
