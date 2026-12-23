// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.native

import kotlin.time.TimeSource

private val origin = TimeSource.Monotonic.markNow()

/** The performance counter, which goes on in sleep: Windows has no precise clock that does not. */
internal actual fun hostAwakeNanos(): Long = origin.elapsedNow().inWholeNanoseconds
