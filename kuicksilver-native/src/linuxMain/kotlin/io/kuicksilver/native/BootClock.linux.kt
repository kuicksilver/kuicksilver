// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.native

import kotlin.time.TimeSource

private val origin = TimeSource.Monotonic.markNow()

/** `CLOCK_MONOTONIC`, which stands still while the system is suspended. */
internal actual fun hostAwakeNanos(): Long = origin.elapsedNow().inWholeNanoseconds
