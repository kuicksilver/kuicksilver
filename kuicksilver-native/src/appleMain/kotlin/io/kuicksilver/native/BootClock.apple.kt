// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package io.kuicksilver.native

import platform.posix.CLOCK_UPTIME_RAW
import platform.posix.clock_gettime_nsec_np

/** `mach_absolute_time`. Not `TimeSource.Monotonic`, which is `CLOCK_MONOTONIC_RAW` here and goes on in sleep. */
internal actual fun hostAwakeNanos(): Long = clock_gettime_nsec_np(CLOCK_UPTIME_RAW.toUInt()).toLong()
