// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package io.kuicksilver.ktor.client

import platform.posix.CLOCK_MONOTONIC_RAW
import platform.posix.clock_gettime_nsec_np

/**
 * `CLOCK_MONOTONIC_RAW`, which Darwin reads from `mach_continuous_time` (`mach_absolute_time` plus the time the device
 * slept; `CLOCK_UPTIME_RAW` is the one that stops), in nanoseconds; never slewed or stepped.
 */
internal actual fun bootTimeMillis(): Long = (clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW.toUInt()) / 1_000_000uL).toLong()
