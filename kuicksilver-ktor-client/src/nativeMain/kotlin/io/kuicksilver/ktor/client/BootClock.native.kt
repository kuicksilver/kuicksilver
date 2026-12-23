// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.BootClock

internal actual fun bootTimeMillis(): Long = BootClock.nanos() / 1_000_000L

/** `CLOCK_BOOTTIME`, `mach_continuous_time` and `QueryPerformanceCounter` count sleep. */
internal actual val bootClockCountsSleep: Boolean = true
