// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

/** `CLOCK_BOOTTIME`, `mach_continuous_time` (`CLOCK_MONOTONIC_RAW`) and `GetTickCount64` count sleep. */
internal actual val bootClockCountsSleep: Boolean = true
