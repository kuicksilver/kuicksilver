// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

/** `System.nanoTime`: never stepped; whether it counts a suspended host is the JVM's (see the expect declaration). */
internal actual fun bootTimeMillis(): Long = System.nanoTime() / 1_000_000L

/** `System.nanoTime` stops while a desktop is suspended (`CLOCK_MONOTONIC`, `mach_absolute_time`). */
internal actual val bootClockCountsSleep: Boolean = false
