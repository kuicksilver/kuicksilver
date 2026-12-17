// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package io.kuicksilver.ktor.client

import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import platform.posix.CLOCK_BOOTTIME
import platform.posix.clock_gettime
import platform.posix.timespec

/** `CLOCK_BOOTTIME`: `CLOCK_MONOTONIC` plus the time the system was suspended. */
internal actual fun bootTimeMillis(): Long =
    memScoped {
        val ts = alloc<timespec>()
        check(clock_gettime(CLOCK_BOOTTIME, ts.ptr) == 0) { "clock_gettime(CLOCK_BOOTTIME) failed" }
        ts.tv_sec * 1_000L + ts.tv_nsec / 1_000_000L
    }
