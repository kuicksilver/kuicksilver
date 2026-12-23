// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package io.kuicksilver.tls

import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import platform.posix.CLOCK_BOOTTIME
import platform.posix.clock_gettime
import platform.posix.timespec

internal actual fun bootSeconds(): Long =
    memScoped {
        val ts = alloc<timespec>()
        check(clock_gettime(CLOCK_BOOTTIME, ts.ptr) == 0) { "clock_gettime(CLOCK_BOOTTIME) failed" }
        ts.tv_sec
    }
