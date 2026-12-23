// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalForeignApi::class, UnsafeNumber::class)

package io.kuicksilver.ktor.network

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.UnsafeNumber
import kotlinx.cinterop.alloc
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import platform.linux.RLIMIT_NOFILE
import platform.linux.getrlimit
import platform.linux.rlimit
import platform.linux.setrlimit

internal actual fun raiseDescriptorLimit(limit: Int): (() -> Unit)? {
    val (old, most) =
        memScoped {
            val now = alloc<rlimit>()
            if (getrlimit(RLIMIT_NOFILE.convert(), now.ptr) != 0) return null
            now.rlim_cur to now.rlim_max
        }
    if (old >= limit.toULong()) return {}
    val set = { to: ULong ->
        memScoped {
            val new = alloc<rlimit>()
            new.rlim_cur = to
            new.rlim_max = most
            setrlimit(RLIMIT_NOFILE.convert(), new.ptr) == 0
        }
    }
    return if (set(limit.toULong())) ({ set(old) }) else null
}
