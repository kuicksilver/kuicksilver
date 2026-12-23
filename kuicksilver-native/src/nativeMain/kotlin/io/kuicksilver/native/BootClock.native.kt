// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package io.kuicksilver.native

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.cinterop.ksl_boot_nanos

@InternalKuicksilverApi
public actual object BootClock {
    /** `ksl_boot_nanos`; every system a Kotlin/Native target runs on has the clock. */
    public actual fun nanos(): Long = ksl_boot_nanos()

    public actual fun awakeNanos(): Long = hostAwakeNanos()
}

/** [BootClock.awakeNanos] of this system. */
internal expect fun hostAwakeNanos(): Long
