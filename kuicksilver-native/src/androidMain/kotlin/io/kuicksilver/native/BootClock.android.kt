// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.native

import android.os.SystemClock
import io.kuicksilver.annotations.InternalKuicksilverApi

@InternalKuicksilverApi
public actual object BootClock {
    /** The time since boot, deep sleep included. */
    public actual fun nanos(): Long = SystemClock.elapsedRealtimeNanos()

    /** `CLOCK_MONOTONIC`: deep sleep not included. */
    public actual fun awakeNanos(): Long = System.nanoTime()
}
