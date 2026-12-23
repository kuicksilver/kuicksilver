// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class)

package io.kuicksilver.native

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi

@InternalKuicksilverApi
public actual object BootClock {
    /**
     * Whether [nanos] reads the host's clock through `libksl`. Decided once, for one origin: the JDK has no clock that is
     * never stepped and counts sleep (HotSpot's `System.nanoTime` is `CLOCK_MONOTONIC` on Linux and `mach_absolute_time` on
     * macOS), so without the library `System.nanoTime` has to do. A library of the same ABI that was built before the
     * function (`-Dkuicksilver.native.path`) has no such entry point: a [LinkageError].
     */
    internal val countsSleep: Boolean =
        KslLoader.isAvailable() &&
            try {
                KslNative.bootNanos() >= 0
            } catch (_: LinkageError) {
                false
            }

    public actual fun nanos(): Long = if (countsSleep) KslNative.bootNanos() else System.nanoTime()

    /** Stops in sleep where HotSpot's `System.nanoTime` does ([countsSleep]). */
    public actual fun awakeNanos(): Long = System.nanoTime()
}
