// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.native

import io.kuicksilver.annotations.InternalKuicksilverApi

/**
 * The library's one clock for a time that must go on while the device sleeps: an idle timeout, the age of a pooled
 * connection, a backoff. The peer's timers do not stop with this host, so a connection that was quiet through a sleep has
 * been idle for as long as the sleep took (RFC 9000 section 10.1).
 *
 * Never stepped: neither NTP nor a user moves it. `TimeSource.Monotonic` is `System.nanoTime` on the JVM and Android and
 * `CLOCK_MONOTONIC` on native Linux, which stop while the system is suspended; this one reads
 *
 * - Android: `SystemClock.elapsedRealtimeNanos`;
 * - Linux: `CLOCK_BOOTTIME`;
 * - Apple: `mach_continuous_time` (as `CLOCK_MONOTONIC_RAW`);
 * - Windows: `QueryPerformanceCounter`, which goes on through sleep and hibernation;
 * - the JVM: the clock of its host above, through `libksl`; where the library cannot be loaded, `System.nanoTime`.
 */
@InternalKuicksilverApi
public expect object BootClock {
    /** Nanoseconds since an arbitrary origin, one for the whole process. On the JVM the first call loads `libksl`. */
    public fun nanos(): Long
}
