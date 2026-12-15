// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

/**
 * Milliseconds since an arbitrary origin on a clock that is never stepped (neither NTP nor a user moves it) and that goes
 * on while the device sleeps: the clock of a backoff, which must neither end early when the wall clock jumps forward nor
 * last longer by the time a phone spent asleep.
 *
 * - Android: `SystemClock.elapsedRealtimeNanos` (the time since boot, sleep included);
 * - Linux: `CLOCK_BOOTTIME` (`CLOCK_MONOTONIC` plus the time suspended);
 * - Apple: `mach_continuous_time`, read as `CLOCK_MONOTONIC_RAW` (`mach_absolute_time` stops while the device sleeps);
 * - Windows: `GetTickCount64` (the interrupt time, sleep and hibernation included; 10 to 16 ms resolution);
 * - the JVM: `System.nanoTime`, the only clock the JDK has that is never stepped. Whether it counts sleep is the JVM's
 *   choice per host (HotSpot reads `CLOCK_MONOTONIC` on Linux and `mach_absolute_time` on macOS, which stop while the
 *   host is suspended): a desktop that slept can only make what it times last longer, never shorter.
 */
internal expect fun bootTimeMillis(): Long

/**
 * Whether [bootTimeMillis] goes on while the host sleeps: true on Android, Linux, Apple and Windows; false on the JVM, whose
 * `System.nanoTime` stops while a desktop is suspended. An expiry ([ExpiryClock]) then also reads the wall clock.
 */
internal expect val bootClockCountsSleep: Boolean
