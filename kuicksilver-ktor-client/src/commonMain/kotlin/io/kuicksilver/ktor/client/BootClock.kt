// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

/**
 * Milliseconds since an arbitrary origin on a clock that is never stepped (neither NTP nor a user moves it) and that goes
 * on while the device sleeps: the clock of a backoff, which must neither end early when the wall clock jumps forward nor
 * last longer by the time a phone spent asleep.
 *
 * - Android and Kotlin/Native: [io.kuicksilver.native.BootClock], the clock of the QUIC endpoints too;
 * - the JVM: `System.nanoTime`, the only clock the JDK has that is never stepped. Whether it counts sleep is the JVM's
 *   choice per host (HotSpot reads `CLOCK_MONOTONIC` on Linux and `mach_absolute_time` on macOS, which stop while the
 *   host is suspended): a desktop that slept can only make what it times last longer, never shorter. Not `BootClock`
 *   there, which counts sleep but loads `libksl`: a client is built, and speaks plain HTTP/1.1, without the library.
 */
internal expect fun bootTimeMillis(): Long

/**
 * Whether [bootTimeMillis] goes on while the host sleeps: true on Android, Linux, Apple and Windows; false on the JVM, whose
 * `System.nanoTime` stops while a desktop is suspended. An expiry ([ExpiryClock]) then also reads the wall clock.
 */
internal expect val bootClockCountsSleep: Boolean
