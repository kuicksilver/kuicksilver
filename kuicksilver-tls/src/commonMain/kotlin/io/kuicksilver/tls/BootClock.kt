// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.kuicksilver.annotations.InternalKuicksilverApi

/**
 * Nanoseconds on the clock that is never stepped and goes on while the device sleeps ([io.kuicksilver.native.BootClock]),
 * for kuicksilver-quic, which reaches `libksl` through this module only.
 */
@InternalKuicksilverApi
public fun bootNanos(): Long =
    io.kuicksilver.native.BootClock
        .nanos()

/** Nanoseconds of the time awake ([io.kuicksilver.native.BootClock.awakeNanos]): the clock that stands still while the device sleeps. */
@InternalKuicksilverApi
public fun awakeNanos(): Long =
    io.kuicksilver.native.BootClock
        .awakeNanos()
