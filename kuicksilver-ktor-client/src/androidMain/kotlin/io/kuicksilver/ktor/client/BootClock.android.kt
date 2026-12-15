// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import android.os.SystemClock

/** The time since boot, deep sleep included. */
internal actual fun bootTimeMillis(): Long = SystemClock.elapsedRealtimeNanos() / 1_000_000L
