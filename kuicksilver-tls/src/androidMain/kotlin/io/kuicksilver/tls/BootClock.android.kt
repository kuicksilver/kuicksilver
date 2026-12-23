// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import android.os.SystemClock

internal actual fun bootSeconds(): Long = SystemClock.elapsedRealtime() / 1_000L
