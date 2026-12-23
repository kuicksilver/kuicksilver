// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package io.kuicksilver.tls

import platform.windows.GetTickCount64

internal actual fun bootSeconds(): Long = GetTickCount64().toLong() / 1_000L
