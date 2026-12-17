// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package io.kuicksilver.ktor.client

import platform.windows.GetTickCount64

/** `GetTickCount64`: the milliseconds since boot, sleep and hibernation included. */
internal actual fun bootTimeMillis(): Long = GetTickCount64().toLong()
