// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

internal actual fun kernelTcpStateOf(fd: Int): String = "not read on Windows"
