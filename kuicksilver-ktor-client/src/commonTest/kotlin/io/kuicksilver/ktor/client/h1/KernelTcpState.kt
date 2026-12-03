// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.h1

import io.ktor.network.sockets.Socket

/** The kernel's view of [s]'s connection where the platform tells it (failure messages). */
internal expect fun kernelTcpStateForTest(s: Socket): String
