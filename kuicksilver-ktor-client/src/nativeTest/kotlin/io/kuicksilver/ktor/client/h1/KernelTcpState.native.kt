// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.h1

import io.ktor.network.selector.Selectable
import io.ktor.network.sockets.Socket

/** The descriptor only: the kernel's TCP state of a native socket is read in ktor-network's tests (RawState.native.kt). */
internal actual fun kernelTcpStateForTest(s: Socket): String = "fd ${(s as? Selectable)?.descriptor}"
