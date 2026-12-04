// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.h1

import io.ktor.network.sockets.Socket

/** Not read here: ktor-network's tests read a native server's end from its descriptor. */
internal actual fun kernelEnds(
    client: Socket,
    server: Socket,
): Pair<String, String> = "unknown" to "unknown"
