// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

internal actual fun platformLogOf(block: () -> Unit): String? {
    block()
    return null
}
