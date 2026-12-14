// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.recovery

internal actual fun identityHash(o: Any): Int = System.identityHashCode(o)
