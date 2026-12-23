// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

internal actual fun bootSeconds(): Long = System.nanoTime() / 1_000_000_000L
