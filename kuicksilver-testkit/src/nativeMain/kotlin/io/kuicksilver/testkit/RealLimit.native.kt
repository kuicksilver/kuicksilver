// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testkit

internal actual fun currentStackReader(): () -> String = { "    (Kotlin/Native cannot read another thread's stack)" }
