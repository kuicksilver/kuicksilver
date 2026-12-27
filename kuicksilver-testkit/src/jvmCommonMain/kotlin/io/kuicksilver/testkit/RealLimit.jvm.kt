// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testkit

internal actual fun currentStackReader(): () -> String {
    val thread = Thread.currentThread()
    return {
        val at = thread.stackTrace.joinToString("\n") { "    at $it" }
        thread.interrupt()
        at
    }
}
