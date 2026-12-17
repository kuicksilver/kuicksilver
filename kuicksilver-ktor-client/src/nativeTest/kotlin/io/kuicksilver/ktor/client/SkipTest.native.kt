// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

/** kotlin.test has no assumptions on Kotlin/Native: the test passes without running, and says so in the test output. */
internal actual fun skipTest(reason: String) {
    println("SKIPPED: $reason")
}
