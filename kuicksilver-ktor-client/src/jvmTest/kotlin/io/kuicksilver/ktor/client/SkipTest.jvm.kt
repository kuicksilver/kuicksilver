// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

/** A JUnit 5 assumption: the test is reported skipped with [reason]. */
internal actual fun skipTest(reason: String) =
    org.junit.jupiter.api.Assumptions
        .assumeTrue(false, reason)
