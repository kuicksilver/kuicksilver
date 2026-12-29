// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testkit

public actual fun givenSeed(): Long? = (System.getProperty("kuicksilver.test.seed") ?: System.getenv("KSL_TEST_SEED"))?.toLong()
