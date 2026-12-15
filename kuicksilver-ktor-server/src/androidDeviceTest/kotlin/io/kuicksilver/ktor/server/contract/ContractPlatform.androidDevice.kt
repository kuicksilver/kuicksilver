// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server.contract

/** No annotation reflection here: the common suites pass `http1Only`/`http2Only` to `runTest` instead. */
internal actual fun EngineTestBase<*, *>.testMarkers(): Set<String> = emptySet()

/** A skip JUnit 4 reports as one (an assumption that fails), as the JVM's does with JUnit 5: never a passed test. */
internal actual fun skipTest(reason: String) = org.junit.Assume.assumeTrue(reason, false)

internal actual val vendoredJvmContentSuite: Boolean = false
