// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import org.junit.AssumptionViolatedException

/** android.util.Log is a stub that throws in a host test: the caller is reported as skipped, not as passed. */
internal actual fun platformLogOf(block: () -> Unit): String =
    throw AssumptionViolatedException("a host test has no Logcat to write to and read from (the device test does both)")

/** Logcat in the `tag` format: the level's letter and the tag; the logger hands the cause to Log, which writes its stack trace below. */
internal actual val platformLogShape = PlatformLogShape("I/Kuicksilver: ", causeOnTheLine = false)
