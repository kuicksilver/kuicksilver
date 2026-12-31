// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

/**
 * What the platform's logger ([KuicksilverLogger.platform]) wrote while [block] ran: from standard error, on an Android
 * device from this process's part of Logcat. An Android host test has neither: there it ends the test as skipped.
 */
internal expect fun platformLogOf(block: () -> Unit): String

/** How that log shows an Info line of the library. */
internal expect val platformLogShape: PlatformLogShape

/** [infoPrefix] comes right before the message; its cause follows on the same line, or on lines of its own. */
internal class PlatformLogShape(
    val infoPrefix: String,
    val causeOnTheLine: Boolean,
)
