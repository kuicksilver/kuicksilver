// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

/**
 * What the platform's logger ([KuicksilverLogger.platform]) wrote while [block] ran, taken from standard error; null where
 * its output cannot be read there (Logcat on Android).
 */
internal expect fun platformLogOf(block: () -> Unit): String?
