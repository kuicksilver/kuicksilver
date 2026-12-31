// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import java.io.ByteArrayOutputStream
import java.io.PrintStream

internal actual fun platformLogOf(block: () -> Unit): String {
    val out = ByteArrayOutputStream()
    val before = System.err
    System.setErr(PrintStream(out, true))
    try {
        block()
    } finally {
        System.setErr(before)
    }
    return out.toString()
}

/** One line: the logger's name, the level, the message and its cause. */
internal actual val platformLogShape = PlatformLogShape("kuicksilver: INFO ", causeOnTheLine = true)
