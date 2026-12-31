// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package io.kuicksilver.quic

import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.toKString
import platform.posix.close
import platform.posix.dup
import platform.posix.dup2
import platform.posix.fclose
import platform.posix.fflush
import platform.posix.fgets
import platform.posix.fileno
import platform.posix.rewind
import platform.posix.stderr
import platform.posix.tmpfile

/** Descriptor 2 is a temporary file while [block] runs: the C library and Foundation (NSLog) both write to it. */
internal actual fun platformLogOf(block: () -> Unit): String {
    val file = checkNotNull(tmpfile()) { "no temporary file for standard error" }
    try {
        fflush(stderr)
        val before = dup(STDERR)
        check(before >= 0) { "standard error cannot be kept" }
        try {
            check(dup2(fileno(file), STDERR) >= 0) { "standard error cannot be redirected" }
            block()
        } finally {
            fflush(stderr)
            val restored = dup2(before, STDERR)
            close(before)
            check(restored >= 0) { "standard error is lost" }
        }
        rewind(file)
        val out = StringBuilder()
        memScoped {
            val line = allocArray<ByteVar>(LINE)
            while (true) out.append(fgets(line, LINE, file)?.toKString() ?: break)
        }
        return out.toString()
    } finally {
        fclose(file)
    }
}

/** One line: the logger's name, the level, the message and its cause. */
internal actual val platformLogShape = PlatformLogShape("kuicksilver: INFO ", causeOnTheLine = true)

private const val STDERR = 2
private const val LINE = 4096
