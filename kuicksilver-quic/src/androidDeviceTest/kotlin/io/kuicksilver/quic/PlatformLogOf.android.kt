// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import android.os.Process
import android.util.Log
import java.util.Timer
import java.util.UUID
import kotlin.concurrent.schedule

/**
 * The lines of the library's tag that this process wrote to Logcat while [block] ran: an application may read its own lines.
 * A marker before and one after bound them. logd takes lines on its own thread, so logcat follows the log until the second
 * marker comes; a log that never shows it ends as the timer stops logcat.
 */
internal actual fun platformLogOf(block: () -> Unit): String {
    val id = UUID.randomUUID().toString()
    Log.i(MARKER, "begin $id")
    block()
    Log.i(MARKER, "end $id")
    val logcat = ProcessBuilder("logcat", "-v", "tag", "--pid=${Process.myPid()}").redirectErrorStream(true).start()
    val limit = Timer(true).apply { schedule(10_000) { logcat.destroy() } }
    try {
        val shown = ArrayList<String>()
        for (line in logcat.inputStream.bufferedReader().lineSequence()) {
            if ("end $id" in line) {
                val since = shown.indexOfFirst { "begin $id" in it }
                check(since >= 0) { "Logcat shows the second marker without the first: $shown" }
                return shown.drop(since).filter { it.substringAfter('/').startsWith("Kuicksilver:") }.joinToString("\n")
            }
            shown += line
        }
        error("Logcat did not show this process's lines within 10 s: $shown")
    } finally {
        limit.cancel()
        logcat.destroy()
    }
}

private const val MARKER = "KslLogOf"

/** Logcat in the `tag` format: the level's letter and the tag; the logger hands the cause to Log, which writes its stack trace below. */
internal actual val platformLogShape = PlatformLogShape("I/Kuicksilver: ", causeOnTheLine = false)
