// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.assertFalse
import kotlin.time.Duration.Companion.seconds

/** The threads plain `Dispatchers.IO` has (a JVM on a host with more cores has as many as cores). */
internal const val IO_THREADS = 64

/**
 * Runs [block] while every thread of plain `Dispatchers.IO` is blocked, as by an application whose code blocks them all
 * (JDBC, `runBlocking`), and checks at the end that they were. More blockers are launched than any host has threads: those
 * that found none queue, and whatever is dispatched there later queues behind them.
 */
internal suspend fun <T> withIoThreadsBlocked(block: suspend () -> T): T {
    val release = Job()
    val blocked = MutableStateFlow(0)
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    val blockers =
        List(1024) {
            scope.launch {
                blocked.update { it + 1 }
                runBlocking { release.join() }
            }
        }
    val behind = scope.launch {}
    try {
        withTimeout(20.seconds) { blocked.first { it >= IO_THREADS } }
        val result = block()
        assertFalse(behind.isCompleted, "a thread of Dispatchers.IO was free")
        return result
    } finally {
        release.complete()
        (blockers + behind).joinAll()
    }
}
