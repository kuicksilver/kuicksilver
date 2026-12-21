// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.h3

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * One engine's backoff is marked and cleared from the handshakes of every endpoint loop at once. Each change copies the map
 * of marks that the other threads copy at the same moment: on Kotlin/Native, copies of a snapshot whose views were not made
 * before it was shared crashed the process (SIGSEGV in `HashMap.putAll`, io.kuicksilver.native.SharedMap).
 */
class ResumptionBackoffConcurrencyTest {
    @Test fun marksAndClearsOnEightThreadsAtOnceKeepEveryHost() =
        runBlocking {
            val b = ResumptionBackoff({ 1_000_000L })
            withContext(Dispatchers.Default) {
                val go = CompletableDeferred<Unit>()
                coroutineScope {
                    repeat(THREADS) { w ->
                        launch {
                            go.await()
                            val host = "h$w.example"
                            repeat(ROUNDS) {
                                b.mark(host)
                                check(b.avoids(host)) { "$host lost its mark" }
                                check(b.clear(host)) { "$host had no mark to clear" }
                            }
                            b.mark(host)
                        }
                    }
                    go.complete(Unit)
                }
            }
            for (w in 0 until THREADS) {
                assertTrue(b.avoids("h$w.example"), "the last mark of every host stays")
                assertEquals(0, b.levelForTest("h$w.example"), "a cleared host starts again at the first level")
            }
            assertEquals(THREADS, b.onNetworkChanged().size, "and nothing else is marked")
        }

    private companion object {
        const val THREADS = 8
        const val ROUNDS = 5_000
    }
}
