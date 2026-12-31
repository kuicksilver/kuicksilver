// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.InternalAPI
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.Executors
import kotlin.test.Test
import kotlin.test.assertNotNull
import kotlin.time.Duration.Companion.seconds

/**
 * Two coroutines of an application that wait for the first bytes of one [BodyChannel] at the same time, on two threads:
 * both wait on the one signal it has, so each wake-up reaches one of them and none is left for good.
 */
@OptIn(InternalAPI::class)
class BodyChannelReadersRaceTest {
    @Test fun negative_twoReadersThatWaitFirstTogetherAreBothWoken() {
        val threads = List(2) { Executors.newSingleThreadExecutor().asCoroutineDispatcher() }
        val scope = CoroutineScope(SupervisorJob())
        try {
            runBlocking {
                repeat(ROUNDS) { round ->
                    val body = BodyChannel()
                    val together = CyclicBarrier(2)
                    val readers =
                        threads.map { t ->
                            scope.async(t) {
                                together.await()
                                runCatching { body.awaitContent(1) }.exceptionOrNull()
                            }
                        }
                    // a thread that runs something else has left its reader waiting
                    threads.forEach { withContext(it) {} }
                    body.cancel(IOException("first"))
                    val left: Deferred<Throwable?> =
                        withTimeout(10.seconds) { select { readers.forEachIndexed { i, r -> r.onAwait { readers[1 - i] } } } }
                    body.cancel(IOException("second"))
                    assertNotNull(withTimeout(10.seconds) { left.await() }, "round $round")
                }
            }
        } finally {
            scope.cancel()
            threads.forEach { it.close() }
        }
    }

    private companion object {
        const val ROUNDS = 5_000
    }
}
