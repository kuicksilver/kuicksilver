// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.kuicksilver.testkit.steppedTest
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * [keptWithin], the bound of the platform lookups (Android's HTTPS and address queries through DnsResolver, the Apple PAC
 * evaluation, its host lookups, script runs and downloads): an answer the block returned as the timeout fired (the timeout
 * lands on another thread after the block returned, before the timeout's scope completed) is the answer. Those platform
 * paths run only on their targets; this is the code they share, run here.
 */
class KeptWithinTest {
    @Test fun negative_anAnswerReturnedAsTheTimeoutFiresIsKept() =
        steppedTest {
            val timeout = 10.seconds
            val got =
                asDeadlineFires(timeout) { hold ->
                    val answer = CompletableDeferred<String>()
                    coroutineScope {
                        // the wait starts first, then the answer comes (from another thread, as a platform callback's)
                        val wait = async(start = CoroutineStart.UNDISPATCHED) { keptWithin(timeout, hold) { answer.await() } }
                        answer.complete("answer")
                        wait.await()
                    }
                }
            assertEquals("answer", got.getOrThrow())
        }

    @Test fun aBlockThatGivesNullOrRunsOutGivesNull() =
        virtualTest {
            assertNull(keptWithin(1.seconds) { null })
            assertEquals(Duration.ZERO, elapsed, "the block's null is given at once")
            assertNull(keptWithin(10.milliseconds) { awaitCancellation() })
            assertEquals(10.milliseconds, elapsed, "a block that runs out gives null as the timeout fires")
        }
}
