// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds

/**
 * A DNS answer that came as the query's timeout fired (after the wait for the lookup returned, before the timeout's scope
 * completed) is the answer: before, the query reported no answer although the lookup had one.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class KslDnsRaceTest {
    @AfterTest fun reset() {
        KslDns.queryForTest = null
    }

    @Test fun negative_anAnswerThatCameAsTheTimeoutFiresIsTheAnswer(): Unit =
        runTest {
            KslDns.queryForTest = { _, _, _, _ -> ByteArray(0) } // an answer without records
            var raced = false
            val seams = RuntimeSeams(StandardTestDispatcher(testScheduler), testScheduler.timeSource)
            val answer =
                withContext(seams) {
                    KslDns.query("example.test", 1, 200.milliseconds, null) {
                        yield() // returns through a resumption, as the wait does
                        assertFalse(currentCoroutineContext().job.isCancelled, "the timeout is still to come")
                        testScheduler.advanceTimeBy(200.milliseconds) // it fires here
                        testScheduler.runCurrent()
                        raced = currentCoroutineContext().job.isCancelled
                    }
                }
            assertTrue(raced, "the timeout fired once the lookup had answered")
            assertNotNull(answer, "the lookup had answered")
        }
}
