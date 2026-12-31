// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.http3.webtransport

import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.WebTransportSession
import io.kuicksilver.http3.runtime.PROMPT
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import io.kuicksilver.testkit.beforeNextLook
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.job
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * A capsule write that [WtSessionImpl.closeTimeout] bounds and that is done as the deadline fires (the timeout lands on
 * another thread after the write returned, before the deadline's scope completed) counts as written: no RESET_STREAM
 * after a close capsule and FIN, no failed drain() for a WT_DRAIN_SESSION that went out. In virtual time the hook
 * returns once the deadline has cancelled its block, every time.
 */
class WtCloseDeadlineRaceTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Runs [attempt] on a new session of the pair whose write under the deadline returns only once that has cancelled it. */
    private suspend fun CoroutineScope.raced(
        p: H3Pair,
        attempt: suspend (client: WtSessionImpl, server: WebTransportSession) -> Unit,
    ) {
        val (client, server) = sessions(p)
        val c = client as WtSessionImpl
        var reached = false
        c.closeWrittenForTest = {
            // the block completes through a resumption, as a real write does
            val job = currentCoroutineContext().job
            withContext(NonCancellable) { while (!job.isCancelled) beforeNextLook() } // the deadline fires
            reached = true
        }
        attempt(c, server)
        assertTrue(reached, "the deadline did not fire on a write that was done")
    }

    @Test fun negative_aDrainWrittenAsTheDeadlineFiresIsNotReportedUnwritten() =
        virtualTest {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                raced(p) { c, server ->
                    c.drain() // threw WebTransportException.Timeout and reset the session
                    assertFalse(c.closed.isCompleted, "a drain that was written leaves the session open")
                    withTimeout(PROMPT) { server.drainRequested.first { it } }
                }
            }
        }

    @Test fun negative_aCloseWrittenAsTheDeadlineFiresIsNotReset() =
        virtualTest {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                raced(p) { c, server ->
                    c.close(7, "raced")
                    assertEquals(0, c.connectResetsForTest, "the close capsule and FIN went out: no RESET_STREAM may discard them")
                    val seen = withTimeout(PROMPT) { server.closed.await() }
                    assertEquals(7L, seen.code)
                }
            }
        }
}
