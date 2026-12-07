// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.runBlocking
import java.nio.channels.DatagramChannel
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/**
 * A release round's waker is a datagram channel, not a pipe's sink. The waker is closed while still registered, and on a
 * Linux kernel before 4.1 a `poll` running across the `dup2` of that close can report `POLLNVAL` for it: a pipe's sink
 * throws `Error("POLLNVAL detected")` from the selection, which kills the selector, where a datagram channel only reports
 * its key not ready. The kernel race itself does not happen on the kernels the tests run on, so the choice is checked, and
 * that the datagram waker is writable at once on this OS: a waker that is not would hold every round to its timeout.
 */
class ReleaseWakerTest {
    @Test fun negative_theWakerIsNotAPipeSink() {
        SelectorManager(Dispatchers.IO).use { selector ->
            val waker = assertNotNull(openWaker(selector))
            try {
                assertIs<DatagramChannel>(waker)
            } finally {
                waker.close()
            }
        }
    }

    @Test fun theWakerIsSelectedAtOnce(): Unit =
        runBlocking {
            SelectorManager(Dispatchers.IO).use { selector ->
                val start = TimeSource.Monotonic.markNow()
                assertFalse(selectorIsClosed(selector), "a live selector probed as closed")
                val took = start.elapsedNow()
                // a waker never selected waits out the probe's whole timeout (SELECTOR_PROBE_TIMEOUT, 5 s)
                assertTrue(took < 3.seconds, "the waker was selected after $took")
            }
        }
}
