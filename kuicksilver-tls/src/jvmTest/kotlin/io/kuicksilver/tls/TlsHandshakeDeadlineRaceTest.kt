// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds

/**
 * A TLS handshake that completed as its deadline fired (after the handshake's loop ended, before the deadline's scope
 * completed) is a connection, not a handshake timeout.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class TlsHandshakeDeadlineRaceTest {
    private val caches = TestCaches()

    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @AfterTest fun reset() {
        TlsConnection.handshakeLoopEndedForTest = null
        caches.close()
    }

    @Test fun negative_aHandshakeCompletedAsItsDeadlineFiresIsAConnection() =
        runTest {
            val pair = ChannelPair()
            val deadline = 300.milliseconds
            var raced = false
            // the hook acts only for this test's client (the transport it reads)
            TlsConnection.handshakeLoopEndedForTest = { c ->
                if (c.transportInForTest === pair.clientIn) {
                    yield()
                    assertFalse(currentCoroutineContext().job.isCancelled, "the deadline is still to come")
                    testScheduler.advanceTimeBy(deadline) // it fires here
                    testScheduler.runCurrent()
                    raced = currentCoroutineContext().job.isCancelled
                }
            }
            val seams = RuntimeSeams(StandardTestDispatcher(testScheduler), testScheduler.timeSource)
            val s = async { TlsConnection.server(pair.serverIn, pair.serverOut, TcpFixtures.server(), seams) }
            val config = TcpFixtures.client { handshakeTimeout = deadline }
            TlsConnection.client(pair.clientIn, pair.clientOut, config, seams, caches.new()).close()
            assertTrue(raced, "the deadline fired once the handshake's loop had ended")
            s.await().close()
        }
}
