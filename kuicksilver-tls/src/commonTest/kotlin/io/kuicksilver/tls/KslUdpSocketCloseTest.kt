// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/** [KslUdpSocket.close] while another thread is inside a native call of the socket. */
class KslUdpSocketCloseTest {
    @BeforeTest fun load() {
        KslLoader.ensureLoaded()
    }

    /**
     * The close waits for a caller still inside (here one that leaves after the close slept [SLEEPS] times) without spinning on
     * its core: it looked at the count in a hot loop, millions of times over a long wait, on what is usually an endpoint's loop
     * thread.
     */
    @Test fun closeWaitsForACallerInsideWithoutSpinning() {
        if (!KslUdpSocket.supported) return
        val socket = KslUdpSocket.open(KslUdpSocket.encodeAddress(byteArrayOf(127, 0, 0, 1), 0), 0)
        assertTrue(socket.enterForTest())
        val slept = CompletableDeferred<Unit>()
        var sleeps = 0 // the closing thread's
        socket.closeSleptForTest = {
            if (++sleeps == SLEEPS && slept.complete(Unit)) socket.leaveForTest()
        }
        val started = TimeSource.Monotonic.markNow()
        runBlocking {
            val closing = launch(Dispatchers.Default) { socket.close() }
            try {
                withTimeout(10.seconds) { slept.await() }
            } finally {
                if (slept.complete(Unit)) socket.leaveForTest() // a close that never sleeps ends too, and the test fails
            }
            closing.join()
        }
        assertEquals(SLEEPS, sleeps, "the close ended with the first look after the caller left")
        // the sleeps are real: half a millisecond each at the least, whatever the platform's timer rounds to
        assertTrue(started.elapsedNow() >= (SLEEPS / 2).milliseconds, "$SLEEPS sleeps took ${started.elapsedNow()}")
        // a short spin first, then one look for each sleep
        assertTrue(socket.closeLooksForTest in SLEEPS..200 + SLEEPS, "the close looked ${socket.closeLooksForTest} times")
    }

    /**
     * A close racing a shutdown that has set its flag but not yet made its native call waits for that call: it freed the
     * native object at once (the shutdown was not counted as inside), and the shutdown then ran on freed memory, which can
     * shut down whatever socket took the block or write to descriptor 0. The shutdown is held until the close either waits
     * for it or is over; without the fix it is over, and this test fails, or crashes the process on the freed memory.
     */
    @Test fun negative_aCloseRacingAShutdownWaitsForItsNativeCall() {
        if (!KslUdpSocket.supported) return
        val socket = KslUdpSocket.open(KslUdpSocket.encodeAddress(byteArrayOf(127, 0, 0, 1), 0), 0)
        runBlocking {
            var closer: Job? = null
            var closedInTheGap = true
            val waits = CompletableDeferred<Unit>()
            socket.closeSleptForTest = { waits.complete(Unit) }
            socket.beforeNativeShutdownForTest = {
                val c = launch(Dispatchers.Default) { socket.close() }
                closer = c
                closedInTheGap =
                    runBlocking {
                        withTimeout(10.seconds) {
                            select {
                                waits.onAwait { false }
                                c.onJoin { true }
                            }
                        }
                    }
            }
            try {
                socket.shutdown()
            } finally {
                socket.beforeNativeShutdownForTest = null
            }
            withTimeout(5.seconds) { closer!!.join() }
            assertFalse(closedInTheGap, "the close freed the socket while the shutdown was still to make its native call")
            assertTrue(socket.isClosed)
        }
    }

    private companion object {
        const val SLEEPS = 20
    }
}
