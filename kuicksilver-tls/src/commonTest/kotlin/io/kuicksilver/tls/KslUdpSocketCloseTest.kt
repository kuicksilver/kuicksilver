// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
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
     * The close waits for a caller still inside (here one that stays 300 ms) without spinning on its core: it looked at the
     * count in a hot loop, millions of times over such a wait, on what is usually an endpoint's loop thread.
     */
    @Test fun closeWaitsForACallerInsideWithoutSpinning() {
        if (!KslUdpSocket.supported) return
        val socket = KslUdpSocket.open(KslUdpSocket.encodeAddress(byteArrayOf(127, 0, 0, 1), 0), 0)
        assertTrue(socket.enterForTest())
        var waited = kotlin.time.Duration.ZERO
        runBlocking {
            // the clock starts before the caller's stay does: a correct close then measures at least the 300 ms
            val started = TimeSource.Monotonic.markNow()
            val leaving =
                launch(Dispatchers.Default) {
                    delay(300)
                    socket.leaveForTest()
                }
            socket.close()
            waited = started.elapsedNow()
            assertTrue(waited >= 300.milliseconds, "the close did not wait for the caller inside")
            leaving.join()
        }
        // about one look per millisecond once it sleeps, however long the caller's leave was held up on a busy host (the
        // bound follows the measured wait: a fixed one failed a correct close that had to wait longer); a spin made millions
        val bound = 200 + 2 * waited.inWholeMilliseconds
        assertTrue(socket.closeLooksForTest in 1..bound, "the close looked ${socket.closeLooksForTest} times in $waited")
    }

    /**
     * A close racing a shutdown that has set its flag but not yet made its native call waits for that call: it freed the
     * native object at once (the shutdown was not counted as inside), and the shutdown then ran on freed memory, which can
     * shut down whatever socket took the block or write to descriptor 0. Without the fix this test fails, or crashes the
     * process on the freed memory; a close not scheduled within the 300 ms only lets the bug pass, it never fails the test.
     */
    @Test fun negative_aCloseRacingAShutdownWaitsForItsNativeCall() {
        if (!KslUdpSocket.supported) return
        val socket = KslUdpSocket.open(KslUdpSocket.encodeAddress(byteArrayOf(127, 0, 0, 1), 0), 0)
        runBlocking {
            var closer: Job? = null
            var closedInTheGap = true
            socket.beforeNativeShutdownForTest = {
                val c = launch(Dispatchers.Default) { socket.close() }
                closer = c
                runBlocking { delay(300) }
                closedInTheGap = c.isCompleted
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
}
