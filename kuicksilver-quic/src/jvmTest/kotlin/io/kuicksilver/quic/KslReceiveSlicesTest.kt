// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.test.Test
import kotlin.test.assertEquals

/** The accelerated receive returns its blocking thread between 100 ms slices, so idle sockets do not pin Dispatchers.IO; runs everywhere, the socket is simulated. */
class KslReceiveSlicesTest {
    @Test
    fun idleReceiversShareOneBlockingThread() = share { EmptyCoroutineContext }

    /** Callers on the blocking dispatcher itself (an application on `Dispatchers.IO`): withContext to it runs on at once. */
    @Test
    fun idleReceiversOnTheBlockingDispatcherShareItsThread() = share { it }

    private fun share(caller: (blocking: CoroutineContext) -> CoroutineContext) =
        runTest {
            // fewer threads than sockets: the case of 80 endpoints on a 64-thread pool. A dispatcher of one task at a time is one thread
            val oneThread = StandardTestDispatcher(testScheduler)
            val log = ArrayList<Int>()

            fun receiver(id: Int) =
                async(caller(oneThread)) {
                    var slices = 0
                    KslDatagramIo.receiveInSlices(oneThread, { false }) {
                        log += id
                        if (++slices == 10) 1 else 0
                    }
                }
            listOf(receiver(1), receiver(2)).awaitAll()
            assertEquals(List(20) { 1 + it % 2 }, log, "the sockets take turns, a slice each")
        }
}
