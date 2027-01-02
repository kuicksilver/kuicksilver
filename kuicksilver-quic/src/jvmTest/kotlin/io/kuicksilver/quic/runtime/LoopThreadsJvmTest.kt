// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import kotlinx.coroutines.Dispatchers
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertSame

class LoopThreadsJvmTest {
    /**
     * An endpoint's own loop waits in the socket, so its thread comes from the dispatcher meant for that. On a
     * `Dispatchers.Default` worker what the loop had just woken stayed in the worker's own queue for the length of the wait:
     * a 1 MiB HTTP/3 response over loopback took 110 ms instead of 9 ms on macOS. The time itself depends on the host, so
     * this pins the choice.
     */
    @Test fun theOwnLoopTakesItsThreadFromTheIoDispatcher() {
        assertSame(Dispatchers.IO, loopThreads)
        assertEquals("LoopDispatcher(${Dispatchers.IO.limitedParallelism(1)})", EndpointLoop.ownDispatcher().toString())
    }
}
