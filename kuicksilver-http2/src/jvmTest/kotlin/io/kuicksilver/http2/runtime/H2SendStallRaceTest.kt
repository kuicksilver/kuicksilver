// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalCoroutinesApi::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readBuffer
import io.kuicksilver.http2.http2Settings
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * A request body held up by the server's window: a window update taken as the send-stall bound fires (the timeout lands after
 * the wait returned, before the bound's scope completed) is progress, and the body goes on. Before, the stream failed as
 * stalled for a peer that had opened its window in time. Virtual time: the hook, which runs in that gap, moves the clock past
 * the bound.
 */
class H2SendStallRaceTest {
    @Test fun negative_aWindowTakenAsTheStallBoundFiresIsProgress() =
        runTest {
            val (client, server) =
                h2Pair(
                    http2Settings {
                        initialStreamWindow = WINDOW.toLong()
                        maxStreamWindow = WINDOW.toLong()
                    },
                )
            val received =
                backgroundScope.async {
                    val r = server.requests.receive()
                    r.body
                        .readBuffer()
                        .size
                        .toInt()
                        .also { r.respond(204, endStream = true) }
                }
            var waits = 0
            var fired = false
            client.rt.stallWaitedForTest = {
                if (waits++ == 0) {
                    val bound = currentCoroutineContext().job
                    assertTrue(bound.isActive, "the window came within the bound")
                    advanceTimeBy(BOUND_MILLIS + 1)
                    fired = bound.isCancelled
                }
            }
            val s = client.request(endStream = false, fields = listOf("content-length" to "${2 * WINDOW}"))
            s.sendBody(ByteReadChannel(ByteArray(2 * WINDOW)), stallMillis = BOUND_MILLIS) { AssertionError("stalled") }
            assertTrue(fired, "the bound fired after the window came")
            assertEquals(2 * WINDOW, received.await(), "the whole body arrived")
        }

    private companion object {
        const val WINDOW = 16_384
        const val BOUND_MILLIS = 300L
    }
}
