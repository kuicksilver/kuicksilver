// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.io

import io.kuicksilver.annotations.InternalKuicksilverApi
import java.io.IOException
import java.nio.channels.ClosedChannelException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame

class ChannelCallsTest {
    private val calls = ChannelCalls()
    private val events = mutableListOf<String>()

    @Test fun aCloseWithNoCallRunningRunsAtOnce() {
        assertEquals(7, calls.call { 7 })
        calls.close { events += "closed" }
        assertEquals(listOf("closed"), events)
    }

    /** Two calls overlap: the close waits for the one that ends last, whichever began first. */
    @Test fun negative_aCloseDoesNotRunUnderACall() {
        calls.enter()
        calls.enter()
        calls.close { events += "closed" }
        assertEquals(emptyList(), events, "closed under two calls")
        calls.leave()
        assertEquals(emptyList(), events, "closed under a call")
        calls.leave()
        assertEquals(listOf("closed"), events)
    }

    /** A call after a close was asked for would keep it from running for as long as calls overlap. */
    @Test fun negative_noCallStartsOnceACloseWasAskedFor() {
        calls.enter()
        calls.close { events += "closed" }
        assertFailsWith<ClosedChannelException> { calls.call { events += "called" } }
        assertEquals(emptyList(), events)
        calls.leave()
        assertFailsWith<ClosedChannelException> { calls.call { events += "called" } }
        assertEquals(listOf("closed"), events)
    }

    @Test fun everyCloseRunsOnceInOrder() {
        calls.enter()
        calls.close { events += "first" }
        calls.close { events += "second" }
        calls.leave()
        calls.close { events += "third" }
        assertEquals(listOf("first", "second", "third"), events)
    }

    /** The channel closed by the thread that is inside the call itself: on its way out too. */
    @Test fun aCloseFromInsideTheCallRunsAsItEnds() {
        val result =
            calls.call {
                calls.close { events += "closed" }
                events += "in the call"
                "result"
            }
        assertEquals("result", result)
        assertEquals(listOf("in the call", "closed"), events)
    }

    @Test fun aCallThatFailsClosesToo() {
        val failure = IOException("reset")
        val thrown =
            assertFailsWith<IOException> {
                calls.call {
                    calls.close { events += "closed" }
                    throw failure
                }
            }
        assertSame(failure, thrown)
        assertEquals(listOf("closed"), events)
    }

    /** A close that fails keeps no other from running, and is no failure of the call it waited for. */
    @Test fun negative_aFailedCloseIsNotTheCallsAndStopsNoOther() {
        val result =
            calls.call {
                calls.close { throw IOException("close") }
                calls.close { events += "closed" }
                1
            }
        assertEquals(1, result)
        assertEquals(listOf("closed"), events)
        val own = IOException("own")
        assertSame(own, assertFailsWith<IOException> { calls.close { throw own } })
    }
}
