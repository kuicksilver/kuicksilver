// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.h2

import io.kuicksilver.ktor.client.BackoffSchedule
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * The routes whose server asked for HTTP/1.1 (RFC 9113 section 7, HTTP_1_1_REQUIRED): one refusal is one mark however many
 * requests met it, and only a refusal after the period ended is a new one.
 */
class H2RefusedRoutesTest {
    private var now = 1_000L
    private val routes = H2RefusedRoutes { now }

    /** Every stream of a connection fails with its GOAWAY and marks the route: that is one refusal, 5 minutes. */
    @Test fun negative_theStreamsOfOneRefusalMarkTheRouteOnce() {
        repeat(11) { routes.mark("a") }
        now += BackoffSchedule.BASE_MILLIS - 1
        assertTrue(routes.isRefused("a"), "within the first period")
        now += 1
        assertFalse(routes.isRefused("a"), "the first period is ${BackoffSchedule.BASE_MILLIS} ms")
    }

    /** A mark late in the period neither prolongs it nor counts for the next one. */
    @Test fun negative_aMarkWhileTheRouteIsRefusedDoesNotProlongThePeriod() {
        routes.mark("a")
        now += BackoffSchedule.BASE_MILLIS - 1
        routes.mark("a")
        now += 1
        assertFalse(routes.isRefused("a"))
        routes.mark("a")
        now += BackoffSchedule.periodMillis(1) - 1
        assertTrue(routes.isRefused("a"), "the second refusal: the second period")
        now += 1
        assertFalse(routes.isRefused("a"))
    }

    /** A refusal after each period doubles it, up to the longest; a change of the network forgets the level. */
    @Test fun aRefusalAfterThePeriodDoublesIt() {
        for (level in 0..12) {
            routes.mark("a")
            routes.mark("a")
            val period = minOf(BackoffSchedule.BASE_MILLIS shl level, BackoffSchedule.MAX_MILLIS)
            now += period - 1
            assertTrue(routes.isRefused("a"), "level $level")
            now += 1
            assertFalse(routes.isRefused("a"), "level $level")
        }
        routes.onNetworkChanged()
        routes.mark("a")
        now += BackoffSchedule.BASE_MILLIS
        assertFalse(routes.isRefused("a"), "the first level again")
        assertEquals(1, routes.size)
    }

    /** The routes are independent of each other. */
    @Test fun aMarkIsItsRoutesAlone() {
        routes.mark("a")
        assertFalse(routes.isRefused("b"))
        now += BackoffSchedule.BASE_MILLIS - 1
        routes.mark("b")
        now += 1
        assertFalse(routes.isRefused("a"))
        assertTrue(routes.isRefused("b"))
    }
}
