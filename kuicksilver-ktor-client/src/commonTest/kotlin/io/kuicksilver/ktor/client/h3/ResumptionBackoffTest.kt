// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.h3

import io.kuicksilver.ktor.client.bootTimeMillis
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * The "no resumption" backoff after a `ServerConnectionIdChanged` on a resumed handshake (an msquic server, msquic#4905): the
 * broken alternatives' schedule, 5 minutes doubling at each new mark up to 2 days, per host, forgotten on a network change,
 * timed by one clock that is never stepped and counts sleep (the boot clock; here an injected one).
 */
class ResumptionBackoffTest {
    private var now = 1_000_000L

    private fun backoff() = ResumptionBackoff({ now })

    private fun pass(ms: Long) {
        now += ms
    }

    @Test fun theBackoffDoublesUpToTwoDaysAndEnds() {
        val b = backoff()
        assertFalse(b.avoids("a"))
        var period = ResumptionBackoff.BASE_MILLIS
        repeat(12) { i ->
            b.mark("a")
            assertEquals(i, b.levelForTest("a"))
            assertTrue(b.avoids("a"), "level $i")
            pass(period - 1)
            assertTrue(b.avoids("a"), "level $i: still within $period ms")
            pass(1)
            assertFalse(b.avoids("a"), "level $i: over after $period ms")
            period = minOf(period * 2, ResumptionBackoff.MAX_MILLIS)
        }
        assertEquals(ResumptionBackoff.MAX_MILLIS, period, "capped at 2 days")
        assertFalse(b.avoids("b"), "per host")
    }

    @Test fun negative_aNetworkChangeForgetsTheBackoff() {
        val b = backoff()
        b.mark("a")
        pass(ResumptionBackoff.BASE_MILLIS)
        b.mark("a")
        assertEquals(1, b.levelForTest("a"))
        b.onNetworkChanged()
        assertFalse(b.avoids("a"))
        assertEquals(-1, b.levelForTest("a"), "the level starts again")
    }

    /**
     * A wall clock stepped forward (NTP, a user) must not end a backoff early, and before 0.3.0 final it did: a period ended
     * on whichever of the monotonic and the wall clock passed it first. Now one clock times it, by default the boot clock
     * (never stepped, sleep counted). This pins the wiring (what the default backoff reads is that clock, read between two
     * readings of it); that the boot clock itself takes no wall clock step is the platform's, not testable here.
     */
    @Test fun negative_theBackoffRunsOnTheBootClockAlone() {
        val before = bootTimeMillis()
        val read = ResumptionBackoff().clockForTest()
        val after = bootTimeMillis()
        assertTrue(read in before..after, "$read in $before..$after")
    }

    /** A period ends exactly when its clock has passed it, however the clock got there (a device asleep included). */
    @Test fun aPeriodEndsWhenItsClockPassesIt() {
        val b = backoff()
        b.mark("a")
        now += ResumptionBackoff.BASE_MILLIS - 1
        assertTrue(b.avoids("a"))
        assertFalse(b.needsSettle("a"))
        now += 1
        assertFalse(b.avoids("a"))
        assertTrue(b.needsSettle("a"))
    }

    /** The boot clock never goes back between two readings. */
    @Test fun theBootClockIsMonotonic() {
        var last = bootTimeMillis()
        repeat(10_000) {
            val t = bootTimeMillis()
            assertTrue(t >= last, "$t after $last")
            last = t
        }
    }

    /** At most MAX_HOSTS hosts are kept: a new one evicts the least recently marked. */
    @Test fun negative_theHostListIsBounded() {
        val b = backoff()
        for (i in 0 until ResumptionBackoff.MAX_HOSTS) b.mark("h$i")
        b.mark("new")
        assertTrue(b.avoids("new"))
        assertFalse(b.avoids("h0"), "the least recently marked went")
        assertEquals(-1, b.levelForTest("h0"))
        assertTrue(b.avoids("h1") && b.avoids("h${ResumptionBackoff.MAX_HOSTS - 1}"))
    }

    /**
     * A mark while the host's backoff lives is the same failure seen again (the call's failure path and the handshake watcher
     * both report it; nothing resumes during a backoff): it changes neither the level nor the end.
     */
    @Test fun negative_aMarkWhileTheBackoffLivesChangesNothing() {
        val b = backoff()
        b.mark("a")
        pass(ResumptionBackoff.BASE_MILLIS - 10)
        b.mark("a")
        assertEquals(0, b.levelForTest("a"), "not doubled")
        pass(10)
        assertFalse(b.avoids("a"), "the first mark's end stands")
        b.mark("a")
        assertEquals(1, b.levelForTest("a"), "a new failure after the end doubles")
    }

    @Test fun theForgettingCallsNameTheHostsThatHadAMark() {
        val b = backoff()
        b.mark("a")
        b.mark("b")
        assertEquals(true, b.clear("a"))
        assertEquals(false, b.clear("a"))
        assertEquals(listOf("b"), b.onNetworkChanged())
        assertEquals(emptyList(), b.onNetworkChanged())
    }

    @Test fun clearForgetsOneHost() {
        val b = backoff()
        b.mark("a")
        b.mark("b")
        b.clear("a")
        assertFalse(b.avoids("a"))
        assertEquals(-1, b.levelForTest("a"))
        assertTrue(b.avoids("b"))
    }

    /**
     * The end of each backoff period is seen once (the pool then drops the tickets stored during the period, so the first
     * connection after it is a full handshake): not while the mark lives, once after it, not again until a new mark ended.
     */
    @Test fun negative_theEndOfAPeriodIsSettledOnce() {
        val b = backoff()
        assertFalse(b.settleExpired("a"), "no mark")
        b.mark("a")
        assertFalse(b.needsSettle("a"), "the period runs")
        assertFalse(b.settleExpired("a"), "the period runs")
        pass(ResumptionBackoff.BASE_MILLIS)
        assertTrue(b.needsSettle("a"), "the period ended, not settled yet")
        assertTrue(b.settleExpired("a"), "the period ended")
        assertFalse(b.needsSettle("a"), "settled")
        assertFalse(b.settleExpired("a"), "once")
        assertEquals(0, b.levelForTest("a"), "the level stays for the next mark")
        b.mark("a")
        assertFalse(b.settleExpired("a"))
        pass(2 * ResumptionBackoff.BASE_MILLIS)
        assertTrue(b.settleExpired("a"), "a new period ends again")
        b.expireForTest("a")
        assertTrue(b.settleExpired("a"), "the tests' early end too")
    }
}
