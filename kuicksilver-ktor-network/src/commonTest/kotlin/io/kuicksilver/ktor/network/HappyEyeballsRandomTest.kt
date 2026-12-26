// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.ktor.network

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import kotlinx.io.IOException
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Races of random addresses on virtual time, held to the rule of [raceAddresses] as this file states it, from what the race
 * asked for and when, never from its state:
 *
 * - it fails only when both lookups answered, every address they gave was tried, no attempt with a route runs, and, where
 *   it ends attempts without a route, 250 ms after the last of these happened and an address was known to be reachable;
 * - it stays on only for one of these reasons, and when nothing says that any address can be reached;
 * - attempts start at least 10 ms apart, and each is asked about its route once, and once more at the most;
 * - after the end nothing runs, and every connection but the one returned is closed.
 */
class HappyEyeballsRandomTest {
    private enum class End { Connects, Fails, Silent }

    /** One address: when its attempt ends, and how; whether the first question finds a route, and the second one. */
    private class Host(
        val address: TcpAddress,
        val end: End,
        val after: Long,
        val routed: Boolean,
        val routedLater: Boolean,
        /** Its failure proves an answer, whatever the route. */
        val answers: Boolean,
        /** Its connection is there just as the attempt is cancelled: nobody takes it. */
        val connectsAsCancelled: Boolean,
    ) {
        var startedAt = -1L
        var endedAt = -1L
        var foundAt = -1L
        var cutAt = -1L
        var asked = 0
        var askedAgain = 0

        fun hasRoute() = routed || foundAt >= 0

        fun tells() = end == End.Fails && endedAt >= 0 && (answers || routed || (foundAt in 0..<endedAt))

        override fun toString() =
            "$address $end after $after, routed=$routed/$routedLater, answers=$answers: started $startedAt, ended $endedAt, cut $cutAt"
    }

    private class Lookup(
        val after: Long?,
        val hosts: List<Host>,
        val fails: Boolean,
    ) {
        var askedAt = -1L
        var answeredAt = -1L
    }

    private fun host(
        r: Random,
        ipv6: Boolean,
        n: Int,
    ): Host {
        val bytes = if (ipv6) ByteArray(16).also { "20010db8".hexToByteArray().copyInto(it) } else byteArrayOf(192.toByte(), 0, 2, 0)
        bytes[bytes.size - 1] = n.toByte()
        // mostly failures and silence: a connection ends the race before the rest of the rule matters
        val end = listOf(End.Connects, End.Fails, End.Fails, End.Fails, End.Silent, End.Silent)[r.nextInt(6)]
        return Host(
            TcpAddress(bytes, 443),
            end,
            r.nextLong(0, 1_500),
            r.nextBoolean(),
            r.nextInt(3) == 0,
            r.nextInt(3) == 0,
            r.nextInt(3) == 0,
        )
    }

    private fun lookup(
        r: Random,
        ipv6: Boolean,
    ) = Lookup(
        if (r.nextInt(12) == 0) null else r.nextLong(0, 400),
        List(r.nextInt(4)) { host(r, ipv6, it + 1) },
        r.nextInt(6) == 0,
    )

    @Test fun negative_theRaceEndsWhenTheRuleSaysAndLeavesNothing() =
        runTest(timeout = 60.seconds) {
            val seen = HashMap<String, Int>()
            for (seed in 0 until 600) race(seed).let { seen[it] = (seen[it] ?: 0) + 1 }
            // the scenarios reach every kind of end
            for (kind in listOf("won", "failed", "failed, attempts cut", "goes on")) assertTrue((seen[kind] ?: 0) >= 20, "$seen")
        }

    private suspend fun TestScope.race(seed: Int): String {
        val r = Random(seed)
        val lookups = mapOf(true to lookup(r, true), false to lookup(r, false))
        val only = r.nextInt(4) == 0
        val attemptDelay = listOf(100.milliseconds, 250.milliseconds, 2.seconds, Duration.INFINITE)[r.nextInt(4)]
        val hosts =
            lookups.values
                .filter { !it.fails }
                .flatMap { it.hosts }
                .associateBy { it.address }
        val from = currentTime

        fun now() = currentTime - from
        var running = 0
        val open = HashSet<TcpAddress>()
        val resolution =
            object : AddressResolution {
                override val ipv6Only = only

                override suspend fun addresses(ipv6: Boolean): List<TcpAddress> {
                    val l = lookups.getValue(ipv6)
                    assertEquals(-1L, l.askedAt, "seed $seed: asked twice")
                    l.askedAt = now()
                    if (l.after == null) awaitCancellation()
                    delay(l.after)
                    l.answeredAt = now()
                    if (l.fails) throw IOException("no answer")
                    return l.hosts.map { it.address }
                }
            }
        var endedAt = -1L
        val race =
            backgroundScope.async {
                runCatching {
                    raceAddresses(
                        "example.test",
                        resolution,
                        attemptDelay,
                        { l -> interleaveFamilies(l.sortedBy { !it.isIpv6 }) },
                        connect = { a ->
                            val h = hosts.getValue(a)
                            assertEquals(-1L, h.startedAt, "seed $seed: tried twice")
                            h.startedAt = now()
                            running++
                            try {
                                try {
                                    if (h.end == End.Silent) awaitCancellation()
                                    delay(h.after)
                                } catch (e: CancellationException) {
                                    if (!h.connectsAsCancelled) throw e
                                    open += a
                                    return@raceAddresses a
                                }
                                h.endedAt = now()
                                if (h.end == End.Fails) throw IOException("$a failed")
                                open += a
                                a
                            } finally {
                                running--
                            }
                        },
                        close = { open -= it },
                        noRoute = { a ->
                            hosts.getValue(a).asked++
                            !hosts.getValue(a).routed
                        },
                        routeFound = { a ->
                            val h = hosts.getValue(a)
                            h.askedAgain++
                            if (h.routedLater) h.foundAt = now()
                            h.routedLater
                        },
                        cut = { a, _ -> hosts.getValue(a).cutAt = now() },
                        saysNothing = { a, _, withoutRoute -> withoutRoute && !hosts.getValue(a).answers },
                    )
                }.also { endedAt = now() }
            }
        testScheduler.advanceTimeBy(HORIZON.milliseconds)
        testScheduler.runCurrent()

        val what =
            "seed $seed, ipv6Only=$only, $attemptDelay, lookups ${lookups.values.map { it.askedAt to it.answeredAt }}, end $endedAt:\n" +
                hosts.values.joinToString("\n")
        val starts =
            hosts.values
                .map { it.startedAt }
                .filter { it >= 0 }
                .sorted()
        assertTrue(starts.zipWithNext().all { (a, b) -> b - a >= 10 }, "starts too close: $what")
        for (h in hosts.values) assertTrue(h.asked == (if (h.startedAt >= 0) 1 else 0) && h.askedAgain <= 1, "asked: $what")
        val lookupOut = lookups.values.any { it.answeredAt < 0 }
        // an answer that came as the race ended may not have been taken in
        val untried =
            lookups.values
                .filter { !it.fails && it.answeredAt >= 0 && (endedAt < 0 || it.answeredAt < endedAt) }
                .flatMap { it.hosts }
                .any { it.startedAt < 0 }
        val alive = hosts.values.filter { it.startedAt >= 0 && it.endedAt < 0 }
        val told = hosts.values.filter { it.tells() }

        if (endedAt < 0) {
            val nothingReached = told.isEmpty() && alive.isNotEmpty() && !untried
            assertTrue(lookupOut || alive.any { it.hasRoute() } || nothingReached, "nothing to wait for: $what")
            race.cancelAndJoin()
            testScheduler.runCurrent()
            assertEquals(0, running, "attempts run on after the cancellation: $what")
            assertEquals(emptySet(), open, "left open: $what")
            return "goes on"
        }
        assertEquals(0, running, "attempts run on: $what")
        val result = race.await()
        assertEquals(setOfNotNull(result.getOrNull()), open, "left open: $what")
        if (result.isSuccess) {
            assertEquals(endedAt, hosts.getValue(result.getOrThrow()).endedAt, "not at once: $what")
            assertTrue(hosts.values.all { it.cutAt < 0 }, "reported though another one won: $what")
            return "won"
        }
        assertTrue(!lookupOut, "a lookup was out: $what")
        assertTrue(!untried, "an address was not tried: $what")
        assertTrue(alive.none { it.hasRoute() }, "an attempt with a route ran: $what")
        assertEquals(alive.toSet(), hosts.values.filter { it.cutAt == endedAt }.toSet(), "not each cut attempt is reported: $what")
        val message = result.exceptionOrNull()?.message
        if (told.isNotEmpty()) assertTrue(told.any { message == "${it.address} failed" }, "$message hides an answer: $what")
        if (alive.isEmpty()) return "failed"
        assertTrue(told.isNotEmpty(), "no address was reached: $what")
        assertTrue(alive.all { it.askedAgain == 1 }, "not asked about a route again: $what")
        if (hosts.values.none { it.foundAt >= 0 }) {
            val last =
                maxOf(
                    lookups.values.maxOf { it.answeredAt },
                    starts.last(),
                    maxOf(told.minOf { it.endedAt }, hosts.values.filter { it.routed }.maxOfOrNull { it.endedAt } ?: 0),
                )
            assertEquals(last + 250, endedAt, "250 ms after the last of the others: $what")
        }
        return "failed, attempts cut"
    }

    private companion object {
        const val HORIZON = 20_000L
    }
}
