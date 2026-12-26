// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.ktor.network

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import kotlinx.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds

/**
 * RFC 8305 sections 3, 5, 6 and 7 on virtual time ([raceAddresses]): the AAAA and A answers arrive when each test says,
 * and the attempts start, wait and join as the RFC has them.
 */
class HappyEyeballsResolutionTest {
    private val v6a = TcpAddress(byteArrayOf(0x20, 0x01, 0x0d, 0xb8.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xa), 443)
    private val v6b = TcpAddress(byteArrayOf(0x20, 0x01, 0x0d, 0xb8.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xb), 443)
    private val v4a = TcpAddress(byteArrayOf(192.toByte(), 0, 2, 0xa), 443)
    private val v4b = TcpAddress(byteArrayOf(192.toByte(), 0, 2, 0xb), 443)

    /** A resolution whose answers the test gives, with when each family was asked and whether its wait was cancelled. */
    private class Fake(
        override val ipv6Only: Boolean = false,
    ) : AddressResolution {
        val aaaa = CompletableDeferred<List<TcpAddress>>()
        val a = CompletableDeferred<List<TcpAddress>>()
        val asked = mutableListOf<Boolean>()
        val cancelled = mutableListOf<Boolean>()

        override suspend fun addresses(ipv6: Boolean): List<TcpAddress> {
            asked += ipv6
            try {
                return (if (ipv6) aaaa else a).await()
            } catch (e: CancellationException) {
                cancelled += ipv6
                throw e
            }
        }
    }

    private class Log {
        val started = mutableListOf<Pair<TcpAddress, Long>>()
    }

    /** IPv6 first, then IPv4, as a dual-stack host's RFC 6724 sort has them, families interleaved. */
    private val order: (List<TcpAddress>) -> List<TcpAddress> = { l -> interleaveFamilies(l.sortedBy { !it.isIpv6 }) }

    private fun TestScope.race(
        r: AddressResolution,
        log: Log,
        unreachable: Set<TcpAddress> = emptySet(),
        behaviour: suspend (TcpAddress) -> TcpAddress,
    ) = backgroundScope.async {
        raceAddresses("example.test", r, 250.milliseconds, order, connect = { a ->
            log.started += a to currentTime
            behaviour(a)
        }, close = {}, unreachable = { it in unreachable })
    }

    /** RFC 6724 section 6, Rule 1: an address known to be unreachable goes after one that is not, whichever answer is first. */
    @Test fun anUnreachableIpv6AddressGoesAfterIpv4() =
        runTest {
            val r = Fake()
            val log = Log()
            val won = race(r, log, setOf(v6a)) { a -> a }
            r.aaaa.complete(listOf(v6a))
            testScheduler.advanceTimeBy(30.milliseconds)
            testScheduler.runCurrent()
            r.a.complete(listOf(v4a))
            assertSame(v4a, won.await())
            assertEquals(listOf(v4a to 30L), log.started)
        }

    /**
     * An attempt at an address without a route is as good as failed (RFC 8305 section 5): the next address starts as it
     * comes, 10 ms after that attempt at the soonest, also when only a failure starts the next one ([Duration.INFINITE]).
     */
    @Test fun negative_anAddressWithoutARouteHoldsBackNoOther() =
        runTest {
            for (attemptDelay in listOf(250.milliseconds, kotlin.time.Duration.INFINITE)) {
                for (late in listOf(3L, 40L)) {
                    val r = Fake()
                    val started = mutableListOf<Pair<TcpAddress, Long>>()
                    val asked = mutableListOf<TcpAddress>()
                    val from = currentTime
                    val won =
                        backgroundScope.async {
                            raceAddresses("example.test", r, attemptDelay, order, connect = { a ->
                                started += a to currentTime - from
                                if (a.isIpv6) awaitCancellation() else a
                            }, close = {}, noRoute = { a ->
                                asked += a
                                a.isIpv6
                            })
                        }
                    r.aaaa.complete(listOf(v6a, v6b))
                    testScheduler.advanceTimeBy(late.milliseconds)
                    testScheduler.runCurrent()
                    r.a.complete(listOf(v4a))
                    assertSame(v4a, won.await())
                    val expected = if (late < 10) listOf(v6a to 0L, v4a to 10L) else listOf(v6a to 0L, v6b to 10L, v4a to 40L)
                    assertEquals(expected, started, "$attemptDelay, the A answer after $late ms")
                    assertEquals(started.map { it.first }, asked, "asked once for each")
                }
            }
        }

    /** A race in which the IPv6 addresses have no route; when it ended, on virtual time, and how. */
    private fun TestScope.routelessRace(
        r: AddressResolution,
        attemptDelay: kotlin.time.Duration = 250.milliseconds,
        started: MutableList<TcpAddress> = mutableListOf(),
        behaviour: suspend (TcpAddress) -> TcpAddress,
    ) = backgroundScope.async {
        val from = currentTime
        val end =
            runCatching {
                raceAddresses("example.test", r, attemptDelay, order, connect = { a ->
                    started += a
                    behaviour(a)
                }, close = {}, noRoute = { it.isIpv6 })
            }
        end to currentTime - from
    }

    /**
     * No source found is not proof of no route: the attempt goes on and still wins within 250 ms after the last address with
     * a route failed, also with no attempt delay at all.
     */
    @Test fun anAttemptWithoutARouteMayStillWinShortlyAfterTheOthersFailed() =
        runTest {
            for (attemptDelay in listOf(250.milliseconds, kotlin.time.Duration.INFINITE)) {
                val r = Fake()
                val answered = CompletableDeferred<Unit>()
                val end =
                    routelessRace(r, attemptDelay) { a ->
                        if (!a.isIpv6) throw IOException("refused")
                        answered.await()
                        a
                    }
                r.aaaa.complete(listOf(v6a))
                r.a.complete(listOf(v4a))
                // the IPv4 attempt starts and fails at 10 ms: the race lasts until 260 ms
                testScheduler.advanceTimeBy(255.milliseconds)
                answered.complete(Unit)
                val (won, after) = end.await()
                assertSame(v6a, won.getOrNull(), "$attemptDelay")
                assertEquals(255L, after)
            }
        }

    /**
     * It does not hide what the reachable addresses answered: the race ends
     * with their failure 250 ms after the last of them failed and the last address was tried.
     */
    @Test fun negative_attemptsWithoutARouteDoNotHoldBackTheFailure() =
        runTest {
            for (attemptDelay in listOf(250.milliseconds, kotlin.time.Duration.INFINITE)) {
                val r = Fake()
                val end =
                    routelessRace(r, attemptDelay) { a ->
                        if (a.isIpv6) awaitCancellation()
                        throw IOException("bad certificate")
                    }
                r.aaaa.complete(listOf(v6a, v6b))
                r.a.complete(listOf(v4a))
                testScheduler.advanceTimeBy(10_000.milliseconds)
                testScheduler.runCurrent()
                assertTrue(end.isCompleted, "$attemptDelay: the race waits for addresses without a route")
                val (failed, after) = end.await()
                assertEquals("bad certificate", failed.exceptionOrNull()?.message)
                assertEquals(270L, after, "$attemptDelay") // v6a at 0, v4a at 10 ms, failed at once, v6b, the last one, at 20 ms
            }
        }

    /**
     * As the 250 ms end, a route to an address counts though none was found at first: its attempt goes on like any other, here
     * to a connection after 5 s, or to its failure, with which the race ends: no attempt is asked about twice, and the one
     * still without a route gets no second wait.
     */
    @Test fun anAttemptWhoseRouteIsFoundLaterGoesOn() =
        runTest {
            for (connects in listOf(true, false)) {
                val r = Fake()
                val asked = mutableListOf<Pair<TcpAddress, Long>>()
                val answered = CompletableDeferred<Unit>()
                val from = currentTime
                val end =
                    backgroundScope.async {
                        val end =
                            runCatching {
                                raceAddresses("example.test", r, 250.milliseconds, order, connect = { a ->
                                    if (!a.isIpv6) throw IOException("refused")
                                    if (a == v6b) awaitCancellation()
                                    answered.await()
                                    if (!connects) throw IOException("bad certificate")
                                    a
                                }, close = {}, noRoute = { it.isIpv6 }, routeFound = { a ->
                                    asked += a to currentTime - from
                                    a == v6a
                                })
                            }
                        end to currentTime - from
                    }
                r.aaaa.complete(listOf(v6a, v6b))
                r.a.complete(listOf(v4a))
                testScheduler.advanceTimeBy(5_000.milliseconds)
                testScheduler.runCurrent()
                assertTrue(end.isActive, "the attempt has a route now")
                answered.complete(Unit)
                val (result, after) = end.await()
                assertEquals(5_000L, after)
                if (connects) assertSame(v6a, result.getOrNull()) else assertEquals("bad certificate", result.exceptionOrNull()?.message)
                // v6a at 0, v4a at 10 ms, v6b at 20 ms
                assertEquals(setOf(v6a to 270L, v6b to 270L), asked.toSet())
                assertEquals(2, asked.size, "asked once for each")
            }
        }

    /** An attempt the race's failure ends is reported with a failure of its own; one that loses to a connection is not. */
    @Test fun negative_anAttemptTheFailureEndsIsReported() =
        runTest {
            for (wins in listOf(false, true)) {
                val r = Fake()
                val cut = mutableListOf<Pair<TcpAddress, Throwable>>()
                val failures = mutableListOf<Throwable>()
                val end =
                    backgroundScope.async {
                        runCatching {
                            raceAddresses("example.test", r, 250.milliseconds, order, connect = { a ->
                                if (a.isIpv6) awaitCancellation()
                                if (!wins) throw IOException("refused")
                                a
                            }, close = {}, failures = failures, noRoute = { it.isIpv6 }, cut = { a, e -> cut += a to e })
                        }
                    }
                r.aaaa.complete(listOf(v6a, v6b))
                r.a.complete(listOf(v4a))
                val e = end.await().exceptionOrNull()
                if (wins) {
                    assertEquals(emptyList(), cut)
                    assertEquals(emptyList(), failures)
                    continue
                }
                assertEquals("refused", e?.message)
                assertEquals(listOf(v6a, v6b), cut.map { it.first })
                assertTrue(cut.all { (a, x) -> "No route to $a" in x.message.orEmpty() }, "$cut")
                assertEquals(3, failures.distinct().size)
                assertTrue(failures.containsAll(cut.map { it.second }))
            }
        }

    /** Whichever fails last, the race's failure is that of an address with a route. */
    @Test fun negative_theFailureIsThatOfAnAddressWithARoute() =
        runTest {
            for (routelessFailsAfter in listOf(1L, 100L)) {
                val r = Fake()
                val fails = CompletableDeferred<Unit>()
                val end =
                    routelessRace(r) { a ->
                        if (!a.isIpv6) throw IOException("refused")
                        fails.await()
                        throw IOException("no path")
                    }
                r.aaaa.complete(listOf(v6a))
                r.a.complete(listOf(v4a))
                testScheduler.advanceTimeBy(routelessFailsAfter.milliseconds)
                fails.complete(Unit)
                val (failed, _) = end.await()
                assertEquals("refused", failed.exceptionOrNull()?.message, "the other one failed after $routelessFailsAfter ms")
            }
        }

    /**
     * A failure that proves an answer of the peer's counts whatever the probe said of the route: it is told rather than the
     * refusal of another address, and it alone lets the race end without the silent attempts.
     */
    @Test fun negative_anAnswerCountsThoughNoRouteWasFound() =
        runTest {
            val certificate = IOException("bad certificate")
            for (othersRefuse in listOf(true, false)) {
                for (canTell in listOf(true, false)) {
                    val r = Fake()
                    val end =
                        backgroundScope.async {
                            runCatching {
                                raceAddresses(
                                    "example.test",
                                    r,
                                    250.milliseconds,
                                    order,
                                    connect = { a ->
                                        if (a == v6a) throw certificate
                                        if (a.isIpv6) awaitCancellation()
                                        throw IOException("refused")
                                    },
                                    close = {},
                                    chooseFailure = { l -> l.firstOrNull { it === certificate } ?: l.last() },
                                    noRoute = { it.isIpv6 },
                                    saysNothing = { _, e, withoutRoute -> withoutRoute && !(canTell && e === certificate) },
                                )
                            }
                        }
                    r.aaaa.complete(listOf(v6a, v6b))
                    r.a.complete(if (othersRefuse) listOf(v4a) else emptyList())
                    testScheduler.advanceTimeBy(1_000.milliseconds)
                    testScheduler.runCurrent()
                    if (!othersRefuse && !canTell) {
                        assertTrue(end.isActive, "nothing says that a host was reached")
                        end.cancel()
                        continue
                    }
                    assertTrue(end.isCompleted, "refused=$othersRefuse")
                    val expected = if (canTell) "bad certificate" else "refused"
                    assertEquals(expected, end.await().exceptionOrNull()?.message, "refused=$othersRefuse")
                }
            }
        }

    /** With no address that has a route, or none that failed, they are all there is: the race goes on. */
    @Test fun attemptsWithoutARouteAloneGoOn() =
        runTest {
            val r = Fake()
            val route = CompletableDeferred<Unit>()
            val end =
                routelessRace(r) { a ->
                    route.await()
                    a
                }
            r.aaaa.complete(listOf(v6a))
            r.a.complete(emptyList())
            testScheduler.advanceTimeBy(5_000.milliseconds)
            testScheduler.runCurrent()
            assertTrue(end.isActive, "the attempt goes on")
            route.complete(Unit)
            assertSame(v6a, end.await().first.getOrNull())
        }

    /** The race does not end while a family's answer is out, and the 250 ms do not begin while an address with a route runs. */
    @Test fun aLateAddressIsTriedBeforeTheRaceEnds() =
        runTest {
            val r = Fake()
            val started = mutableListOf<TcpAddress>()
            val slow = CompletableDeferred<Unit>()
            // the AAAA answer (without a route) is in, the A answer only after a second
            val end =
                routelessRace(r, started = started) { a ->
                    if (a.isIpv6) awaitCancellation()
                    if (a == v4a) throw IOException("refused")
                    slow.await()
                    a
                }
            r.aaaa.complete(listOf(v6a))
            testScheduler.advanceTimeBy(1_000.milliseconds)
            testScheduler.runCurrent()
            assertTrue(end.isActive, "the A answer is out")
            r.a.complete(listOf(v4a, v4b))
            testScheduler.advanceTimeBy(5_000.milliseconds)
            testScheduler.runCurrent()
            assertEquals(listOf(v6a, v4a, v4b), started)
            assertTrue(end.isActive, "an attempt at an address with a route runs")
            slow.complete(Unit)
            assertSame(v4b, end.await().first.getOrNull())
        }

    /** On an IPv6-only network the A lookup of the last resort (RFC 8305 section 7.2) still comes before the end. */
    @Test fun negative_theLastResortLookupIsMadeBeforeTheRaceEnds() =
        runTest {
            val r = Fake(ipv6Only = true)
            val end =
                backgroundScope.async {
                    raceAddresses("example.test", r, 250.milliseconds, order, connect = { a ->
                        when (a) {
                            v6a -> awaitCancellation()
                            v6b -> throw IOException("refused")
                            else -> a
                        }
                    }, close = {}, noRoute = { it == v6a })
                }
            r.aaaa.complete(listOf(v6a, v6b))
            testScheduler.advanceTimeBy(1_000.milliseconds)
            testScheduler.runCurrent()
            assertTrue(end.isActive, "the A lookup is still to come")
            r.a.complete(listOf(v4a)) // synthesized, say
            assertSame(v4a, end.await())
            assertEquals(listOf(true, false), r.asked)
        }

    /**
     * An address of a late answer is started at once while only attempts without a route run, also when only a failure starts
     * the next attempt ([kotlin.time.Duration.INFINITE]): here the A answer of the last resort, after the one address with a
     * route failed. A silent attempt without a route never fails, so the address was never tried.
     */
    @Test fun negative_aLateAnswerDoesNotWaitForAttemptsWithoutARoute() =
        runTest {
            for (attemptDelay in listOf(250.milliseconds, kotlin.time.Duration.INFINITE)) {
                val r = Fake(ipv6Only = true)
                val end =
                    backgroundScope.async {
                        raceAddresses("example.test", r, attemptDelay, order, connect = { a ->
                            when (a) {
                                v6a -> awaitCancellation()
                                v6b -> throw IOException("refused")
                                else -> a
                            }
                        }, close = {}, noRoute = { it == v6a })
                    }
                r.aaaa.complete(listOf(v6a, v6b))
                r.a.complete(listOf(v4a)) // asked for 2 s after the last attempt started, at 10 ms
                testScheduler.advanceTimeBy(10_000.milliseconds)
                testScheduler.runCurrent()
                assertTrue(end.isCompleted, "$attemptDelay: the A answer's address was not tried")
                assertSame(v4a, end.await())
            }
        }

    /** Another IPv6 address of the same answer is not held back. */
    @Test fun aReachableIpv6AddressStartsAtOnceBeforeAnUnreachableOne() =
        runTest {
            val r = Fake()
            val log = Log()
            val won = race(r, log, setOf(v6a)) { a -> a }
            r.aaaa.complete(listOf(v6a, v6b))
            assertSame(v6b, won.await())
            assertEquals(listOf(v6b to 0L), log.started)
        }

    /** What the caller knows may change while the race runs: each address keeps the answer given for it as it arrived. */
    @Test fun negative_anAddressReportedUnreachableDuringTheRaceHoldsNothingBack() =
        runTest {
            val r = Fake()
            val asked = mutableListOf<TcpAddress>()
            val won =
                backgroundScope.async {
                    raceAddresses("example.test", r, 250.milliseconds, order, connect = { it }, close = {}, unreachable = { a ->
                        asked += a
                        asked.count { it == a } > 1
                    })
                }
            r.aaaa.complete(listOf(v6a)) // the A answer never comes
            testScheduler.advanceTimeBy(1_000.milliseconds)
            testScheduler.runCurrent()
            assertTrue(won.isCompleted, "nothing was started")
            assertSame(v6a, won.await())
            assertEquals(listOf(v6a), asked)
        }

    @Test fun negative_aChangingAnswerDoesNotDisturbTheOrder() =
        runTest {
            val many = List(200) { TcpAddress(byteArrayOf(10, 0, 0, it.toByte()), 443) }
            var asked = 0
            val started = mutableListOf<TcpAddress>()
            val last =
                raceAddresses("", null, 250.milliseconds, { it }, connect = { a ->
                    started += a
                    if (started.size == many.size) a else throw IOException("refused")
                }, close = {}, known = many, unreachable = { asked++ % 3 == 0 })
            val (after, first) = many.withIndex().partition { it.index % 3 == 0 }
            assertEquals((first + after).map { it.value }, started)
            assertSame(started.last(), last)
        }

    /** Known to be unreachable is a preference, never a refusal: with nothing else to try, or nothing else that works. */
    @Test fun negative_anUnreachableAddressIsStillTriedWhenNothingElseWorks() =
        runTest {
            val slow = Fake()
            val slowLog = Log()
            val first = race(slow, slowLog, setOf(v6a)) { a -> a }
            slow.aaaa.complete(listOf(v6a))
            assertSame(v6a, first.await())
            assertEquals(listOf(v6a to 50L), slowLog.started) // the A answer never came: the Resolution Delay bounds the wait

            val none = Fake()
            val noneLog = Log()
            val t0 = currentTime
            val second = race(none, noneLog, setOf(v6a)) { a -> a }
            none.aaaa.complete(listOf(v6a))
            none.a.complete(emptyList())
            assertSame(v6a, second.await())
            assertEquals(listOf(v6a to t0), noneLog.started)

            val both = Fake()
            val bothLog = Log()
            val third = race(both, bothLog, setOf(v6a)) { a -> if (a.isIpv6) a else throw kotlinx.io.IOException("refused") }
            both.aaaa.complete(listOf(v6a))
            both.a.complete(listOf(v4a))
            assertSame(v6a, third.await())
            assertEquals(listOf(v4a, v6a), bothLog.started.map { it.first })
        }

    /** An IPv6-only network has no IPv4 answer to wait for (section 7). */
    @Test fun negative_anUnreachableAddressDoesNotWaitOnAnIpv6OnlyNetwork() =
        runTest {
            val r = Fake(ipv6Only = true)
            val log = Log()
            val won = race(r, log, setOf(v6a)) { a -> a }
            r.aaaa.complete(listOf(v6a))
            assertSame(v6a, won.await())
            assertEquals(listOf(v6a to 0L), log.started)
        }

    @Test fun aaaaFirstStartsIpv6AtOnceWithoutWaitingForA() =
        runTest {
            val r = Fake()
            val log = Log()
            val won = race(r, log) { a -> a.also { delay(20) } }
            testScheduler.runCurrent()
            assertEquals(listOf(true, false), r.asked) // AAAA asked first, A right after it
            r.aaaa.complete(listOf(v6a))
            assertSame(v6a, won.await())
            assertEquals(listOf(v6a to 0L), log.started)
            assertEquals(listOf(false), r.cancelled) // the A query is no longer waited for
        }

    @Test fun aFirstWaitsTheResolutionDelayForAaaa() =
        runTest {
            val r = Fake()
            val log = Log()
            val won = race(r, log) { a -> a.also { delay(20) } }
            r.a.complete(listOf(v4a))
            launch {
                delay(30)
                r.aaaa.complete(listOf(v6a))
            }
            assertSame(v6a, won.await())
            assertEquals(listOf(v6a to 30L), log.started) // AAAA within 50 ms: IPv6 first, no IPv4 attempt yet
        }

    @Test fun negative_slowAaaaDoesNotHoldIpv4PastTheResolutionDelay() =
        runTest {
            val r = Fake()
            val log = Log()
            val won = race(r, log) { a -> if (a.isIpv6) a.also { delay(20) } else awaitCancellation() }
            r.a.complete(listOf(v4a, v4b))
            launch {
                delay(200)
                r.aaaa.complete(listOf(v6a))
            }
            assertSame(v6a, won.await())
            // IPv4 at the end of the 50 ms delay; the late AAAA joins and goes next, one attempt delay after the first
            assertEquals(listOf(v4a to 50L, v6a to 300L), log.started)
        }

    @Test fun negativeAaaaWithinTheDelayStartsIpv4AtOnce() =
        runTest {
            val r = Fake()
            val log = Log()
            val won = race(r, log) { a -> a.also { delay(20) } }
            r.a.complete(listOf(v4a))
            launch {
                delay(10)
                r.aaaa.complete(emptyList())
            }
            assertSame(v4a, won.await())
            assertEquals(listOf(v4a to 10L), log.started)
        }

    @Test fun failedAaaaCountsAsNegative() =
        runTest {
            val r = Fake()
            val log = Log()
            val won = race(r, log) { a -> a.also { delay(20) } }
            r.a.complete(listOf(v4a))
            r.aaaa.completeExceptionally(IOException("SERVFAIL"))
            assertSame(v4a, won.await())
            assertEquals(listOf(v4a to 0L), log.started)
        }

    @Test fun slowAJoinsAfterIpv6Attempts() =
        runTest {
            val r = Fake()
            val log = Log()
            val won = race(r, log) { a -> if (a.isIpv6) awaitCancellation() else a.also { delay(20) } }
            r.aaaa.complete(listOf(v6a, v6b))
            launch {
                delay(400)
                r.a.complete(listOf(v4a))
            }
            assertSame(v4a, won.await())
            // IPv6 at 0 and 250 (no IPv4 yet); A at 400 is sorted into the untried list and starts one attempt delay after
            // the last start
            assertEquals(listOf(v6a to 0L, v6b to 250L, v4a to 500L), log.started)
        }

    @Test fun brokenIpv6FallsBackToIpv4AfterTheAttemptDelay() =
        runTest {
            val r = Fake()
            val log = Log()
            val won = race(r, log) { a -> if (a.isIpv6) awaitCancellation() else a.also { delay(20) } }
            r.aaaa.complete(listOf(v6a, v6b))
            r.a.complete(listOf(v4a))
            assertSame(v4a, won.await())
            assertEquals(listOf(v6a to 0L, v4a to 250L), log.started)
            assertEquals(270L, currentTime)
        }

    @Test fun ipv4OnlyAndIpv6OnlyHosts() =
        runTest {
            val r4 = Fake()
            val log4 = Log()
            val w4 = race(r4, log4) { a -> a.also { delay(5) } }
            r4.aaaa.complete(emptyList())
            r4.a.complete(listOf(v4a))
            assertSame(v4a, w4.await())
            val r6 = Fake()
            val log6 = Log()
            val w6 = race(r6, log6) { a -> a.also { delay(5) } }
            r6.a.complete(emptyList())
            r6.aaaa.complete(listOf(v6a))
            assertSame(v6a, w6.await())
        }

    @Test fun negative_aFailureWithin10msWaitsForTheGap() =
        runTest {
            // RFC 8305 section 5: "a subsequent connection MUST NOT be started within 10 milliseconds of the previous attempt"
            val r = Fake()
            val log = Log()
            val won =
                race(r, log) { a ->
                    if (a == v6a) {
                        delay(1)
                        throw IOException("refused")
                    }
                    a.also { delay(5) }
                }
            r.aaaa.complete(listOf(v6a))
            r.a.complete(listOf(v4a))
            assertSame(v4a, won.await())
            assertEquals(listOf(v6a to 0L, v4a to 10L), log.started)
        }

    @Test fun negative_noAddressesFailsWithTheLookupFailuresUnchanged() =
        runTest {
            suspend fun fail(r: Fake) = raceAddresses("example.test", r, 250.milliseconds, order, connect = { it }, close = {})
            // the lookups' failures are shared with the request's other races: never changed, carried by a fresh exception
            val aaaaFailed = IOException("aaaa failed")
            val aFailed = IOException("a failed")
            repeat(2) {
                val r = Fake()
                r.aaaa.completeExceptionally(aaaaFailed)
                r.a.completeExceptionally(aFailed)
                val e = assertFailsWith<IOException> { fail(r) }
                assertEquals("example.test could not be resolved: a failed", e.message)
                e.addSuppressed(IOException("what a protocol race adds")) // the caller's own: the shared ones stay as they are
            }
            assertEquals(emptyList(), aaaaFailed.suppressedExceptions)
            assertEquals(emptyList(), aFailed.suppressedExceptions)
            // one failure alone (a cached negative answer, say) is not handed out as it is either
            val cached = IOException("NXDOMAIN, kept 10 s")
            val seen = HashSet<Throwable>()
            repeat(2) {
                val r = Fake()
                r.aaaa.complete(emptyList())
                r.a.completeExceptionally(cached)
                val e = assertFailsWith<IOException> { fail(r) }
                e.addSuppressed(IOException("what a protocol race adds"))
                seen += e
            }
            assertEquals(2, seen.size)
            assertEquals(emptyList(), cached.suppressedExceptions)
            val r2 = Fake()
            r2.aaaa.complete(emptyList())
            r2.a.complete(emptyList())
            assertEquals("example.test resolved to no address", assertFailsWith<IOException> { fail(r2) }.message)
        }

    @Test fun negative_aForeignCancellationOfAnAttemptIsAFailure() =
        runTest {
            // an attempt that ends with a CancellationException of its own (a timeout inside it) counts as failed: the
            // race goes on to the next address instead of waiting for ever
            val r = Fake()
            val log = Log()
            val won =
                race(r, log) { a ->
                    if (a == v6a) throw CancellationException("its own timeout")
                    a
                }
            r.aaaa.complete(listOf(v6a))
            r.a.complete(listOf(v4a))
            assertSame(v4a, won.await())
            assertEquals(listOf(v6a to 0L, v4a to 10L), log.started)
        }

    @Test fun cancellingTheRaceCancelsTheLookups() =
        runTest {
            val r = Fake()
            val won = race(r, Log()) { awaitCancellation() }
            testScheduler.runCurrent()
            won.cancel()
            testScheduler.runCurrent()
            assertEquals(setOf(true, false), r.cancelled.toSet())
        }

    @Test fun nat64AsksIpv4OnlyAfterANegativeAaaa() =
        runTest {
            // RFC 8305 section 7: on an IPv6-only network the A query waits; a negative AAAA asks for it at once
            val r = Fake(ipv6Only = true)
            val log = Log()
            val won = race(r, log) { a -> a.also { delay(5) } }
            testScheduler.runCurrent()
            assertEquals(listOf(true), r.asked)
            r.aaaa.complete(emptyList())
            testScheduler.runCurrent()
            assertEquals(listOf(true, false), r.asked)
            r.a.complete(listOf(v6b)) // the resolution synthesized it
            assertSame(v6b, won.await())
        }

    @Test fun nat64LastResortAfterTwoSeconds() =
        runTest {
            // section 7.2: "The timer is started when the last connection attempt is fired."
            val r = Fake(ipv6Only = true)
            val log = Log()
            val won = race(r, log) { a -> if (a == v6a) awaitCancellation() else a.also { delay(5) } }
            r.aaaa.complete(listOf(v6a))
            testScheduler.advanceTimeBy(1_999)
            testScheduler.runCurrent()
            assertEquals(listOf(true), r.asked)
            testScheduler.advanceTimeBy(1)
            testScheduler.runCurrent()
            assertEquals(listOf(true, false), r.asked)
            r.a.complete(listOf(v6b))
            assertSame(v6b, won.await())
            assertEquals(listOf(v6a to 0L, v6b to 2_000L), log.started)
        }

    @Test fun negative_nat64AsksAAtOnceWhenEveryIpv6AttemptFailed() =
        runTest {
            val r = Fake(ipv6Only = true)
            val log = Log()
            val won =
                race(r, log) { a ->
                    if (a == v6a) {
                        delay(3)
                        throw IOException("unreachable")
                    }
                    a
                }
            r.aaaa.complete(listOf(v6a))
            testScheduler.advanceTimeBy(4)
            testScheduler.runCurrent()
            assertEquals(listOf(true, false), r.asked)
            r.a.complete(listOf(v6b))
            assertSame(v6b, won.await())
            assertEquals(listOf(v6a to 0L, v6b to 10L), log.started) // and never within 10 ms of the first
        }
}
