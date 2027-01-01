// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalAtomicApi::class, ExperimentalCoroutinesApi::class, ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.ktor.client.h1.ConnectionPool
import io.kuicksilver.ktor.client.h1.IdleElsewhere
import io.kuicksilver.ktor.client.h1.PoolLimits
import io.kuicksilver.ktor.client.h1.PooledConnection
import io.kuicksilver.ktor.client.h1.SURPLUS_GRACE_MILLIS
import io.kuicksilver.quic.KuicksilverLogger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes

/**
 * The idle connections of a route beyond `maxIdleConnectionsPerRoute`: reusable for [SURPLUS_GRACE_MILLIS], then closed down
 * to the limit, oldest first. The pool with fake connections and the engine's reaper, all on virtual time.
 */
class ConnectionPoolSurplusTest {
    private class Conn(
        route: String,
        createdAt: Long,
        val number: Int = 0,
    ) : PooledConnection(route, createdAt) {
        val users = AtomicInt(0)
        val closes = AtomicInt(0)
        var peerClosed = false
        var watch: (() -> Unit)? = null

        override val isOpen: Boolean get() = !closed && !peerClosed

        override fun closeTransport() {
            closes.addAndFetch(1)
        }

        override fun startIdleWatch(
            scope: CoroutineScope,
            onSignal: () -> Unit,
        ) {
            watch = onSignal
        }

        override suspend fun stopIdleWatch() {
            watch = null
        }
    }

    /** A pool and its reaper as the engine wires them, on [scope]'s virtual clock, which [skipped] moves ahead of the timers. */
    private class Fixture(
        val scope: TestScope,
        maxTotal: Int = 1000,
        maxPerRoute: Int = 100,
        maxIdle: Int = 4,
        idle: Long = 300_000,
        lifetime: Long = Long.MAX_VALUE,
        reaps: Boolean = true,
        elsewhere: IdleElsewhere? = null,
    ) {
        /** Time the clock went on while the timers stood still (a sleep of the device). */
        var skipped = 0L
        var opened = 0
        val passes = ArrayList<Long>()
        private val surplus = Channel<Unit>(Channel.CONFLATED)
        val pool: ConnectionPool<Conn> =
            ConnectionPool(
                PoolLimits(maxTotal, maxPerRoute, maxIdle, idle, lifetime),
                idleWatchers = scope.backgroundScope,
                idleElsewhere = elsewhere,
                onSurplus = { surplus.trySend(Unit) },
            ) { scope.currentTime + skipped }
        val reaper: Job? =
            if (!reaps) {
                null
            } else {
                scope.backgroundScope.launch(start = CoroutineStart.UNDISPATCHED) {
                    val sweep =
                        PoolSweep("test", KuicksilverLogger.None) {
                            passes += scope.currentTime
                            pool.evictExpired()
                        }
                    reapIdle(listOf(sweep), idle, surplus)
                }
            }

        suspend fun get(route: String = "a"): Conn =
            pool.acquire(route) ?: Conn(route, scope.currentTime + skipped, opened++).also { pool.adopt(it) }

        /** [n] connections of [route] in use at once. */
        suspend fun burst(
            n: Int,
            route: String = "a",
        ): List<Conn> = List(n) { get(route) }

        fun advance(millis: Long) {
            scope.advanceTimeBy(millis)
            scope.runCurrent()
        }
    }

    /** 20 rounds of 32 requests at once: the 32 connections of the first round carry them all. */
    @Test fun roundsOfParallelRequestsReuseTheirConnections() =
        runTest {
            val f = Fixture(this)
            repeat(20) {
                coroutineScope {
                    repeat(32) {
                        launch {
                            val c = f.get()
                            yield() // the whole round has its connections before the first comes back
                            f.pool.release(c)
                        }
                    }
                }
                assertEquals(32, f.pool.idleCount, "all of a round are idle at its end")
            }
            assertEquals(32, f.opened)
        }

    /** The surplus goes a grace after it went idle, the oldest first; what stays is kept for the idle timeout. */
    @Test fun aSurplusIsClosedAfterItsGraceOldestFirst() =
        runTest {
            val f = Fixture(this)
            f.burst(7).forEach { f.pool.release(it) } // calls the reaper for a grace from now
            f.advance(SURPLUS_GRACE_MILLIS - 1_000)
            val all = f.burst(7)
            for (c in all) {
                f.pool.release(c)
                f.advance(100)
            }
            assertEquals(7, f.opened)
            // they went idle 100 ms apart, three too many: that pass finds them all in their grace, the next closes the three
            f.advance(SURPLUS_GRACE_MILLIS - 700 + 200 - 1)
            assertEquals(0, all.count { it.closed })
            f.advance(1)
            assertEquals(List(7) { it < 3 }, all.map { it.closed })
            assertEquals(listOf(0L, SURPLUS_GRACE_MILLIS, 2 * SURPLUS_GRACE_MILLIS - 1_000 + 200), f.passes)
            f.advance(60_000)
            assertEquals(4, f.pool.idleCount)
            assertSame(all[6], f.pool.acquire("a"), "the one used last is taken first")
            f.pool.release(all[6])
            f.advance(300_000 + 60_000)
            assertEquals(0, f.pool.liveCount)
            assertEquals(0, f.pool.routeCount)
            assertEquals(List(7) { 1 }, all.map { it.closes.load() })
        }

    /** A pass closes those whose own grace is over, and names the time when the last of the surplus is due. */
    @Test fun aPassClosesOnlyWhatHadItsGrace() =
        runTest {
            val f = Fixture(this, reaps = false)
            val all = f.burst(7)
            for (c in all) {
                f.pool.release(c)
                f.advance(100)
            }
            f.advance(SURPLUS_GRACE_MILLIS - 700 - 1)
            assertEquals(201, f.pool.evictExpired())
            assertEquals(0, all.count { it.closed })
            f.advance(1)
            for (n in 1..3) {
                assertEquals(if (n < 3) 300L - n * 100 else 300_000L + 300 - currentTime, f.pool.evictExpired())
                assertEquals(List(7) { it < n }, all.map { it.closed })
                f.advance(100)
            }
        }

    /** 0 keeps none, not for a moment either. */
    @Test fun negative_aLimitOfZeroKeepsNoIdleConnection() =
        runTest {
            val f = Fixture(this, maxIdle = 0)
            val all = f.burst(3)
            for (c in all) assertEquals(false, f.pool.release(c))
            assertTrue(all.all { it.closed })
            assertEquals(0, f.pool.liveCount)
            f.advance(SURPLUS_GRACE_MILLIS)
            assertEquals(listOf(0L), f.passes, "and calls the reaper for nothing")
        }

    /** Within the limit nothing is closed before the idle timeout, and the reaper runs no more often than without a surplus. */
    @Test fun withoutASurplusTheReaperIsNotCalled() =
        runTest {
            val f = Fixture(this)
            f.burst(4).forEach { f.pool.release(it) }
            f.advance(180_000)
            assertEquals(listOf(0L, 60_000L, 120_000L, 180_000L), f.passes)
            assertEquals(4, f.pool.idleCount)
        }

    /** One burst costs an idle client one pass more, and steady load one per grace, however often a surplus comes and goes. */
    @Test fun aSurplusCallsTheReaperOncePerGrace() =
        runTest {
            val f = Fixture(this)
            f.advance(1_000)
            f.burst(32).forEach { f.pool.release(it) }
            f.advance(SURPLUS_GRACE_MILLIS)
            assertEquals(4, f.pool.liveCount)
            f.advance(120_000)
            assertEquals(listOf(0L, 6_000L, 66_000L, 126_000L), f.passes)

            f.passes.clear()
            val rounds = 3_000
            repeat(rounds) {
                val all = f.burst(32)
                f.advance(10)
                all.forEach { f.pool.release(it) }
            }
            assertEquals(4 + 28 + 28, f.opened)
            assertTrue(f.passes.size <= rounds * 10 / SURPLUS_GRACE_MILLIS + 1, "passes at ${f.passes}")
        }

    /**
     * A signal left over from a surplus that a pass has seen already, and a pass that finds the surplus in use, leave the next
     * surplus its own trim.
     */
    @Test fun negative_aSurplusAfterAPassThatFoundNoneIsTrimmed() =
        runTest {
            val f = Fixture(this)
            var all = f.burst(8)
            all.forEach { f.pool.release(it) }
            f.advance(SURPLUS_GRACE_MILLIS - 1)
            all = f.burst(8)
            f.advance(10 * SURPLUS_GRACE_MILLIS)
            assertEquals(8, f.opened)
            all.forEach { f.pool.release(it) }
            f.advance(SURPLUS_GRACE_MILLIS - 1)
            assertEquals(8, f.pool.idleCount, "each surplus has its whole grace")
            f.advance(1)
            assertEquals(4, f.pool.idleCount)
        }

    /** The surplus holds slots like any other: the limits stand, and another route gets the slot of the oldest idle one. */
    @Test fun aSurplusMakesRoomForAnotherRoute() =
        runTest {
            val f = Fixture(this, maxTotal = 10, maxPerRoute = 8)
            val a = f.burst(8)
            a.forEach { f.pool.release(it) }
            val b = f.burst(4, "b")
            assertEquals(10, f.pool.liveCount)
            assertEquals(List(8) { it < 2 }, a.map { it.closed })
            assertEquals(listOf("b", "b", "b", "b"), b.map { it.route })
        }

    /** A request of another route that waits for the total gets the released slot, before this route keeps a connection. */
    @Test fun negative_aWaiterOfAnotherRouteGetsTheSlotFirst() =
        runTest {
            val f = Fixture(this, maxTotal = 2)
            val a = f.burst(2)
            val waiting = async { f.pool.acquire("b") }
            runCurrent()
            assertEquals(false, f.pool.release(a[0]))
            assertTrue(a[0].closed)
            assertNull(waiting.await(), "a permit")
            assertEquals(2, f.pool.liveCount)
            assertEquals(true, f.pool.release(a[1]), "nobody waits any more")
        }

    /** A request that waits because its own route is full gains nothing from another route's slot: that one keeps its own. */
    @Test fun aWaiterOfAFullRouteCostsOtherRoutesNoConnection() =
        runTest {
            val f = Fixture(this, maxPerRoute = 2)
            val full = f.burst(2, "full")
            val waiting = async { f.pool.acquire("full") }
            runCurrent()
            assertEquals(1, f.pool.waiterCount)
            repeat(5) { assertEquals(true, f.pool.release(f.get("a"))) }
            assertEquals(3, f.opened, "one connection carried them")
            f.pool.release(full[0])
            assertSame(full[0], waiting.await())
        }

    /** The same with the total full too: the slot would not help the one that waits, so the connection is kept and reused. */
    @Test fun aWaiterOfAFullRouteCostsNoConnectionUnderAFullTotalEither() =
        runTest {
            val f = Fixture(this, maxTotal = 3, maxPerRoute = 2)
            val full = f.burst(2, "full")
            val waiting = async { f.pool.acquire("full") }
            runCurrent()
            repeat(5) { assertEquals(true, f.pool.release(f.get("a"))) }
            assertEquals(3, f.opened, "one connection carried them")
            val a = f.get("a")
            val other = async { f.pool.acquire("b") }
            runCurrent()
            assertEquals(2, f.pool.waiterCount)
            assertEquals(false, f.pool.release(a), "a route with room gets the slot, also behind the one that cannot use it")
            assertNull(other.await(), "a permit")
            f.pool.release(full[0])
            assertSame(full[0], waiting.await())
        }

    /** Under a full total the surplus makes room first: a route within its limit keeps its connection, however old. */
    @Test fun negative_aSurplusMakesRoomBeforeTheOnlyConnectionOfAnotherRoute() =
        runTest {
            val h2 = Conn("h2", 0)
            var h2Idle = false
            val f =
                Fixture(this, maxTotal = 11, elsewhere = { before ->
                    h2.takeIf { h2Idle && before > 0 }?.also { h2Idle = false }
                })
            assertNull(f.pool.acquire("h2"))
            f.pool.adopt(h2)
            h2Idle = true // since 0, before all others
            f.advance(1)
            val b = f.get("b")
            f.pool.release(b)
            f.advance(1)
            val a = f.burst(9)
            for (c in a) {
                f.pool.release(c)
                f.advance(1)
            }
            for (n in 1..5) {
                f.get("c")
                assertEquals(List(9) { it < n }, a.map { it.closed })
                assertTrue(!b.closed && !h2.closed, "within their limits")
            }
            // nobody has too many any more: the one idle for longest, whatever its route and protocol
            f.get("c")
            assertTrue(h2.closed && !b.closed)
            f.get("c")
            assertTrue(b.closed)
            f.get("c")
            assertEquals(List(9) { it < 6 }, a.map { it.closed })
            assertEquals(11, f.pool.liveCount)
        }

    /** Of several routes with a surplus the oldest connection goes, until each is down to its limit. */
    @Test fun theOldestOfSeveralSurplusesMakesRoomFirst() =
        runTest {
            val f = Fixture(this, maxTotal = 7, maxIdle = 1)
            val a = f.burst(3, "a")
            val b = f.burst(3, "b")
            val kept = f.get("kept")
            for (c in listOf(kept, b[0], a[0], a[1], b[1], b[2], a[2])) {
                f.pool.release(c)
                f.advance(1)
            }
            val expected = listOf(b[0], a[0], a[1], b[1], kept, b[2], a[2])
            for (n in 1..7) {
                f.get("c")
                assertEquals(List(7) { it < n }, expected.map { it.closed }, "after $n")
            }
        }

    /** What a pass found still in its grace goes with the next one, each connection less than two graces after it went idle. */
    @Test fun aSurplusConnectionStaysLessThanTwoGraces() =
        runTest {
            val f = Fixture(this)
            val all = f.burst(6)
            all.forEach { f.pool.release(it) } // the signal
            f.burst(6)
            f.advance(1)
            f.pool.release(all[0])
            f.advance(SURPLUS_GRACE_MILLIS - 2)
            all.drop(1).forEach { f.pool.release(it) } // 1 ms before the pass
            f.advance(SURPLUS_GRACE_MILLIS - 1)
            assertEquals(0, all.count { it.closed })
            f.advance(1)
            assertEquals(List(6) { it < 2 }, all.map { it.closed }, "the first was idle for two graces less 2 ms")
            assertEquals(listOf(0L, SURPLUS_GRACE_MILLIS, 2 * SURPLUS_GRACE_MILLIS - 1), f.passes)
        }

    /** During its grace a surplus connection is as any idle one: peer's close, lifetime, network change, engine close. */
    @Test fun negative_aSurplusConnectionThatEndedIsNotReused() =
        runTest {
            val watched = Fixture(this)
            val a = watched.burst(8)
            a.forEach { watched.pool.release(it) }
            assertNotNull(a[0].watch).invoke()
            assertTrue(a[0].closed, "the peer closed it")
            a[7].peerClosed = true
            assertSame(a[6], watched.pool.acquire("a"))
            assertTrue(a[7].closed)
            watched.pool.onNetworkChanged()
            assertEquals(List(8) { it != 6 }, a.map { it.closed })
            assertEquals(false, watched.pool.release(a[6]))
            assertEquals(0, watched.pool.liveCount)

            val aging = Fixture(this, lifetime = 1_000)
            val b = aging.burst(8)
            b.forEach { aging.pool.release(it) }
            aging.skipped = 1_000
            assertNull(aging.pool.acquire("a"))
            assertTrue(b.all { it.closed })

            val closing = Fixture(this)
            val c = closing.burst(9)
            c.drop(1).forEach { closing.pool.release(it) }
            closing.pool.shutdown()
            assertEquals(1, closing.pool.liveCount, "all idle ones at once")
            assertEquals(false, closing.pool.release(c[0]))
            assertEquals(List(9) { 1 }, c.map { it.closes.load() })
            assertEquals(0, closing.pool.routeCount)
        }

    /** The device slept: the clock jumped, the reaper's timer did not. Nothing expired is handed out, and one pass cleans up. */
    @Test fun negative_aSurplusThatSleptIsTrimmedOrExpired() =
        runTest {
            val f = Fixture(this)
            val a = f.burst(8)
            a.forEach { f.pool.release(it) }
            f.skipped = 60_000
            f.advance(SURPLUS_GRACE_MILLIS - 1)
            assertEquals(8, f.pool.idleCount, "the timer stood still with the device")
            f.advance(1)
            assertEquals(4, f.pool.idleCount)
            f.burst(8).forEach { f.pool.release(it) }
            f.skipped += 300_000
            assertNull(f.pool.acquire("a"), "past the idle timeout")
            assertEquals(1, f.pool.liveCount)
        }

    /** An idle timeout shorter than the grace ends the surplus with the others. */
    @Test fun aShortIdleTimeoutEndsTheSurplusToo() =
        runTest {
            val f = Fixture(this, idle = 1_000)
            f.burst(8).forEach { f.pool.release(it) }
            f.advance(1_000)
            assertEquals(0, f.pool.liveCount)
        }

    /** A pass between the take of a surplus connection and its hand-over does not see it: what was taken is not trimmed. */
    @Test fun negative_aTrimAfterTheTakeLeavesTheTakenConnection() =
        runTest {
            val f = Fixture(this, reaps = false)
            val all = f.burst(5)
            all.forEach { f.pool.release(it) }
            f.skipped = SURPLUS_GRACE_MILLIS
            f.pool.afterTakeForTest = { f.pool.evictExpired() }
            val taken = f.pool.acquire("a")
            assertSame(all[4], taken)
            assertEquals(0, all.count { it.closed }, "four are left, and four are kept")
            f.pool.afterTakeForTest = null
            f.pool.release(all[4])
            f.pool.evictExpired()
            assertEquals(List(5) { it == 0 }, all.map { it.closed }, "then the one idle for longest goes")
        }

    /**
     * Takes, releases, closes, trims and a clock that runs through many graces, on every thread: the limits hold, no
     * connection has two users or a user after its close, and every slot comes back.
     */
    @Test fun trimsRacingTakesNeverCloseAConnectionInUse() =
        runBlocking {
            withTimeout(2.minutes) {
                val time = AtomicLong(0)
                val pool = ConnectionPool<Conn>(PoolLimits(24, 16, 2, 60_000, Long.MAX_VALUE)) { time.load() }
                val live = AtomicInt(0)
                val reused = AtomicInt(0)
                val workers =
                    List(32) { w ->
                        launch(Dispatchers.Default) {
                            val random = Random(w)
                            repeat(1_500) {
                                val route = "r${random.nextInt(3)}"
                                val c =
                                    pool.acquire(route)?.also { reused.addAndFetch(1) } ?: Conn(route, time.load()).also { pool.adopt(it) }
                                assertTrue(live.addAndFetch(1) <= 24)
                                assertEquals(1, c.users.addAndFetch(1), "one user at a time")
                                if (random.nextInt(4) == 0) yield()
                                assertTrue(!c.closed, "not closed under its user")
                                c.users.addAndFetch(-1)
                                live.addAndFetch(-1)
                                if (random.nextInt(50) == 0) c.close() else pool.release(c)
                                assertTrue(pool.liveCount <= 24)
                            }
                        }
                    }
                val reaper =
                    launch(Dispatchers.Default) {
                        while (workers.any { it.isActive }) {
                            time.addAndFetch(SURPLUS_GRACE_MILLIS / 2)
                            pool.evictExpired()
                            yield()
                        }
                    }
                workers.joinAll()
                reaper.join()
                assertTrue(reused.load() > 0)
                assertEquals(pool.idleCount, pool.liveCount)
                time.addAndFetch(SURPLUS_GRACE_MILLIS)
                pool.evictExpired()
                assertTrue(pool.idleCount <= 3 * 2, "${pool.idleCount} idle of 3 routes")
                pool.shutdown()
                assertEquals(0, pool.liveCount)
                assertEquals(0, pool.routeCount)
            }
        }
}
