// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalAtomicApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.engine.ClientEngineClosedException
import io.kuicksilver.ktor.client.h1.ConnectionPool
import io.kuicksilver.ktor.client.h1.IdleElsewhere
import io.kuicksilver.ktor.client.h1.PoolLimits
import io.kuicksilver.ktor.client.h1.PooledConnection
import io.kuicksilver.ktor.client.h1.SURPLUS_GRACE_MILLIS
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** [ConnectionPool] on its own: fake connections and a clock the test moves (no sockets, no waiting on real time). */
class ConnectionPoolTest {
    private class FakeConn(
        route: String,
        createdAt: Long,
    ) : PooledConnection(route, createdAt) {
        val transportCloses = AtomicInt(0)
        var peerClosed = false
        var closeFails = false

        override val isOpen: Boolean get() = !closed && !peerClosed

        override fun closeTransport() {
            transportCloses.addAndFetch(1)
            if (closeFails) throw IllegalStateException("close fails (test): $route")
        }
    }

    private var now = 0L

    private fun pool(
        maxTotal: Int = 1000,
        maxPerRoute: Int = 100,
        maxIdle: Int = 5,
        idle: Long = 300_000,
        lifetime: Long = Long.MAX_VALUE,
        elsewhere: IdleElsewhere? = null,
    ) = ConnectionPool<FakeConn>(PoolLimits(maxTotal, maxPerRoute, maxIdle, idle, lifetime), idleElsewhere = elsewhere) { now }

    /** A connection for [route]: the idle one the pool hands out, or a new one opened under the permit. */
    private suspend fun ConnectionPool<FakeConn>.get(route: String): FakeConn = acquire(route) ?: FakeConn(route, now).also { adopt(it) }

    private fun test(block: suspend CoroutineScope.() -> Unit) = runBlocking { withTimeout(30.seconds) { block() } }

    @Test fun limitsHoldUnderConcurrency() =
        test {
            val p = pool(maxTotal = 3, maxPerRoute = 2, maxIdle = 1)
            val perRoute = mapOf("a" to AtomicInt(0), "b" to AtomicInt(0))
            val total = AtomicInt(0)
            val maxSeen = AtomicInt(0)
            val routeMaxSeen = AtomicInt(0)
            coroutineScope {
                repeat(400) { i ->
                    launch(Dispatchers.Default) {
                        val route = if (i % 2 == 0) "a" else "b"
                        val c = p.get(route)
                        val t = total.addAndFetch(1)
                        val r = perRoute.getValue(route).addAndFetch(1)
                        while (true) {
                            val m = maxSeen.load()
                            if (t <= m || maxSeen.compareAndSet(m, t)) break
                        }
                        while (true) {
                            val m = routeMaxSeen.load()
                            if (r <= m || routeMaxSeen.compareAndSet(m, r)) break
                        }
                        yield()
                        perRoute.getValue(route).addAndFetch(-1)
                        total.addAndFetch(-1)
                        if (Random.nextBoolean()) p.release(c) else c.close()
                    }
                }
            }
            assertTrue(maxSeen.load() <= 3, "at most 3 connections in use, saw ${maxSeen.load()}")
            assertTrue(routeMaxSeen.load() <= 2, "at most 2 per route, saw ${routeMaxSeen.load()}")
            assertEquals(0, p.waiterCount)
            assertEquals(p.idleCount, p.liveCount, "only idle connections are left, each counted once")
            now += SURPLUS_GRACE_MILLIS // one route may have two idle until then
            p.evictExpired()
            assertTrue(p.liveCount <= 2)
        }

    @Test fun waitersAreServedInArrivalOrder() =
        test {
            val p = pool(maxPerRoute = 1)
            val held = p.get("a")
            val order = ArrayList<Int>()
            coroutineScope {
                for (i in 0 until 5) {
                    launch {
                        val c = p.get("a")
                        order += i
                        p.release(c)
                    }
                    while (p.waiterCount < i + 1) yield() // each one queued before the next arrives
                }
                p.release(held)
            }
            assertEquals(listOf(0, 1, 2, 3, 4), order)
            assertEquals(1, p.liveCount)
        }

    @Test fun aFullRouteDoesNotHoldUpOthers() =
        test {
            val p = pool(maxTotal = 10, maxPerRoute = 1)
            val a = p.get("a")
            val blocked = async { p.get("a") }
            while (p.waiterCount < 1) yield()
            val b = p.get("b") // another route has room: no queueing behind the waiter of "a"
            assertEquals("b", b.route)
            p.release(a)
            assertSame(a, blocked.await())
        }

    @Test fun cancelledWaiterTakesNothingAndLosesNothing() =
        test {
            val p = pool(maxPerRoute = 1)
            val held = p.get("a")
            val waiter = launch { p.get("a") }
            while (p.waiterCount < 1) yield()
            waiter.cancel()
            waiter.join()
            assertEquals(0, p.waiterCount)
            assertEquals(1, p.liveCount)
            held.close()
            assertEquals(0, p.liveCount)
            assertEquals(0, p.routeCount)
            assertNull(p.acquire("a")) // the route has room again: a permit
            p.releasePermit("a")
            assertEquals(0, p.liveCount)
        }

    /** Cancellation racing the hand-over: whatever the waiter was given goes back exactly once. */
    @Test fun cancellationRacingReleaseNeverCountsTwice() =
        test {
            val p = pool(maxTotal = 2, maxPerRoute = 2, maxIdle = 2)
            repeat(300) {
                val a = p.get("r")
                val b = p.get("r")
                var got: FakeConn? = null // kept as soon as acquire returns: a cancelled coroutine's result is dropped
                val waiter = launch(Dispatchers.Default) { got = p.get("r") }
                while (p.waiterCount < 1) yield()
                val canceller = launch(Dispatchers.Default) { waiter.cancel() }
                p.release(a)
                canceller.join()
                waiter.join()
                got?.let { p.release(it) }
                b.close()
                assertEquals(0, p.waiterCount)
                assertEquals(p.idleCount, p.liveCount, "round $it")
            }
            assertTrue(p.liveCount <= 2)
        }

    @Test fun closingTwiceReturnsTheSlotOnce() =
        test {
            val p = pool(maxPerRoute = 2)
            val c = p.get("a")
            p.get("a")
            c.close()
            c.close()
            p.release(c) // a late release of a closed connection is ignored
            assertEquals(1, p.liveCount)
            assertEquals(1, c.transportCloses.load())
        }

    @Test fun permitWhoseConnectFailedComesBack() =
        test {
            val p = pool(maxPerRoute = 1)
            assertNull(p.acquire("a"))
            val waiter = async { p.get("a") }
            while (p.waiterCount < 1) yield()
            p.releasePermit("a") // the connect failed: the waiter gets the permit
            val c = waiter.await()
            assertEquals(1, p.liveCount)
            c.close()
            assertEquals(0, p.routeCount)
        }

    @Test fun idleConnectionsExpire() =
        test {
            val p = pool(idle = 1000)
            val c = p.get("a")
            now = 50
            p.release(c)
            now = 1049
            assertEquals(1L, p.evictExpired())
            assertEquals(1, p.idleCount)
            now = 1050
            assertNull(p.evictExpired())
            assertEquals(0, p.liveCount)
            assertEquals(0, p.routeCount)
            assertEquals(1, c.transportCloses.load())
        }

    /** One close that throws leaves no other expired connection open; the failure still reaches the reaper, which logs it. */
    @Test fun aFailingCloseLeavesNoOtherExpiredConnectionOpen() =
        test {
            val p = pool(idle = 1000)
            val all = listOf("a", "b", "c").map { p.get(it) }
            all[0].closeFails = true
            all[1].closeFails = true
            for (c in all) p.release(c)
            now = 1000
            val e = assertFailsWith<IllegalStateException> { p.evictExpired() }
            assertEquals(listOf(1, 1, 1), all.map { it.transportCloses.load() })
            assertEquals(1, e.suppressedExceptions.size, "the second failure goes with the first")
            assertEquals(0, p.liveCount)
        }

    @Test fun connectionsPastTheirLifetimeAreNotReused() =
        test {
            val p = pool(lifetime = 100)
            val c = p.get("a")
            now = 100
            p.release(c)
            assertTrue(c.closed)
            assertEquals(0, p.liveCount)
            val d = p.get("a")
            now = 150
            p.release(d)
            now = 200
            assertNull(p.acquire("a"), "an idle connection past its lifetime is closed, not handed out")
            assertTrue(d.closed)
        }

    @Test fun staleIdleConnectionIsReplaced() =
        test {
            val p = pool()
            val c = p.get("a")
            p.release(c)
            c.peerClosed = true
            assertNull(p.acquire("a")) // a permit for a new connection
            assertTrue(c.closed)
            assertEquals(1, p.liveCount)
        }

    @Test fun fullTotalClosesAnotherRoutesIdleConnection() =
        test {
            val p = pool(maxTotal = 1)
            val a = p.get("a")
            p.release(a)
            val b = p.get("b")
            assertTrue(a.closed)
            assertEquals("b", b.route)
            assertEquals(1, p.liveCount)
        }

    @Test fun releaseWithWaitersOfOtherRoutesFreesTheSlot() =
        test {
            val p = pool(maxTotal = 1)
            val a = p.get("a")
            val waiter = async { p.get("b") }
            while (p.waiterCount < 1) yield()
            p.release(a) // not kept idle: route "b" needs the slot
            assertTrue(a.closed)
            assertEquals("b", waiter.await().route)
        }

    /** The route map holds routes with connections or waiters only: 10k origins leave a bounded map. */
    @Test fun tenThousandOriginsLeaveABoundedMap() =
        test {
            val p = pool(maxTotal = 100, idle = 1000)
            for (i in 0 until 10_000) p.release(p.get("origin-$i"))
            assertTrue(p.routeCount <= 100, "routes: ${p.routeCount}")
            assertTrue(p.liveCount <= 100)
            now = 1000
            p.evictExpired()
            assertEquals(0, p.routeCount)
            assertEquals(0, p.liveCount)
            for (i in 0 until 10_000) p.get("closed-$i").close()
            assertEquals(0, p.routeCount)
        }

    @Test fun shutdownFailsWaitersAndClosesIdle() =
        test {
            val p = pool(maxPerRoute = 1)
            val a = p.get("a")
            val b = p.get("b")
            p.release(b)
            val waiter = async { runCatching { p.get("a") } }
            while (p.waiterCount < 1) yield()
            p.shutdown()
            assertTrue(waiter.await().exceptionOrNull() is ClientEngineClosedException, "${waiter.await()}")
            assertTrue(b.closed)
            a.close()
            assertEquals(0, p.liveCount)
            assertTrue(runCatching { p.acquire("c") }.exceptionOrNull() is ClientEngineClosedException)
        }

    @Test fun waitersOfManyRoutesAllComplete() =
        test {
            val p = pool(maxTotal = 4, maxPerRoute = 2, maxIdle = 1)
            val results =
                (0 until 200).map { i ->
                    async(Dispatchers.Default) {
                        val c = p.get("r${i % 7}")
                        yield()
                        p.release(c)
                        i
                    }
                }
            assertEquals(200, results.awaitAll().size)
            assertTrue(p.liveCount <= 4)
        }

    /**
     * A waiter cancelled while [ConnectionPool.shutdown] fails the waiters (after it left the queue, before its own failure
     * arrived) ends with its own CancellationException, not "This job has not completed yet"; the others get
     * ClientEngineClosedException.
     */
    @Test fun waiterCancelledDuringShutdownGetsCancellation() =
        test {
            val p = pool(maxPerRoute = 1)
            val held = p.get("a")
            var firstFailure: Throwable? = null
            var secondFailure: Throwable? = null
            lateinit var second: Job
            // Unconfined: the first waiter's failure runs inside shutdown() and cancels the second before shutdown reaches it
            val first =
                launch(Dispatchers.Unconfined) {
                    try {
                        firstFailure = runCatching { p.get("a") }.exceptionOrNull()
                    } finally {
                        second.cancel()
                    }
                }
            second =
                launch(Dispatchers.Unconfined) {
                    try {
                        p.get("a")
                    } catch (e: Throwable) {
                        secondFailure = e
                    }
                }
            assertEquals(2, p.waiterCount)
            p.shutdown()
            first.join()
            second.join()
            assertTrue(firstFailure is ClientEngineClosedException, "the first waiter failed with $firstFailure")
            assertTrue(secondFailure is CancellationException, "the second waiter failed with $secondFailure")
            held.close()
            assertEquals(0, p.liveCount)
        }

    /** The reaper may run late (its timer stands still while the device sleeps): the idle timeout holds at the take too. */
    @Test fun negative_anIdleConnectionPastTheIdleTimeoutIsNotHandedOut() =
        test {
            val p = pool(idle = 1000)
            val old = p.get("a")
            val newer = p.get("a")
            p.release(old)
            now = 500
            p.release(newer)
            now = 1499
            assertSame(newer, p.acquire("a"), "within the timeout")
            p.release(newer) // idle since 1499
            now = 2499
            assertNull(p.acquire("a"), "a permit for a new connection")
            assertTrue(old.closed && newer.closed)
            assertEquals(1, p.liveCount, "their slots came back")
        }

    /** A waiter is not given an idle connection past the timeout either. */
    @Test fun negative_aWaiterGetsNoExpiredIdleConnection() =
        test {
            val p = pool(maxTotal = 2, maxPerRoute = 2, idle = 1000)
            val a = p.get("a")
            val b = p.get("b")
            val waiter = async { p.acquire("a") }
            while (p.waiterCount < 1) yield()
            a.close() // the waiter's permit
            assertNull(waiter.await())
            p.releasePermit("a")
            p.release(b)
            now = 1000
            assertNull(p.acquire("b"))
            assertTrue(b.closed)
        }

    /**
     * A freed slot goes to the first waiter that can take it, and the rest of the queue is not searched once nothing is left
     * to give: with thousands of routes waiting, a release looks at a few of them, and the order of arrival holds.
     */
    @Test fun aReleaseWithManyRoutesWaitingLooksAtFewOfThem() =
        test {
            val p = pool(maxTotal = 10)
            val held = ArrayDeque(List(10) { p.get("held-$it") })
            val served = ArrayList<Int>()
            val n = 2000
            coroutineScope {
                repeat(n) { i ->
                    launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
                        val c = p.get("waiting-$i")
                        served += i
                        held.addLast(c)
                    }
                }
                assertEquals(n, p.waiterCount)
                for (round in 0 until n) {
                    val before = p.examinedForTest
                    held.removeFirst().close()
                    val cost = p.examinedForTest - before
                    assertTrue(cost <= 4, "round $round looked at $cost waiters and idle connections")
                    while (served.size <= round) yield()
                }
            }
            assertEquals(List(n) { it }, served)
            held.forEach { it.close() }
            assertEquals(0, p.liveCount)
            assertEquals(0, p.routeCount)
        }

    /** Waiters whose own route is full are passed over: a later one whose route has room gets the slot. */
    @Test fun aWaiterOfAFullRouteDoesNotEndThePass() =
        test {
            val p = pool(maxTotal = 3, maxPerRoute = 1)
            val a = p.get("a")
            val b = p.get("b")
            val c = p.get("c")
            val onA = async { p.get("a") }
            while (p.waiterCount < 1) yield()
            val onD = async { p.get("d") }
            while (p.waiterCount < 2) yield()
            b.close()
            assertEquals("d", onD.await().route)
            assertTrue(onA.isActive)
            c.close()
            yield()
            assertTrue(onA.isActive, "its route is still full")
            a.close()
            assertEquals("a", onA.await().route)
        }

    /** The connection closed to make room is the one idle for longest over all routes, whatever happened in between. */
    @Test fun theOldestIdleConnectionOfAnyRouteMakesRoom() =
        test {
            val random = Random(7)
            repeat(50) {
                now = 0
                val p = pool(maxTotal = 12, maxIdle = 12)
                val all = List(12) { i -> p.get("r${i % 4}") }.shuffled(random)
                val idle = ArrayDeque<FakeConn>()
                for (c in all) {
                    now++
                    p.release(c)
                    idle.addLast(c)
                }
                repeat(12) {
                    when (random.nextInt(3)) {
                        0 -> {
                            now++
                            val full = p.liveCount == 12
                            val c = p.get("r${random.nextInt(4)}")
                            if (idle.remove(c)) {
                                now++
                                p.release(c)
                                idle.addLast(c)
                            } else {
                                // the route had none idle: in a full pool the oldest one made room
                                if (full) assertTrue(idle.removeFirst().closed)
                                c.close()
                            }
                        }

                        1 -> {
                            idle.removeAt(random.nextInt(idle.size)).let { p.closeIfIdle(it) }
                        }

                        else -> {
                            idle.removeAt(random.nextInt(idle.size)).close()
                        }
                    }
                    if (idle.isEmpty()) return@repeat
                    assertEquals(idle.size, p.idleCount)
                    assertTrue(idle.none { it.closed })
                }
                val fill = List(12 - p.liveCount) { i -> p.get("fill-$i") }
                while (idle.isNotEmpty()) {
                    val oldest = idle.removeFirst()
                    p.get("new-${idle.size}")
                    assertTrue(oldest.closed)
                    assertTrue(idle.none { it.closed })
                }
                fill.forEach { it.close() }
            }
        }

    /** Connections idle outside the pool's list make room too, the older of the two first; a waiter gets their slot. */
    @Test fun negative_connectionsIdleElsewhereMakeRoom() =
        test {
            val elsewhere = ArrayDeque<FakeConn>()
            val asked = ArrayList<Long>()
            val p =
                pool(maxTotal = 2, elsewhere = { before ->
                    asked += before
                    elsewhere.firstOrNull()?.takeIf { it.createdAt < before }?.also { elsewhere.removeFirst() }
                })
            now = 5
            val h2 = p.get("h2")
            now = 10
            val h1 = p.get("h1")
            p.release(h1)
            elsewhere += h2 // idle since 5
            val c = p.get("c")
            assertTrue(h2.closed && !h1.closed, "the older one")
            assertEquals(listOf(10L), asked)
            val d = p.get("d")
            assertTrue(h1.closed)
            val waiter = async { p.get("h2") } // the route of the connection that will make room
            while (p.waiterCount < 1) yield()
            p.serveWaiters()
            yield()
            assertTrue(waiter.isActive, "nothing is idle")
            elsewhere += d
            p.serveWaiters()
            assertEquals("h2", waiter.await().route)
            assertTrue(d.closed)
            assertEquals(2, p.liveCount)
            c.close()
        }

    /** The asking route keeps its entry when the connection that makes room is its own only one. */
    @Test fun aRouteWhoseOwnConnectionMakesRoomIsStillCounted() =
        test {
            val elsewhere = ArrayDeque<FakeConn>()
            val p = pool(maxTotal = 1, elsewhere = { elsewhere.removeFirstOrNull() })
            elsewhere += p.get("a")
            val b = p.get("a")
            assertEquals(1, p.liveCount)
            assertEquals(1, p.routeCount)
            b.close()
            assertEquals(0, p.liveCount)
            assertEquals(0, p.routeCount)
        }

    @Test fun negative_connectionsOfAnEarlierNetworkAreNotReused() =
        test {
            val p = pool(maxPerRoute = 2)
            val idle = p.get("a")
            val used = p.get("a")
            p.release(idle)
            val before = p.network
            p.onNetworkChanged()
            assertTrue(idle.closed)
            assertTrue(!used.closed, "its exchange goes on")
            // dialled before the change, adopted after it
            assertNull(p.acquire("a"))
            val late = FakeConn("a", now).also { p.adopt(it, before) }
            val waiter = async { p.acquire("a") }
            while (p.waiterCount < 1) yield()
            assertEquals(false, p.release(used))
            assertTrue(used.closed)
            assertNull(waiter.await(), "a waiter gets a permit, not the old connection")
            assertEquals(false, p.release(late))
            assertTrue(late.closed)
            val fresh = FakeConn("a", now).also { p.adopt(it) }
            assertEquals(true, p.release(fresh))
            assertSame(fresh, p.acquire("a"))
            fresh.close()
            assertEquals(0, p.liveCount)
        }

    @Test fun closingTheIdleConnectionsOfARouteLeavesTheOthers() =
        test {
            val p = pool()
            val a = List(3) { p.get("a") }
            val b = p.get("b")
            p.release(a[0])
            p.release(a[1])
            p.release(b)
            p.closeIdle("a")
            p.closeIdle("nobody")
            assertEquals(listOf(true, true, false), a.map { it.closed })
            assertSame(b, p.acquire("b"))
            assertEquals(2, p.liveCount)
        }
}
