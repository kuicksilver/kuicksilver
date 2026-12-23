// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.ktor.client.h2

import io.ktor.utils.io.ByteChannel
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.runtime.H2ClientConnection
import io.kuicksilver.http2.runtime.H2ServerConnection
import io.kuicksilver.ktor.client.h1.PoolLimits
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration

/** [H2Pool] on its own: connections in memory and an idle clock the test moves, apart from the protocol's clock. */
class H2PoolTest {
    private var now = 0L

    private fun pool(idle: Long = 1_000) = H2Pool(PoolLimits(10, 10, 10, idle, Long.MAX_VALUE)) { now }

    private suspend fun TestScope.connect(
        route: String,
        pool: H2Pool? = null,
        server: Boolean = true,
    ): H2Conn {
        val toServer = ByteChannel()
        val toClient = ByteChannel()
        val close = {
            toServer.close()
            toClient.close()
        }
        val nanos = { testScheduler.currentTime * 1_000_000 }
        if (server) H2ServerConnection.start(toServer, toClient, Http2Settings.Default, backgroundScope, close, nanos)
        val client =
            H2ClientConnection.start(
                toClient,
                toServer,
                Http2Settings.Default,
                backgroundScope,
                Duration.INFINITE,
                close,
                clock = nanos,
                idleClock = { now },
            )
        runCurrent()
        return H2Conn(client, route, now).also { pool?.register(it) }
    }

    /** The quiet and idle times run on the pool's clock, which goes on while the device sleeps; the timers' clock may stand. */
    @Test fun negative_aConnectionIdlePastTheTimeoutIsNotUsed() =
        runTest {
            val p = pool()
            val c = connect("a", p)
            now = 999
            assertSame(c, p.reserve("a"))
            assertEquals(999, c.client.receivedIdleMillis)
            now = 5_000
            assertSame(c, p.reserve("a"), "a connection with a stream is not idle")
            c.client.unreserve()
            c.client.unreserve()
            now = 5_999
            assertEquals(listOf(c), p.usable("a"))
            now = 6_000
            assertNull(p.reserve("a"))
            assertTrue(p.usable("a").isEmpty())
            assertFalse(p.has("a"), "it left the pool")
            runCurrent()
            assertTrue(c.client.isClosed, "and closed, whether the reaper runs or not")
            assertIs<H2Pool.DialStart.Dialer>(p.tryStartDial("a", p.version("a")))
        }

    /** Whoever finds no stream may dial: the same rule in the look and in the dial decision, or the request would spin. */
    @Test fun aDialMayStartWhenOnlyAnExpiredConnectionIsLeft() =
        runTest {
            val p = pool()
            connect("a", p)
            now = 1_000
            assertIs<H2Pool.DialStart.Dialer>(p.tryStartDial("a", p.version("a")))
        }

    @Test fun theOldestIdleConnectionIsTakenAndNoneInUse() =
        runTest {
            val p = pool(idle = 100_000)
            val a = connect("a", p)
            now = 10
            val b = connect("b", p)
            now = 20
            val c = connect("c", p)
            assertTrue(a.client.tryReserve())
            assertNull(p.takeOldest(10), "b is idle since 10, not before it")
            assertSame(b, p.takeOldest(Long.MAX_VALUE))
            assertFalse(b.client.tryReserve(), "out of use at once")
            assertNull(p.reserve("b"))
            // a request looks at c's route: its stream comes next
            p.watch("c")
            assertNull(p.takeOldest(Long.MAX_VALUE))
            p.unwatch("c")
            assertSame(c, p.takeOldest(Long.MAX_VALUE))
            assertNull(p.takeOldest(Long.MAX_VALUE), "a has a stream")
            a.client.unreserve()
            assertSame(a, p.takeOldest(Long.MAX_VALUE))
            assertEquals(0, p.routeCount)
        }

    /** A connection whose server's SETTINGS did not come yet is waiting for its first request: it makes no room. */
    @Test fun aConnectionWithoutTheServersSettingsIsNotTaken() =
        runTest {
            val p = pool()
            connect("a", p, server = false)
            assertNull(p.takeOldest(Long.MAX_VALUE))
        }

    @Test fun negative_aNetworkChangeRetiresTheConnectionsAndLetsGoOfTheDials() =
        runTest {
            val p = pool()
            val idle = connect("a", p)
            val used = connect("b", p)
            assertTrue(used.client.tryReserve()) // a request that has its stream but did not open it yet
            val old = assertIs<H2Pool.DialStart.Dialer>(p.tryStartDial("c", p.version("c"))).dial
            val join = assertIs<H2Pool.DialStart.Join>(p.tryStartDial("c", p.version("c")))
            val signal = p.watch("b")
            val seen = signal.value
            p.onNetworkChanged()
            assertEquals(0, p.connectionCount)
            assertTrue(signal.value > seen, "whoever waits for a stream looks again")
            assertTrue(join.dial.isCompleted)
            assertNull(join.dial.await(), "no failure: it looks again and dials itself")
            runCurrent()
            assertTrue(idle.client.isClosed)
            assertFalse(used.client.tryReserve())
            val stream = used.client.open("GET", "https", "b", "/", emptyList(), endStream = true)
            runCurrent()
            assertFalse(used.client.isClosed, "the request it was reserved for goes on")
            stream.release()
            runCurrent()

            // the new network's dial of the route is not ended by the old one's end
            val new = assertIs<H2Pool.DialStart.Dialer>(p.tryStartDial("c", p.version("c"))).dial
            p.endDial(old, null, IllegalStateException("late"))
            val joined = assertIs<H2Pool.DialStart.Join>(p.tryStartDial("c", p.version("c")))
            assertSame(new.outcome, joined.dial)
            assertFalse(joined.dial.isCompleted)
            p.endDial(new, null, IllegalStateException("new"))
            assertEquals("new", joined.dial.await()?.message)
            p.unwatch("b")
            assertEquals(0, p.routeCount)
        }

    @Test fun negative_aConnectionOfAnEarlierNetworkIsNotRegistered() =
        runTest {
            val p = pool()
            val c = connect("a")
            assertFalse(p.register(c) { false })
            assertNull(p.reserve("a"))
            assertEquals(0, p.routeCount)
            assertTrue(p.register(c) { true })
            assertNotNull(p.reserve("a"))
        }

    /** Dials of one route are told apart by where they go: only a dial to the same target is waited for. */
    @Test fun negative_onlyADialToTheSameTargetIsJoined() =
        runTest {
            val p = pool()

            fun start(target: String?) = p.tryStartDial("a", p.version("a"), target)
            val origin = assertIs<H2Pool.DialStart.Dialer>(start(null)).dial
            val one = assertIs<H2Pool.DialStart.Dialer>(start("svc1:443")).dial
            assertSame(origin.outcome, assertIs<H2Pool.DialStart.Join>(start(null)).dial)
            assertSame(one.outcome, assertIs<H2Pool.DialStart.Join>(start("svc1:443")).dial)
            p.endDial(one, null, IllegalStateException("one"))
            assertFalse(origin.outcome.isCompleted)
            assertIs<H2Pool.DialStart.Dialer>(start("svc1:443"))
            p.endDial(origin, null)
            assertIs<H2Pool.DialStart.Dialer>(start(null))
        }
}
