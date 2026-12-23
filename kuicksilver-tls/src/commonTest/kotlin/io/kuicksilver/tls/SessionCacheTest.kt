// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.tls

import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The client session cache does not keep expired sessions until someone asks for exactly their key. */
class SessionCacheTest {
    @BeforeTest fun load() {
        KslLoader.ensureLoaded()
        runBlocking { SessionCache.Default.clear() }
    }

    /** The cache is bounded: the 257th session evicts the least recently stored one, whose native session is freed. */
    @Test fun capEvictsOldestAndFreesNative(): Unit =
        runBlocking {
            val cache = SessionCache(maxEntries = 256)
            val first = SessionCache.Entry(0L, emptyList(), emptyList())
            cache.put("k0", first)
            for (i in 1..256) cache.put("k$i", SessionCache.Entry(0L, emptyList(), emptyList()))
            assertEquals(256, cache.size())
            assertTrue(!cache.peek("k0") && cache.peek("k1") && cache.peek("k256"), "the oldest entry went first")
            assertTrue(first.closed, "the evicted entry released its native session")
            cache.clear()
            assertEquals(0, cache.size())
        }

    /**
     * The default bound keeps the six tickets of each of 64 TCP origins (review 2026-10-28 NIT-6): with a ring of six per origin,
     * 256 sessions covered 42 origins.
     */
    @Test fun defaultCacheKeepsSixTicketsOfSixtyFourOrigins(): Unit =
        runBlocking {
            val cache = SessionCache()
            val firsts = (0 until 64).map { SessionCache.Entry(0L, emptyList(), emptyList()) }
            for (o in 0 until 64) {
                cache.put("origin$o", firsts[o])
                repeat(SessionCache.TICKETS_PER_ORIGIN - 1) { cache.put("origin$o", SessionCache.Entry(0L, emptyList(), emptyList())) }
            }
            assertEquals(64 * SessionCache.TICKETS_PER_ORIGIN, cache.size())
            assertTrue(firsts.none { it.closed }, "a ticket of the first origins was evicted")
            cache.clear()
        }

    /** Two caches are independent: a session stored in one is not visible through the other (one cache per engine). */
    @Test fun cachesAreIndependent(): Unit =
        runBlocking {
            val a = SessionCache()
            val b = SessionCache()
            a.put("k", SessionCache.Entry(0L, emptyList(), emptyList()))
            assertTrue(a.peek("k") && !b.peek("k") && !SessionCache.Default.peek("k"))
            a.clear()
        }

    /**
     * rv-plat15 n-2: restoreForTest puts each parked ticket back under the count its kind keeps, six a TCP origin and
     * quicTicketsKeptForTest a QUIC one, and restores a set once. Before, every ticket went back under the QUIC count, so a
     * TCP origin's six became one.
     */
    @Test fun aRestoredSetKeepsEachKindsCount(): Unit =
        runBlocking {
            val cache = SessionCache()
            val tcp = (0 until SessionCache.TICKETS_PER_ORIGIN).map { SessionCache.Entry(0L, emptyList(), emptyList()) }
            tcp.forEach { cache.put("tcp-origin", it) }
            cache.put("quic|h3|server.test|x", SessionCache.Entry(0L, emptyList(), emptyList()), keep = 1)
            val parked = cache.parkForTest()
            assertEquals(0, cache.size())
            cache.restoreForTest(parked)
            assertEquals(SessionCache.TICKETS_PER_ORIGIN + 1, cache.size(), "the TCP origin's six and the QUIC origin's one")
            assertTrue(tcp.none { it.closed }, "no TCP ticket was dropped")
            cache.restoreForTest(parked)
            assertEquals(SessionCache.TICKETS_PER_ORIGIN + 1, cache.size(), "a set is restored once")
            assertTrue(tcp.none { it.closed }, "a second restore puts nothing back, nor frees what the first one did")
            cache.close()
        }

    /** rv-plat15 n-2: a parked set that is never restored is released when its cache closes, its native sessions freed. */
    @Test fun aParkedSetNeverRestoredIsReleasedWithItsCache(): Unit =
        runBlocking {
            val cache = SessionCache()
            val e = SessionCache.Entry(0L, emptyList(), emptyList())
            cache.put("quic|h3|server.test|x", e, keep = 1)
            val parked = cache.parkForTest()
            assertTrue(!e.closed, "parked, not released")
            cache.close()
            assertTrue(e.closed, "released with the cache")
            cache.restoreForTest(parked)
            assertEquals(0, cache.size(), "nothing comes back into a closed cache")
        }

    @Test fun expiredEntriesPurgedOnPut(): Unit =
        runBlocking {
            val old = nowSeconds() - 8L * 24 * 3600
            SessionCache.Default.put("a", SessionCache.Entry(0L, emptyList(), emptyList(), created = old))
            SessionCache.Default.put("b", SessionCache.Entry(0L, emptyList(), emptyList(), created = old))
            SessionCache.Default.put("c", SessionCache.Entry(0L, emptyList(), emptyList()))
            assertEquals(1, SessionCache.Default.size(), "the two week-old sessions are gone once a fresh one is stored")
            assertTrue(SessionCache.Default.peek("c"))
            SessionCache.Default.clear()
        }

    /** The clocks of a ticket's age, moved by hand: [awake] lets time pass on both. */
    private class Clocks {
        var wall = 1_800_000_000L
        var boot = 5_000L
        val clock = TicketClock({ wall }, { boot })

        fun awake(seconds: Long) {
            wall += seconds
            boot += seconds
        }

        fun entry() = SessionCache.Entry(0L, emptyList(), emptyList(), created = wall, clock = clock)
    }

    /**
     * RFC 9846 section 4.7.1: "Clients MUST NOT use tickets for longer than 7 days after issuance". A ticket stored while the
     * wall clock was 30 days ahead is not offered once the clock was set right, nor kept by the sweep of a later store.
     */
    @Test fun negative_aWallClockSetBackDoesNotKeepATicket(): Unit =
        runBlocking {
            for (awake in listOf(0L, 6 * DAY, 20 * DAY)) {
                val t = Clocks()
                val cache = SessionCache()
                val taken = t.entry()
                val swept = t.entry()
                cache.put("taken", taken)
                cache.put("swept", swept)
                t.awake(awake)
                t.wall -= 30 * DAY
                assertEquals(null, cache.take("taken"), "after $awake s")
                cache.put("other", t.entry())
                assertTrue(taken.closed && swept.closed, "their secrets are released after $awake s")
                assertEquals(1, cache.size())
                cache.close()
            }
        }

    /** Either clock alone ends a ticket: the boot clock when the wall clock lost a little, the wall clock over a sleep. */
    @Test fun negative_aTicketEndsAfterSevenDaysOnEitherClock(): Unit =
        runBlocking {
            val steps =
                listOf<Pair<String, (Clocks) -> Unit>>(
                    "both" to { it.awake(7 * DAY) },
                    "the wall clock slewed back by 50 s" to {
                        it.awake(7 * DAY)
                        it.wall -= 50
                    },
                    "a host asleep, its boot clock stopped" to { it.wall += 7 * DAY },
                    "a wall clock set ahead" to { it.wall += 400 * DAY },
                )
            for ((name, step) in steps) {
                val t = Clocks()
                val cache = SessionCache()
                val e = t.entry()
                cache.put("k", e)
                step(t)
                assertEquals(null, cache.take("k"), name)
                assertTrue(e.closed, name)
            }
        }

    @Test fun aTicketIsKeptForItsDaysThroughSmallClockCorrections(): Unit =
        runBlocking {
            for (correction in listOf(-50L, 0L, 50L)) {
                val t = Clocks()
                val cache = SessionCache()
                val e = t.entry()
                cache.put("k", e)
                t.awake(6 * DAY)
                t.wall += correction
                assertTrue(cache.take("k") === e, "corrected by $correction s")
                e.close()
            }
        }

    /**
     * Soak regression (0.2.0, `ksl.session` left at 1): put owns the entry it is given. A TLS reader cancelled while it waited
     * for the cache's lock (its connection closed) dropped the entry, and with it a native session nothing would ever free.
     */
    @Test fun putCancelledWhileWaitingReleasesEntry(): Unit =
        runBlocking {
            val cache = SessionCache()
            val e = SessionCache.Entry(0L, emptyList(), emptyList())
            cache.mutex.lock()
            val putter = launch(start = CoroutineStart.UNDISPATCHED) { cache.put("k", e) }
            putter.cancel()
            cache.mutex.unlock()
            putter.join()
            assertTrue(e.closed || cache.peek("k"), "the entry is either cached or released, never lost")
            cache.clear()
            assertTrue(e.closed)
        }

    /** A cache that was closed (its engine or endpoint is gone) releases what is stored afterwards instead of keeping it. */
    @Test fun putAfterCloseReleasesEntry(): Unit =
        runBlocking {
            val cache = SessionCache()
            cache.close()
            val e = SessionCache.Entry(0L, emptyList(), emptyList())
            cache.put("k", e)
            assertTrue(e.closed, "released at once")
            assertEquals(0, cache.size())
        }

    /**
     * RFC 9846 appendix C.4: a server "SHOULD offer at least as many tickets as the number of connections that a client might
     * use"; the cache keeps a few tickets per origin (the newest first, each used once), so parallel HTTP/1.1 connections each
     * resume. A QUIC origin keeps one: its transport stores every ticket, and 0-RTT needs only the newest.
     */
    @Test fun severalTicketsPerOrigin(): Unit =
        runBlocking {
            val cache = SessionCache()
            val es = List(7) { SessionCache.Entry(0L, emptyList(), emptyList()) }
            es.forEach { cache.put("k", it) }
            assertEquals(6, cache.size(), "six tickets per origin, as the RFC's example of six HTTP/1.1 connections")
            assertTrue(es[0].closed && !es[1].closed, "the oldest beyond six is released")
            assertTrue(cache.take("k") === es[6] && cache.take("k") === es[5], "the newest first, each once")
            assertEquals(4, cache.size())
            val cfg = Fixtures.client()
            val q1 = QuicSessionTicket(SessionCache.Entry(0L, emptyList(), emptyList()))
            cache.putQuic(cfg, q1)
            cache.putQuic(cfg, QuicSessionTicket(SessionCache.Entry(0L, emptyList(), emptyList())))
            assertTrue(q1.entry.closed && cache.size() == 5, "a QUIC origin keeps only its newest ticket")
        }

    /** A QUIC ticket is taken once (RFC 9846 appendix C.4) and only while its cached chain still passes the current trust. */
    @Test fun clientTicketIsSingleUse(): Unit =
        runBlocking {
            val cache = SessionCache()
            val cfg = Fixtures.client()
            cache.putQuic(cfg, QuicSessionTicket(SessionCache.Entry(0L, emptyList(), emptyList())).also { it.remembered = byteArrayOf(7) })
            val t = cache.takeQuic(cfg)
            assertTrue(t != null && t.remembered!!.contentEquals(byteArrayOf(7)), "the ticket and what the transport remembered")
            assertEquals(null, cache.takeQuic(cfg), "single use")
            val rejecting = Fixtures.client(trust = TrustConfig.Custom { _, _, _ -> VerifyResult.Rejected(VerifyReason.Custom("no")) })
            val e = SessionCache.Entry(0L, listOf(Fixtures.testCa), emptyList())
            cache.putQuic(rejecting, QuicSessionTicket(e))
            assertEquals(null, cache.takeQuic(rejecting), "a chain the trust now rejects is not resumed")
            assertTrue(e.closed)
        }

    /**
     * `dropQuic` (a Ktor engine after `ServerConnectionIdChanged` on a resumed handshake) drops every QUIC ticket of one server
     * name, whatever its ALPN, trust or ECH, without asking the verifier: one that throws (or rejects) cannot stop it. Other
     * names' tickets and TCP sessions stay.
     */
    @Test fun negative_dropQuicDropsEveryTicketOfTheNameWithoutVerifying(): Unit =
        runBlocking {
            val cache = SessionCache()
            var verified = 0
            val throwing =
                TrustConfig.Custom { _, _, _ ->
                    verified++
                    throw IllegalStateException("verifier down")
                }
            val a1 = QuicSessionTicket(SessionCache.Entry(0L, listOf(Fixtures.testCa), emptyList()))
            val a2 = QuicSessionTicket(SessionCache.Entry(0L, listOf(Fixtures.testCa), emptyList()))
            val b = QuicSessionTicket(SessionCache.Entry(0L, emptyList(), emptyList()))
            cache.putQuic(Fixtures.client(trust = throwing, name = "a.test"), a1)
            cache.putQuic(Fixtures.client(trust = throwing, name = "a.test") { alpn = listOf("other") }, a2)
            cache.putQuic(Fixtures.client(name = "b.test"), b)
            val tcp = SessionCache.Entry(0L, emptyList(), emptyList())
            cache.put(SessionCache.key("a.test", "a.test", TrustConfig.Platform, null), tcp)
            assertEquals(2, cache.dropQuic("a.test"))
            assertEquals(0, verified, "no chain was checked")
            assertTrue(a1.entry.closed && a2.entry.closed, "their native sessions are freed")
            assertTrue(!b.entry.closed && !tcp.closed, "another name's ticket and the TCP session stay")
            assertEquals(2, cache.size())
            assertEquals(0, cache.dropQuic("a.test"))
        }

    private companion object {
        const val DAY = 24L * 3600
    }
}
