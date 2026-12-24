// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.ktor.client.dns

import io.kuicksilver.ktor.client.AgeClock
import io.kuicksilver.ktor.client.ExpiryClock
import io.kuicksilver.ktor.client.HttpsRecordSource
import io.kuicksilver.ktor.client.isSecure
import io.kuicksilver.ktor.client.lookup
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** The HTTPS record cache and lookups of the engine (bounds, TTLs, one lookup per name) and the DoH exchange's query. */
class HttpsRecordCacheTest {
    private fun rec(
        owner: String,
        ttl: Long,
    ) = SvcbRecord(1, ".", listOf("h3"), false, null, emptyList(), emptyList(), ttl, owner)

    @Test fun ttlKeptAndBounded() {
        var now = 0L
        val cache = HttpsRecordCache(ExpiryClock { now })
        cache.put("short.example", listOf(rec("short.example", 5)), null)
        cache.put("long.example", listOf(rec("long.example", 10_000_000)), null)
        cache.put("none.example", emptyList(), 120)
        cache.put("nosoa.example", emptyList(), null)
        assertNull(cache.get("nosoa.example")) // RFC 2308 section 5: no SOA, no negative caching
        now = 4_999
        assertEquals(1, cache.get("short.example")?.size) // never longer than the TTL (RFC 1035 section 3.2.1)
        now = 5_000
        assertNull(cache.get("short.example"))
        now = 119_999
        assertEquals(emptyList(), cache.get("none.example")) // the SOA's negative TTL
        now = 120_000
        assertNull(cache.get("none.example"))
        now = 86_399_999
        assertEquals(1, cache.get("long.example")?.size) // capped at a day
        now = 86_400_000
        assertNull(cache.get("long.example"))
        for (i in 0 until 1500) cache.put("o$i.example", listOf(rec("o$i.example", 300)), null)
        assertEquals(HttpsRecordCache.MAX_NAMES, cache.size)
        assertNull(cache.get("o0.example")) // the least recently used went first
        assertEquals(1, cache.get("o1499.example")?.size)
    }

    @Test fun negative_oversizedRrsetIsNotCached() { // a forged answer cannot fill the cache through one name
        val cache = HttpsRecordCache(ExpiryClock { 0L })
        cache.put("a.example", List(HttpsRecordCache.MAX_RECORDS) { rec("a.example", 300) }, null)
        assertEquals(HttpsRecordCache.MAX_RECORDS, cache.get("a.example")?.size)
        cache.put("a.example", List(HttpsRecordCache.MAX_RECORDS + 1) { rec("a.example", 300) }, null)
        assertNull(cache.get("a.example")) // not stored, and the older answer it replaces is gone
        cache.putAddresses("b.example", List(HttpsRecordCache.MAX_RECORDS + 1) { ByteArray(16) }, 300)
        assertNull(cache.addressesOf("b.example"))
    }

    @Test fun negative_cacheBytesAreBounded() {
        // records of long ALPN ids and many hints, under the per-name cap: the byte budget drops the least recently used
        val cache = HttpsRecordCache(ExpiryClock { 0L })
        val big =
            SvcbRecord(1, ".", List(16) { "x".repeat(255) }, false, null, List(32) { ByteArray(4) }, List(32) { ByteArray(16) }, 300, "o")
        for (i in 0 until 1000) cache.put("n$i.example", List(HttpsRecordCache.MAX_RECORDS) { big }, null)
        assertTrue(cache.bytesForTest <= HttpsRecordCache.MAX_BYTES, "${cache.bytesForTest} bytes")
        assertTrue(cache.size < 1000)
        assertNull(cache.get("n0.example"))
        assertEquals(HttpsRecordCache.MAX_RECORDS, cache.get("n999.example")?.size)
    }

    /**
     * An entry ends when its clock has seen its TTL pass, however the clock got there (a device asleep included: the boot
     * clock counts sleep). The clock is one, never stepped: before 0.3.0 final the cache took the larger of a monotonic and
     * the wall clock's elapsed times, so a wall clock stepped forward expired entries early (`ClientHttpsRecordTest` pins
     * that the engine's cache reads the boot clock).
     */
    @Test fun anEntryEndsWhenItsClockPassesTheTtl() {
        var now = 0L
        val cache = HttpsRecordCache(ExpiryClock { now })
        cache.put("a.example", listOf(rec("a.example", 60)), null)
        cache.putAddresses("a.example", listOf(ByteArray(4)), 60)
        now = 59_999
        assertEquals(1, cache.get("a.example")?.size)
        now = 60_000
        assertNull(cache.get("a.example"))
        assertNull(cache.addressesOf("a.example"))
    }

    /**
     * Where the boot clock stops in sleep (the JVM's `System.nanoTime`), the cache reads the wall clock too and an entry
     * ends once either clock has seen its TTL pass (RFC 1035 section 3.2.1: the TTL bounds how long a record is kept): a
     * desktop that slept an hour keeps no 60 s record. Elsewhere one clock, counting sleep, does it alone.
     */
    @Test fun negative_aSleepTheBootClockMissedStillEndsAnEntry() {
        var boot = 0L
        var wall = 1_000_000L
        val cache = HttpsRecordCache(ExpiryClock({ boot }, { wall }))
        cache.put("a.example", listOf(rec("a.example", 60)), null)
        boot = 1_000 // a second awake, then the host slept for an hour: the boot clock did not see it
        wall += 3_600_000
        assertNull(cache.get("a.example"))
        // the wall clock stepped back does not keep one longer: the boot clock still ends it
        val c2 = HttpsRecordCache(ExpiryClock({ boot }, { wall }))
        c2.put("b.example", listOf(rec("b.example", 60)), null)
        wall -= 86_400_000
        boot += 60_000
        assertNull(c2.get("b.example"))
        assertEquals(
            !io.kuicksilver.ktor.client.bootClockCountsSleep,
            ExpiryClock().readsWallForTest,
            "the engine's reads the wall clock where the boot clock misses sleep",
        )
    }

    /** A connection's age counts the time the host slept where the boot clock does not, never goes back, and does not drift. */
    @Test fun negative_aSleepTheBootClockMissedAgesAConnection() {
        var boot = 5_000L
        var wall = 1_000_000L
        val clock = AgeClock({ boot }, { wall })
        assertEquals(0, clock.millis())
        boot += 1_000
        wall += 1_000 + 3_600_000 // an hour asleep
        assertEquals(3_601_000, clock.millis())
        assertEquals(3_601_000, clock.millis(), "counted once")
        wall -= 86_400_000 // stepped back a day: not a negative age
        assertEquals(3_601_000, clock.millis())
        boot += 10
        wall += 10 + 60_000 // and the next sleep is still seen
        assertEquals(3_661_010, clock.millis())
        repeat(10_000) { i ->
            boot += 10
            wall += if (i % 2 == 0) 9 else 11 // read at slightly different moments
            clock.millis()
        }
        assertEquals(3_761_010, clock.millis(), "jitter adds nothing")
        // one clock that counts sleep needs no other
        val counting = AgeClock({ boot }, null)
        boot += 77
        assertEquals(77, counting.millis())
    }

    @Test fun oneLookupPerNameAndFailuresNotCached() =
        runTest {
            var calls = 0
            val gate = CompletableDeferred<Unit>()
            var fail = true
            val records =
                HttpsRecords({ name ->
                    calls++
                    gate.await()
                    if (fail) null else DnsAnswer(listOf(rec(name, 300)))
                }, backgroundScope, 10.seconds, ExpiryClock { testScheduler.currentTime })
            val a = async { records.records("a.example") }
            val b = async { records.records("a.example") }
            testScheduler.runCurrent()
            gate.complete(Unit)
            assertNull(a.await())
            assertNull(b.await())
            assertEquals(1, calls)
            fail = false
            assertEquals(1, records.records("a.example")?.size) // the failure was not stored
            assertEquals(1, records.records("a.example")?.size) // the answer was
            assertEquals(2, calls)
        }

    @Test fun negative_hangingLookupIsBoundedByTheQueryTimeout() =
        runTest {
            var calls = 0
            val records =
                HttpsRecords({
                    calls++
                    awaitCancellation()
                }, backgroundScope, 10.seconds, ExpiryClock { testScheduler.currentTime })
            assertNull(records.records("a.example")) // virtual time: ends at the query timeout
            assertEquals(10_000, testScheduler.currentTime)
            assertNull(records.records("a.example")) // nothing stuck in flight: asked again
            assertEquals(2, calls)
        }

    @Test fun exchangeSourceBuildsRfc8484Query() =
        runTest {
            var query = ByteArray(0)
            val lookup =
                HttpsRecordSource
                    .Exchange { q ->
                        query = q
                        SvcbTestEncoder.response(
                            "a.example",
                            listOf(SvcbTestEncoder.rr("a.example", 65, 300, SvcbTestEncoder.encode(rec("a.example", 300)))),
                        )
                    }.lookup(1.seconds)!!
            assertEquals(listOf("h3"), lookup("a.example")?.records?.single()?.alpn)
            // ID 0, RD, one question for a.example HTTPS IN (RFC 8484 section 4.1)
            assertContentEquals(hex("0000 0100 0001 0000 0000 0000 0161 076578616d706c65 00 0041 0001"), query)
        }

    /**
     * RFC 6761 section 6.3: a localhost name gets a negative answer for an HTTPS query, and no query is sent for it, by
     * any source; a name that only looks like one is still asked.
     */
    @Test fun negative_aLocalhostNameIsAnsweredWithNoRecordsAndNeverAsked() =
        runTest {
            val asked = ArrayList<String>()
            val exchange =
                HttpsRecordSource
                    .Exchange(secure = true) {
                        asked += "query"
                        SvcbTestEncoder.response("localhost.example", emptyList())
                    }.lookup(1.seconds)!!
            for (name in listOf("localhost", "LocalHost.", "app.localhost", "_8443._https.localhost")) {
                assertEquals(emptyList(), assertNotNull(exchange(name), name).records, name)
            }
            assertEquals(emptyList<String>(), asked, "no query for a localhost name")
            assertNotNull(exchange("localhost.example"))
            assertEquals(listOf("query"), asked, "an ordinary name is asked")
            // none where the platform cannot ask (Android before 10)
            val systems =
                listOfNotNull(
                    HttpsRecordSource.System.lookup(1.seconds),
                    HttpsRecordSource.ProtectedSystem { true }.lookup(1.seconds),
                )
            for (lookup in systems) {
                for (name in listOf("localhost", "app.localhost.")) {
                    assertEquals(emptyList(), assertNotNull(lookup(name), name).records, name)
                }
            }
        }

    @Test fun protectedSystemIsSecureWhenItsCheckSaysSo() { // RFC 9460 section 3.1, per request
        var strict = false
        val source = HttpsRecordSource.ProtectedSystem { strict }
        assertEquals(false, source.isSecure())
        strict = true
        assertEquals(true, source.isSecure())
        assertEquals(false, HttpsRecordSource.ProtectedSystem { throw IllegalStateException("no network") }.isSecure())
        // a cancellation of its own (a timeout inside it) is no cancellation of the request
        assertEquals(false, HttpsRecordSource.ProtectedSystem { throw kotlinx.coroutines.CancellationException("its own") }.isSecure())
        assertEquals(false, HttpsRecordSource.System.isSecure())
        assertEquals(true, HttpsRecordSource.Exchange(secure = true) { it }.isSecure())
    }

    /** A platform that cannot ask its resolver for HTTPS records has no lookup, which is not one that failed. */
    @Test fun negative_theSystemSourcesHaveNoLookupWhereThePlatformCannotAsk() {
        for (asks in listOf(true, false)) {
            assertEquals(asks, HttpsRecordSource.System.lookup(1.seconds, asks) != null, "$asks")
            assertEquals(asks, HttpsRecordSource.ProtectedSystem { true }.lookup(1.seconds, asks) != null, "$asks")
            assertNotNull(HttpsRecordSource.Exchange { it }.lookup(1.seconds, asks), "the application's own")
            assertEquals(null, HttpsRecordSource.Off.lookup(1.seconds, asks))
        }
    }

    @Test fun negative_exchangeThatFailsOrAnswersAnotherQuestionIsAFailedLookup() =
        runTest {
            assertNull(HttpsRecordSource.Exchange { throw IllegalStateException("DoH server down") }.lookup(1.seconds)!!("a.example"))
            assertNull(
                HttpsRecordSource
                    .Exchange { SvcbTestEncoder.response("b.example", emptyList()) }
                    .lookup(1.seconds)!!("a.example"),
            )
            assertNull(HttpsRecordSource.Off.lookup(1.seconds))
        }
}
