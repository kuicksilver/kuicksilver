// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalAtomicApi::class)

package io.kuicksilver.ktor.network

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.toList
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.seconds

/** [resolveTcp]: literals never reach the resolver; name lookups are bounded and shared (threat model 3.21). */
class ResolveTcpTest {
    @Test fun ipv4LiteralsAreStrict() {
        assertContentEquals(byteArrayOf(10, 0, -1, 1), parseIpv4Literal("10.0.255.1"))
        assertNull(parseIpv4Literal("999.1.1.1"))
        assertNull(parseIpv4Literal("1.2.3"))
        assertNull(parseIpv4Literal("1.2.3.4.5"))
        assertNull(parseIpv4Literal("1.2.3.0004"))
        assertNull(parseIpv4Literal("1.2.+3.4"))
        assertNull(parseIpv4Literal("010.0.0.1")) // octal to inet_aton: left to the platform
        assertNull(parseIpv4Literal("1.2.3.00"))
        assertContentEquals(byteArrayOf(0, 0, 0, 0), parseIpv4Literal("0.0.0.0"))
    }

    /** An invalid IPv6 literal fails at once instead of being handed to the system resolver as a name. */
    @Test fun negative_invalidIpv6LiteralIsNotLookedUp() =
        runBlocking<Unit> {
            // recorded, not thrown: a failed lookup is an IOException to the caller too, as the refusal of a literal is
            val asked = kotlinx.coroutines.channels.Channel<String>(kotlinx.coroutines.channels.Channel.UNLIMITED)
            blockingLookupForTest = { name, _ ->
                asked.trySend(name)
                emptyList()
            }
            try {
                for (literal in listOf("[::zz]", "g::1")) {
                    assertFailsWith<IOException>(literal) { resolveTcp(literal, 80) }
                    // the race of the engines' connect asks one family at a time
                    assertFailsWith<IOException>(literal) { SystemResolution(literal, 80).addresses(true) }
                    assertEquals(emptyList(), SystemResolution(literal, 80).addresses(false), literal)
                }
                asked.close()
                assertEquals(emptyList(), asked.toList(), "handed to the resolver as names")
            } finally {
                blockingLookupForTest = null
            }
        }

    /**
     * A resolver that stalls holds at most [MAX_CONCURRENT_LOOKUPS] threads however many requests wait for it, the other
     * threads of `Dispatchers.IO` (the socket loops') keep running, and one lookup per name and family is in flight: 40
     * callers of 20 stalled names make 40 lookups (AAAA and A), 8 of each family running.
     */
    @Test fun negative_stalledResolverHoldsBoundedThreads() =
        runBlocking<Unit> {
            val gate = CompletableDeferred<Unit>()
            val boundReached = CompletableDeferred<Unit>()
            val inside = AtomicInt(0)
            val maxInside = AtomicInt(0)
            val calls = AtomicInt(0)
            blockingLookupForTest = { _, ipv6 ->
                calls.addAndFetch(1)
                val now = inside.addAndFetch(1)
                while (true) {
                    val m = maxInside.load()
                    if (now <= m || maxInside.compareAndSet(m, now)) break
                }
                if (now == 2 * MAX_CONCURRENT_LOOKUPS) boundReached.complete(Unit)
                runBlocking { gate.await() } // a blocked system call: the thread is held until the gate opens
                inside.addAndFetch(-1)
                if (ipv6) emptyList() else listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), 0))
            }
            try {
                // undispatched: each caller has joined its name's lookup when async returns
                val callers =
                    (0 until 40).map { i ->
                        async(start = CoroutineStart.UNDISPATCHED) { resolveTcp("stalled-${i % 20}.test", 443) }
                    }
                assertEquals(40, lookupsInFlightForTest()) // a lookup per name and family
                withTimeout(10.seconds) { boundReached.await() }
                // the socket loops' dispatcher still has threads
                assertEquals(42, withTimeout(5.seconds) { withContext(Dispatchers.IO) { 42 } })
                assertEquals(2 * MAX_CONCURRENT_LOOKUPS, inside.load()) // 8 per family
                gate.complete(Unit)
                val results = withTimeout(10.seconds) { callers.awaitAll() }
                results.forEach { assertEquals(listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), 443)), it) }
                assertEquals(40, calls.load(), "one lookup per name and family")
                assertEquals(2 * MAX_CONCURRENT_LOOKUPS, maxInside.load())
                assertEquals(0, lookupsInFlightForTest())
            } finally {
                gate.complete(Unit)
                blockingLookupForTest = null
            }
        }

    /**
     * Each family has its own budget: on a network that drops AAAA queries, a storm of stalled IPv6 lookups does not hold
     * up the IPv4 lookup of another name.
     */
    @Test fun negative_stalledAaaaLookupsDoNotBlockALookupsOfOtherNames() =
        runBlocking<Unit> {
            val gate = CompletableDeferred<Unit>()
            blockingLookupForTest = { name, ipv6 ->
                if (ipv6) runBlocking { gate.await() }
                if (ipv6) emptyList() else listOf(TcpAddress(byteArrayOf(127, 0, 0, if (name == "other.test") 2 else 1), 0))
            }
            try {
                val stalled =
                    (0 until 20).map { i ->
                        async(start = CoroutineStart.UNDISPATCHED) { resolveFamily("stalled-$i.test", true) }
                    }
                val a = withTimeout(10.seconds) { resolveFamily("other.test", false) }
                assertEquals(listOf(TcpAddress(byteArrayOf(127, 0, 0, 2), 0)), a)
                gate.complete(Unit)
                withTimeout(10.seconds) { stalled.awaitAll() }
            } finally {
                gate.complete(Unit)
                blockingLookupForTest = null
            }
        }

    /**
     * Answers are kept for the platform's TTLs (the JDK's `networkaddress.cache.ttl` and its negative one), each kind for
     * its own: to the last millisecond, and asked for again after it.
     */
    @Test fun answersAreKeptForTheirTtl() =
        runBlocking<Unit> {
            var calls = 0
            var now = 5_000L
            blockingLookupForTest = { name, _ ->
                calls++
                if (name == "none.test") throw IOException("NXDOMAIN") else listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), 0))
            }
            try {
                cacheTtlForTest = LookupTtl(30, 10)
                lookupClocks = LookupClocks({ now }, { now })
                clearLookupCacheForTest()
                repeat(3) { resolveFamily("kept.test", false) }
                repeat(3) { assertFailsWith<IOException> { resolveFamily("none.test", false) } }
                assertEquals(2, calls)
                now += 9_999
                assertFailsWith<IOException> { resolveFamily("none.test", false) }
                assertEquals(2, calls, "the failure is kept for its 10 s")
                now += 1
                assertFailsWith<IOException> { resolveFamily("none.test", false) }
                assertEquals(3, calls, "the failure is not kept past its 10 s")
                now += 19_999
                resolveFamily("kept.test", false)
                assertEquals(3, calls, "the address is kept for its 30 s")
                now += 1
                resolveFamily("kept.test", false)
                assertEquals(4, calls, "the address is not kept past its 30 s")
                cacheTtlForTest = LookupTtl(0, 0)
                clearLookupCacheForTest()
                repeat(2) { resolveFamily("kept.test", false) }
                assertEquals(6, calls)
            } finally {
                lookupClocks = LookupClocks()
                cacheTtlForTest = null
                clearLookupCacheForTest()
                blockingLookupForTest = null
            }
        }

    /** A kept answer ages while the host sleeps: a clock that stops in sleep is not the only one it is held to. */
    @Test fun negative_anAnswerIsNotKeptThroughSleep() =
        runBlocking<Unit> {
            var calls = 0
            var boot = 5_000L
            var wall = 1_000_000L
            blockingLookupForTest = { _, _ -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), 0)).also { calls++ } }
            try {
                cacheTtlForTest = LookupTtl(30, 10)
                lookupClocks = LookupClocks({ boot }, { wall })
                clearLookupCacheForTest()
                resolveFamily("slept.test", false)
                boot += 29_999
                wall += 29_999
                resolveFamily("slept.test", false)
                assertEquals(1, calls, "kept for its lifetime")
                wall += 1 // the boot clock stood still
                resolveFamily("slept.test", false)
                assertEquals(2, calls)
                wall -= 3_600_000 // stepped back: the boot clock bounds it
                resolveFamily("slept.test", false)
                assertEquals(2, calls)
                boot += 30_000
                resolveFamily("slept.test", false)
                assertEquals(3, calls)
            } finally {
                lookupClocks = LookupClocks()
                cacheTtlForTest = null
                clearLookupCacheForTest()
                blockingLookupForTest = null
            }
        }

    /**
     * Lookups whose callers left while they waited for a thread never run, so the next name is not behind them; one that
     * another caller still waits for does, and so does one that has its thread.
     */
    @Test fun negative_aLookupNobodyWaitsForDoesNotRun() =
        runBlocking<Unit> {
            val gate = CompletableDeferred<Unit>()
            val full = CompletableDeferred<Unit>()
            val running = AtomicInt(0)
            val asked = kotlinx.coroutines.channels.Channel<String>(kotlinx.coroutines.channels.Channel.UNLIMITED)
            blockingLookupForTest = { name, _ ->
                asked.trySend(name)
                if (name.startsWith("holds")) {
                    if (running.addAndFetch(1) == MAX_CONCURRENT_LOOKUPS) full.complete(Unit)
                    runBlocking { gate.await() }
                }
                listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), 0))
            }
            try {
                fun ask(name: String) = async(start = CoroutineStart.UNDISPATCHED) { resolveFamily(name, false) }
                val holding = List(MAX_CONCURRENT_LOOKUPS) { ask("holds-$it.test") }
                withTimeout(10.seconds) { full.await() }
                val left = List(100) { ask("left-$it.test") } + ask("shared.test")
                val stays = ask("shared.test")
                left.forEach { it.cancel() }
                left.forEach { it.join() }
                holding[0].cancelAndJoin()
                assertEquals(MAX_CONCURRENT_LOOKUPS + 1, lookupsInFlightForTest(), "those running, and the one still waited for")
                val again = ask("left-0.test") // asked anew: not the one that was cancelled
                val rejoined = ask("holds-0.test") // it runs: joined
                val ok = ask("ok.test")
                gate.complete(Unit)
                withTimeout(10.seconds) { listOf(stays, again, rejoined, ok).awaitAll() + holding.drop(1).awaitAll() }
                assertEquals(0, lookupsInFlightForTest())
                asked.close()
                assertEquals(
                    List(MAX_CONCURRENT_LOOKUPS) { "holds-$it.test" } + listOf("left-0.test", "ok.test", "shared.test"),
                    asked.toList().sorted(),
                )
            } finally {
                gate.complete(Unit)
                blockingLookupForTest = null
            }
        }

    /** A network change lets go of the lookups in flight; one that still waits for a thread ends with its last caller all the same. */
    @Test fun negative_aLookupLetGoOfByAClearEndsWithItsLastCaller() =
        runBlocking<Unit> {
            val gate = CompletableDeferred<Unit>()
            val full = CompletableDeferred<Unit>()
            val running = AtomicInt(0)
            val calls = AtomicInt(0)
            blockingLookupForTest = { name, _ ->
                if (name.startsWith("holds")) {
                    if (running.addAndFetch(1) == MAX_CONCURRENT_LOOKUPS) full.complete(Unit)
                    runBlocking { gate.await() }
                } else {
                    calls.addAndFetch(1)
                }
                listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), 0))
            }
            try {
                fun ask(name: String) = async(start = CoroutineStart.UNDISPATCHED) { resolveFamily(name, false) }
                val holding = List(MAX_CONCURRENT_LOOKUPS) { ask("holds-$it.test") }
                withTimeout(10.seconds) { full.await() }
                val old = ask("moved.test")
                clearLookupCacheForTest()
                val new = ask("moved.test")
                old.cancelAndJoin()
                assertEquals(1, lookupsInFlightForTest(), "the new network's stays")
                gate.complete(Unit)
                withTimeout(10.seconds) { new.await() }
                withTimeout(10.seconds) { holding.awaitAll() }
                assertEquals(1, calls.load())
            } finally {
                gate.complete(Unit)
                clearLookupCacheForTest()
                blockingLookupForTest = null
            }
        }

    /**
     * A lookup started before [clearLookupCache] (a network change) and answering after it is neither joined by later
     * callers nor kept: they ask again, and the answer kept is the new network's.
     */
    @Test fun negative_aLookupFromBeforeAClearIsNotJoinedNorKept() =
        runBlocking<Unit> {
            val entered = CompletableDeferred<Unit>()
            val gate = CompletableDeferred<Unit>()
            val calls = AtomicInt(0)
            blockingLookupForTest = { _, _ ->
                if (calls.addAndFetch(1) == 1) {
                    entered.complete(Unit)
                    runBlocking { gate.await() }
                    listOf(TcpAddress(byteArrayOf(10, 0, 0, 1), 0))
                } else {
                    listOf(TcpAddress(byteArrayOf(10, 0, 0, 2), 0))
                }
            }
            try {
                cacheTtlForTest = LookupTtl(30, 10)
                clearLookupCacheForTest()
                val old = async(Dispatchers.IO) { resolveFamily("moved.test", false) }
                withTimeout(10.seconds) { entered.await() }
                clearLookupCacheForTest()
                val fresh = listOf(TcpAddress(byteArrayOf(10, 0, 0, 2), 0))
                assertEquals(fresh, withTimeout(10.seconds) { resolveFamily("moved.test", false) }, "not joined: asked again")
                gate.complete(Unit)
                assertEquals(listOf(TcpAddress(byteArrayOf(10, 0, 0, 1), 0)), withTimeout(10.seconds) { old.await() })
                assertEquals(fresh, resolveFamily("moved.test", false), "the old answer is not kept")
                assertEquals(2, calls.load())
            } finally {
                gate.complete(Unit)
                cacheTtlForTest = null
                clearLookupCacheForTest()
                blockingLookupForTest = null
            }
        }

    /**
     * RFC 6761 section 6.3: `localhost` and every name under it are answered here with the loopback address of the family
     * asked for, and never reach the system's resolver. Android's hosts file names `localhost` for 127.0.0.1 only, so its
     * AAAA query went to the network's DNS server, and a connection to `localhost` waited for that server.
     */
    @Test fun localhostNamesAreLoopbackWithoutALookup() =
        runBlocking<Unit> {
            blockingLookupForTest = { name, _ -> error("looked up: $name") }
            try {
                val v6 = listOf(TcpAddress(ByteArray(15) + 1, 0))
                val v4 = listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), 0))
                for (name in listOf("localhost", "LocalHost", "localhost.", "app.localhost", "a.b.LOCALHOST.")) {
                    assertEquals(if (platformOpensIpv6()) v6 else emptyList(), resolveFamily(name, true), name)
                    assertEquals(v4, resolveFamily(name, false), name)
                }
                val both = resolveTcp("localhost", 8080).toSet()
                assertEquals((if (platformOpensIpv6()) v6 + v4 else v4).map { it.withPort(8080) }.toSet(), both)
                // a race over the system's resolution gets them one family at a time, as any other answer
                assertEquals(v4.map { it.withPort(11) }, SystemResolution("localhost", 11).addresses(false))
            } finally {
                blockingLookupForTest = null
            }
        }

    /**
     * Only the `localhost` label at the end makes a localhost name: every other name is still the resolver's to answer, a
     * name with an empty label included (`..localhost`, `a..localhost`: no domain name, so none falls within `localhost.`
     * of RFC 6761 section 6.3; the system's resolver refuses it without a query).
     */
    @Test fun negative_namesThatOnlyLookLikeLocalhostAreLookedUp() =
        runBlocking<Unit> {
            val asked = ArrayList<String>()
            val marker = listOf(TcpAddress(byteArrayOf(192.toByte(), 0, 2, 7), 0))
            blockingLookupForTest = { name, _ ->
                asked += name // one lookup at a time: each is awaited before the next
                marker
            }
            try {
                val names =
                    listOf(
                        "localhost.example.com",
                        "notlocalhost",
                        "localhost.test",
                        "localhost.localdomain",
                        "ip6-localhost",
                        ".localhost",
                        "..localhost",
                        "a..localhost",
                        ".a.localhost",
                        "localhost..",
                        "local-host",
                        "localho\u017ft", // the long s: an "s" to a case-insensitive comparison of Unicode, another name to DNS
                    )
                for (name in names) assertEquals(marker, resolveFamily(name, false), name)
                assertEquals(names, asked)
            } finally {
                blockingLookupForTest = null
            }
        }
}
