// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    io.kuicksilver.annotations.ExperimentalKuicksilverApi::class,
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
    kotlinx.coroutines.ExperimentalCoroutinesApi::class,
)

package io.kuicksilver.ktor.client

import io.kuicksilver.ktor.network.DestinationSort
import io.kuicksilver.ktor.network.SourceInfo
import io.kuicksilver.ktor.network.TcpAddress
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** One request's name resolution: each name and family once, names and families independent of each other. */
class RequestDnsTest {
    private fun addr(last: Int) = TcpAddress(byteArrayOf(192.toByte(), 0, 2, last.toByte()), 0)

    private fun v6(last: Int) =
        TcpAddress(
            ByteArray(16).also {
                it[0] = 0x20
                it[1] = 0x01
                it[2] = 0x0d
                it[3] = 0xb8.toByte()
                it[15] = last.toByte()
            },
            0,
        )

    /** A dual-stack host: each destination is its own source (RFC 6724 then orders by precedence, IPv6 first). */
    private val dual: () -> DestinationSort = { DestinationSort(sourceFor = { it }, sourceInfo = { SourceInfo(it) }) }

    /** An IPv4-only host: an IPv6 destination has no source (RFC 6724 Rule 1). */
    private val v4Only: () -> DestinationSort =
        { DestinationSort(sourceFor = { if (it.isIpv6) null else it }, sourceInfo = { SourceInfo(it) }) }

    private fun dns(
        sort: () -> DestinationSort = dual,
        resolve: suspend (String, Boolean) -> List<TcpAddress>,
    ) = RequestDns(Nat64.offForTest(), sort, resolveFamily = resolve)

    private suspend fun RequestDns.texts(host: String) = lookup(host, 443).map { it.toString() }

    @Test fun namesResolveInParallel() =
        runTest {
            // a name that hangs does not hold up another (RFC 9460 section 5 relies on parallel queries)
            val slow = CompletableDeferred<Unit>()
            val dns =
                dns { name, v6 ->
                    if (v6) return@dns emptyList()
                    if (name == "slow.example") slow.await()
                    listOf(addr(if (name == "slow.example") 1 else 2))
                }
            val a = async { dns.lookup("slow.example", 443) }
            testScheduler.runCurrent()
            assertEquals(listOf("192.0.2.2:443"), dns.texts("fast.example")) // while slow.example is pending
            slow.complete(Unit)
            assertEquals(
                1,
                a
                    .await()
                    .single()
                    .bytes[3]
                    .toInt(),
            )
        }

    @Test fun familiesAreSeparateQueries() =
        runTest {
            // RFC 8305 section 3: AAAA and A asked separately; one that hangs does not hold up the other's answer
            val asked = mutableListOf<Boolean>()
            val aaaa = CompletableDeferred<Unit>()
            val dns =
                dns { _, v6 ->
                    asked += v6
                    if (v6) {
                        aaaa.await()
                        listOf(v6(1))
                    } else {
                        listOf(addr(1))
                    }
                }
            val r = dns.resolution("a.example", 443)
            assertEquals(listOf("192.0.2.1:443"), r.addresses(false).map { it.toString() })
            val six = async { r.addresses(true) }
            testScheduler.runCurrent()
            assertEquals(listOf(false, true), asked)
            aaaa.complete(Unit)
            assertEquals(listOf("[2001:db8::1]:443"), six.await().map { it.toString() })
        }

    @Test fun oneLookupPerNameAndFamilyAndCancelledCallerLeavesNoAnswer() =
        runTest {
            var calls = 0
            val gate = CompletableDeferred<Unit>()
            val dns =
                dns { _, v6 ->
                    if (v6) return@dns emptyList()
                    calls++
                    gate.await()
                    listOf(addr(1))
                }
            val first = async { dns.lookup("a.example", 443) }
            testScheduler.runCurrent()
            val second = async { dns.lookup("a.example", 443) }
            testScheduler.runCurrent()
            first.cancel() // the caller that runs the lookup goes; the waiting one looks the name up itself
            testScheduler.runCurrent()
            gate.complete(Unit)
            assertEquals(1, second.await().size)
            assertEquals(2, calls)
            assertEquals(1, dns.lookup("a.example", 80).size) // kept for the rest of the request
            assertEquals(2, calls)
        }

    @Test fun negative_cancelledLookUpUnderAContendedLockLeavesNoStuckEntry() =
        runTest {
            // the cancelled looker-up must give up its entry even when the lock is busy at that moment
            val gate = CompletableDeferred<Unit>()
            var calls = 0
            val dns =
                dns { _, v6 ->
                    if (v6) return@dns emptyList()
                    calls++
                    if (calls == 1) gate.await()
                    listOf(addr(1))
                }
            val first = async { dns.lookup("a.example", 443) }
            testScheduler.runCurrent()
            dns.lockForTest.lock() // busy when the cancelled caller cleans up
            first.cancel()
            testScheduler.runCurrent()
            dns.lockForTest.unlock()
            val again = kotlinx.coroutines.withTimeoutOrNull(10_000) { dns.lookup("a.example", 443) }
            assertEquals(1, again?.size, "the name was left with an answer that never comes")
        }

    @Test fun lookupSortsByRfc6724() =
        runTest {
            // RFC 8305 section 4: "the client MUST sort the addresses received up to this point using Destination Address
            // Selection": on a dual-stack host IPv6 first, on an IPv4-only one IPv4 first, whatever order the answers came in
            val answer: suspend (String, Boolean) -> List<TcpAddress> = { _, v6 -> if (v6) listOf(v6(1)) else listOf(addr(9)) }
            assertEquals(listOf("[2001:db8::1]:443", "192.0.2.9:443"), dns(dual, answer).texts("a.example"))
            assertEquals(listOf("192.0.2.9:443", "[2001:db8::1]:443"), dns(v4Only, answer).texts("a.example"))
        }

    @Test fun literalsAreNeverLookedUp() =
        runTest {
            val dns = dns { name, _ -> error("looked up: $name") }
            assertEquals(listOf("192.0.2.7:443"), dns.texts("192.0.2.7"))
            assertEquals(listOf("[2001:db8::7]:443"), dns.texts("[2001:db8::7]"))
            val r = dns.resolution("[2001:db8::7]", 8443)
            assertEquals(listOf("[2001:db8::7]:8443"), r.addresses(true).map { it.toString() })
            assertEquals(emptyList(), r.addresses(false))
        }

    /**
     * RFC 8305 section 3: the other family's answer that arrives as the Resolution Delay ends (virtual time: its lookup ends
     * at the same instant, ordered before the delay's timer) is used. A receive bounded by withTimeoutOrNull had the answer
     * handed to it and was then cancelled by the timer: the answer was taken off the channel and dropped.
     */
    @Test fun negative_anAnswerAtTheEndOfTheResolutionDelayIsUsed() =
        runTest {
            val dns =
                dns { _, v6 ->
                    if (v6) {
                        kotlinx.coroutines.delay(io.kuicksilver.ktor.network.RESOLUTION_DELAY)
                        listOf(v6(1))
                    } else {
                        listOf(addr(1))
                    }
                }
            assertEquals(
                setOf("[2001:db8::1]:443", "192.0.2.1:443"),
                dns.answered("a.example", 443).map { it.toString() }.toSet(),
            )
        }

    // ---- addresses an HTTPS answer carried (RFC 9460 section 5): one family alone is used, the other still looked up

    private fun tcp(text: String) = TcpAddress(IpAddress.parse(text).bytes, 0)

    /**
     * No resolver's answer is a destination when no packet may go there (RFC 1122 section 3.2.1.3, RFC 4291 section 2.5.2,
     * RFC 9293 section 3.9.1 MUST-46): unspecified, multicast and limited broadcast addresses, IPv4-mapped too, are dropped
     * from the system's answers as from an application's, for the race (TCP and QUIC alike), the SOCKS5 targets and
     * WebSocket keys, and from the addresses an HTTPS answer carried.
     */
    @Test fun negative_unusableAnswersAreNeverDestinations() =
        runTest {
            val dns =
                dns { _, v6 ->
                    if (v6) {
                        listOf(tcp("::"), tcp("ff02::1"), tcp("::ffff:224.0.0.1"), tcp("::ffff:0.0.0.0"), v6(1))
                    } else {
                        listOf(tcp("0.0.0.0"), tcp("224.0.0.1"), tcp("255.255.255.255"), tcp("0.1.2.3"), addr(1))
                    }
                }
            assertEquals(listOf("[2001:db8::1]:443", "192.0.2.1:443"), dns.texts("a.example"))
            val r = dns.resolution("a.example", 443)
            assertEquals(listOf("[2001:db8::1]:443"), r.addresses(true).map { it.toString() })
            assertEquals(listOf("192.0.2.1:443"), r.addresses(false).map { it.toString() })
            assertEquals(listOf("[2001:db8::1]:443", "192.0.2.1:443"), dns.answered("a.example", 443).map { it.toString() })
            val seeded = dns { _, _ -> emptyList() }
            seeded.seed("b.example", listOf(tcp("0.0.0.0").bytes, tcp("ff02::1").bytes, addr(2).bytes))
            assertEquals(listOf("192.0.2.2:443"), seeded.texts("b.example"))
        }

    /**
     * An address literal in a URL that no connection may go to (RFC 1122 section 3.2.1.3, RFC 4291 section 2.5.2, RFC 9293
     * section 3.9.1 MUST-46) fails with an IOException that says so, for the race (TCP and QUIC), the SOCKS5 targets and
     * WebSocket keys, before any packet: `0.0.0.0` reaches the host's own listeners, `ff02::1` and `224.0.0.251` are groups.
     */
    @Test fun negative_anUnusableLiteralIsNoDestination() =
        runTest {
            val dns = dns { _, _ -> error("a literal is never looked up") }
            for (bad in listOf("0.0.0.0", "[::]", "[ff02::1]", "224.0.0.251", "255.255.255.255", "[::ffff:0.0.0.0]")) {
                for (call in listOf<suspend () -> Unit>(
                    { dns.resolution(bad, 443) },
                    { dns.lookup(bad, 443) },
                    { dns.answered(bad, 443) },
                )) {
                    val e = kotlin.test.assertFailsWith<kotlinx.io.IOException>(bad) { call() }
                    assertTrue("no connection may go to" in e.message.orEmpty(), "$bad: $e")
                }
            }
            assertEquals(listOf("127.0.0.1:443"), dns.texts("127.0.0.1"))
            // no false positives: loopback, private and scoped link-local literals are destinations
            for (good in listOf("[::1]", "10.0.0.1", "[fe80::1%1]")) {
                dns.resolution(good, 443)
                kotlin.test.assertTrue(dns.lookup(good, 443).isNotEmpty(), good)
                kotlin.test.assertTrue(dns.answered(good, 443).isNotEmpty(), good)
            }
        }

    /**
     * The engine reads a numeric host once, whatever the resolver (ADR-0020): `127.1` is 127.0.0.1 without a lookup, and
     * one that resolvers read differently (`010.0.0.1`: octal 8.0.0.1 to getaddrinfo) fails without one.
     */
    @Test fun negative_numericHostsAreTheEnginesForEveryResolver() =
        runTest {
            val asked = ArrayList<String>()
            val dns =
                dns { name, _ ->
                    asked += name
                    emptyList()
                }
            assertEquals(listOf("127.0.0.1:443"), dns.texts("127.1"))
            assertEquals(listOf("127.0.0.1:443"), dns.resolution("127.1", 443).addresses(false).map { it.toString() })
            for (bad in listOf("010.0.0.1", "0x7f.1", "0")) {
                kotlin.test.assertFailsWith<kotlinx.io.IOException>(bad) { dns.lookup(bad, 443) }
            }
            assertEquals(emptyList(), asked)
        }

    @Test fun seededIpv4IsUsedAndIpv6StillLookedUp() =
        runTest {
            // section 5: the A records of the answer are the A answer, no query for them; the AAAA query still runs
            val asked = mutableListOf<Boolean>()
            val dns =
                dns { _, v6 ->
                    asked += v6
                    if (v6) listOf(v6(1)) else listOf(addr(9))
                }
            dns.seed("a.example", listOf(addr(1).bytes))
            assertEquals(listOf("[2001:db8::1]:443", "192.0.2.1:443"), dns.texts("a.example"))
            assertEquals(listOf(true), asked)
        }

    @Test fun negative_seededIpv6OnAnIpv4OnlyHostPutsIpv4First() =
        runTest {
            // an IPv4-only host: the AAAA of the answer has no source (RFC 6724 Rule 1) and goes last
            val dns = dns(v4Only) { _, v6 -> if (v6) emptyList() else listOf(addr(9)) }
            dns.seed("a.example", listOf(v6(7).bytes))
            assertEquals(listOf("192.0.2.9:443", "[2001:db8::7]:443"), dns.texts("a.example"))
        }

    /**
     * An IPv4-mapped address among the AAAA records an HTTPS answer carried is an IPv4 address in disguise and dropped, as
     * from a lookup's answer, and an address that comes twice is tried once.
     */
    @Test fun negative_seededIpv4MappedAddressesAndDuplicatesAreDropped() =
        runTest {
            val asked = mutableListOf<Boolean>()
            val dns =
                dns { _, v6 ->
                    asked += v6
                    if (v6) listOf(v6(9)) else error("A was seeded")
                }
            dns.seed("a.example", listOf(tcp("::ffff:192.0.2.1").bytes, addr(1).bytes, addr(2).bytes, addr(1).bytes))
            assertEquals(listOf("[2001:db8::9]:443", "192.0.2.1:443", "192.0.2.2:443"), dns.texts("a.example"))
            assertEquals(2, dns.resolution("a.example", 443).addresses(false).size, "the race's list")
            assertEquals(listOf(true), asked, "mapped addresses are no AAAA answer: the name is still asked")
            dns.seed("b.example", listOf(v6(1).bytes, tcp("::ffff:192.0.2.7").bytes, v6(1).bytes, addr(1).bytes))
            assertEquals(listOf("[2001:db8::1]:443", "192.0.2.1:443"), dns.texts("b.example"))
        }

    @Test fun negative_seededIpv4DoesNotWaitForAStalledIpv6LookupInARace() =
        runTest {
            // the race takes the seeded A at once and the stalled AAAA lookup never holds it past the resolution delay
            val never = CompletableDeferred<Unit>()
            val dns =
                dns { _, v6 ->
                    if (v6) never.await()
                    error("A was seeded")
                }
            dns.seed("a.example", listOf(addr(1).bytes))
            val r = dns.resolution("a.example", 443)
            val won =
                io.kuicksilver.ktor.network.raceAddresses(
                    "a.example",
                    r,
                    kotlin.time.Duration.parse("250ms"),
                    dns.order(),
                    connect = { it },
                    close = {},
                )
            assertEquals("192.0.2.1:443", won.toString())
            assertEquals(50L, testScheduler.currentTime) // the Resolution Delay of RFC 8305 section 3
        }

    @Test fun seededIpv6AloneIsUsedOnADns64Network() =
        runTest {
            // DNS64 (RFC 9460 section 4.2.1: the resolver "MAY omit the A records"): the AAAA records the answer carried
            // are used; the lookup of the other family fails, which changes nothing
            var asked = 0
            val dns =
                dns { _, _ ->
                    asked++
                    throw kotlinx.io.IOException("no A records")
                }
            dns.seed("a.example", listOf(v6(7).bytes))
            assertEquals(listOf("[2001:db8::7]:443"), dns.texts("a.example"))
            assertEquals(1, asked)
        }

    /** A lookup that is still out ends with the addresses an HTTPS answer carried, for every caller waiting for it. */
    @Test fun negative_carriedAddressesAreNotHeldUpByAPendingLookup() =
        runTest {
            val ended = CompletableDeferred<Unit>()
            val dns =
                dns { _, v6 ->
                    if (v6) return@dns emptyList()
                    try {
                        kotlinx.coroutines.awaitCancellation()
                    } finally {
                        ended.complete(Unit)
                    }
                }
            val first = async { dns.texts("a.example") }
            val second = async { dns.texts("a.example") }
            testScheduler.runCurrent()
            dns.seed("a.example", listOf(addr(1).bytes))
            testScheduler.runCurrent()
            assertEquals(listOf("192.0.2.1:443"), first.getCompleted())
            assertEquals(listOf("192.0.2.1:443"), second.getCompleted())
            assertTrue(ended.isCompleted, "the lookup nobody needs any more is cancelled")
            assertEquals(listOf("192.0.2.1:443"), dns.texts("a.example"))
        }

    /** A lookup that failed is no answer: the carried addresses take its place; one that succeeded stays. */
    @Test fun negative_carriedAddressesReplaceAFailedLookup() =
        runTest {
            var calls = 0
            val dns =
                dns { name, v6 ->
                    calls++
                    if (v6) return@dns emptyList()
                    if (name == "failed.example") throw kotlinx.io.IOException("SERVFAIL")
                    listOf(addr(9))
                }
            kotlin.test.assertFailsWith<kotlinx.io.IOException> { dns.lookup("failed.example", 443) }
            dns.lookup("known.example", 443)
            for (host in listOf("failed.example", "known.example")) dns.seed(host, listOf(addr(1).bytes))
            assertEquals(listOf("192.0.2.1:443"), dns.texts("failed.example"))
            assertEquals(listOf("192.0.2.9:443"), dns.texts("known.example"))
            assertEquals(4, calls)
        }

    /** The caller whose lookup the carried addresses ended may go at the same moment: they stay. */
    @Test fun negative_aCancelledLookerUpDoesNotTakeTheCarriedAddressesAway() =
        runTest {
            var calls = 0
            val dns =
                dns { _, v6 ->
                    if (v6) return@dns emptyList()
                    calls++
                    kotlinx.coroutines.awaitCancellation()
                }
            val first = async { dns.texts("a.example") }
            testScheduler.runCurrent()
            dns.seed("a.example", listOf(addr(1).bytes))
            first.cancel() // before it saw them
            testScheduler.runCurrent()
            assertEquals(listOf("192.0.2.1:443"), dns.texts("a.example"))
            assertEquals(1, calls)
        }

    /** A resolver's own cancellation is a failed lookup: nobody waits for an answer that does not come. */
    @Test fun negative_aResolversOwnCancellationEndsTheLookup() =
        runTest {
            val dns = dns { _, v6 -> if (v6) emptyList() else throw kotlinx.coroutines.CancellationException("the resolver's scope") }
            val r = runCatching { kotlinx.coroutines.withTimeoutOrNull(10_000) { dns.lookup("a.example", 443) } }
            assertTrue(r.isFailure, "it failed at once")
            assertEquals(0L, testScheduler.currentTime)
        }

    /**
     * The same with the other family still out: it goes on, its address serves the prefetch and both lookups, and a family
     * without one ends the wait at once. The failure is an IOException, not a cancellation of the caller's.
     */
    @Test fun negative_aResolversOwnCancellationLeavesTheOtherFamilyToAnswer() =
        runTest {
            for (cancelled in listOf(true, false)) {
                for (answers in listOf(true, false)) {
                    val gate = CompletableDeferred<Unit>()
                    val address = if (cancelled) addr(1) else v6(1)
                    val dns =
                        dns { _, v6 ->
                            if (v6 == cancelled) throw kotlinx.coroutines.CancellationException("the resolver's scope")
                            gate.await()
                            listOfNotNull(address.takeIf { answers })
                        }
                    var known = false
                    val prefetch = async { runCatching { dns.prefetch("a.example") { known = true } } }
                    val lookup = async { runCatching { dns.lookup("a.example", 443) } }
                    val answered = async { runCatching { dns.answered("a.example", 443) } }
                    testScheduler.runCurrent()
                    val case = "cancelled=$cancelled answers=$answers"
                    assertTrue(prefetch.isActive && lookup.isActive && answered.isActive, "$case: each waits for the other family")
                    assertEquals(false, known, case)
                    val from = testScheduler.currentTime
                    gate.complete(Unit)
                    prefetch.await().getOrThrow()
                    assertTrue(known, case)
                    for (r in listOf(lookup.await(), answered.await())) {
                        if (answers) {
                            assertEquals(listOf(address.withPort(443)), r.getOrThrow(), case)
                        } else {
                            val e = kotlin.test.assertIs<kotlinx.io.IOException>(r.exceptionOrNull(), case)
                            assertTrue(
                                generateSequence<Throwable>(e) { it.cause }.any { "the resolver's scope" in it.message.orEmpty() },
                                "$e",
                            )
                        }
                    }
                    assertTrue(testScheduler.currentTime - from <= 50, "$case: waited past the last answer")
                }
            }
        }

    /** RFC 8305 section 3: the addresses are known with one family's, 50 ms after them at the latest; the other lookup goes on. */
    @Test fun negative_aStalledFamilyDoesNotHoldUpTheAddresses() =
        runTest {
            for (stalled in listOf(true, false)) {
                val gate = CompletableDeferred<Unit>()
                val dns =
                    dns { _, v6 ->
                        if (v6 == stalled) gate.await()
                        listOf(if (v6) v6(1) else addr(1))
                    }
                val from = testScheduler.currentTime
                val known = CompletableDeferred<Long>()
                val all = async { dns.prefetch("a.example") { known.complete(testScheduler.currentTime) } }
                assertEquals(from + 50, known.await())
                assertTrue(all.isActive, "the other lookup goes on")
                gate.complete(Unit)
                all.await()
                assertEquals(2, dns.lookup("a.example", 443).size)
            }
        }

    /** Without an address the other family decides, however long it takes; both without one is an end too. */
    @Test fun theAddressesAreNotKnownWhileTheOneAnswerHasNone() =
        runTest {
            for (answer in listOf(listOf(addr(1)), emptyList())) {
                val gate = CompletableDeferred<Unit>()
                val dns =
                    dns { _, v6 ->
                        if (v6) throw kotlinx.io.IOException("SERVFAIL")
                        gate.await()
                        answer
                    }
                var known = false
                val all = async { dns.prefetch("a.example") { known = true } }
                testScheduler.advanceTimeBy(700)
                testScheduler.runCurrent()
                assertEquals(false, known, "known without an address")
                gate.complete(Unit)
                all.await()
                assertTrue(known)
            }
            var literal = false
            dns { _, _ -> error("a literal is not looked up") }.prefetch("192.0.2.7") { literal = true }
            assertTrue(literal)
        }

    @Test fun seededBothFamiliesNeedNoLookupAndAreSorted() =
        runTest {
            val dns = dns(v4Only) { _, _ -> error("not looked up") }
            dns.seed("a.example", listOf(v6(1).bytes, addr(1).bytes, v6(2).bytes, addr(2).bytes))
            assertEquals(listOf("192.0.2.1:443", "192.0.2.2:443", "[2001:db8::1]:443", "[2001:db8::2]:443"), dns.texts("a.example"))
            val other = dns(dual) { _, _ -> error("not looked up") }
            other.seed("a.example", listOf(addr(1).bytes, v6(1).bytes))
            assertEquals(listOf("[2001:db8::1]:443", "192.0.2.1:443"), other.texts("a.example"))
        }

    // ---- NAT64 (RFC 8305 section 7)

    private val wkpAnswer = AddressRecords(listOf(TcpAddressText.v6("64:ff9b::c000:aa") to 600L))

    /** An IPv6-only host with a NAT64 whose only IPv4 route is to 10.0.0.0/8 (a VPN). */
    private fun kotlinx.coroutines.test.TestScope.nat64() =
        Nat64(
            ExpiryClock { 0L },
            sourceFor = { d ->
                if (d.isIpv6) {
                    v6(9)
                } else if (d.bytes[0].toInt() == 10) {
                    TcpAddress(byteArrayOf(10, 0, 0, 2), 0)
                } else {
                    null
                }
            },
            query = { wkpAnswer },
            platformSynthesize = { null },
            platformPrefixes = { null },
            scope = backgroundScope,
        )

    private val global = TcpAddress(byteArrayOf(93, 184.toByte(), 216.toByte(), 34), 0)

    @Test fun nat64SynthesizesIpv4LiteralsAndAnswers() =
        runTest {
            val dns = RequestDns(nat64(), dual) { _, v6 -> if (v6) emptyList() else listOf(global) }
            // section 7.1: an IPv4 literal becomes the IPv6 answer
            val lit = dns.resolution("93.184.216.34", 443)
            assertTrue(lit.ipv6Only)
            assertEquals(listOf("[64:ff9b::5db8:d822]:443"), lit.addresses(true).map { it.toString() })
            assertEquals(emptyList(), lit.addresses(false))
            // an A answer of a name comes back synthesized
            val name = dns.resolution("a.example", 443)
            assertEquals(listOf("[64:ff9b::5db8:d822]:443"), name.addresses(false).map { it.toString() })
        }

    /**
     * An application resolver's IPv4 answer is synthesized on an IPv6-only network as the system's is (RFC 8305 section 7):
     * the engine's resolution with `dns` set uses the engine's NAT64 state.
     */
    @Test fun anApplicationResolversAnswersAreSynthesizedOnAnIpv6OnlyNetwork() =
        runTest {
            val config = KuicksilverEngineConfig()
            config.network.dns = Dns { listOf(IpAddress.parse("93.184.216.34")) }
            config.nat64ForTest = nat64()
            val r = config.newRequestDns().resolution("a.example", 443)
            assertTrue(r.ipv6Only)
            assertEquals(listOf("[64:ff9b::5db8:d822]:443"), r.addresses(false).map { it.toString() })
        }

    /** The HTTP/3 pool compares a connection's address with these: the A answer and, on an IPv6-only network, its synthesis. */
    @Test fun answeredDestinationsAddTheNat64Synthesis() =
        runTest {
            val dns = RequestDns(nat64(), dual) { _, v6 -> if (v6) emptyList() else listOf(global) }
            assertEquals(
                listOf("93.184.216.34:443", "[64:ff9b::5db8:d822]:443"),
                dns.answeredDestinations("a.example", 443).map { it.toString() },
            )
        }

    @Test fun negative_loopbackLiteralOnAnIpv6OnlyNetworkStaysIpv4() =
        runTest {
            val dns = RequestDns(nat64(), dual) { _, _ -> error("not looked up") }
            val lit = dns.resolution("127.0.0.1", 8080)
            assertEquals(emptyList(), lit.addresses(true))
            assertEquals(listOf("127.0.0.1:8080"), lit.addresses(false).map { it.toString() })
        }

    @Test fun negative_aRoutedPrivateIpv4AnswerStaysIpv4() =
        runTest {
            val dns = RequestDns(nat64(), dual) { _, v6 -> if (v6) emptyList() else listOf(TcpAddress(byteArrayOf(10, 1, 2, 3), 0)) }
            assertEquals(listOf("10.1.2.3:443"), dns.resolution("intranet.example", 443).addresses(false).map { it.toString() })
        }

    @Test fun negative_aNameWithAaaaNeverWaitsForTheNat64Prefix() =
        runTest {
            // H2: the discovery runs only when an address needs synthesis
            var asked = 0
            val n =
                Nat64(
                    ExpiryClock { 0L },
                    sourceFor = { d -> if (d.isIpv6) v6(9) else null },
                    query = {
                        asked++
                        kotlinx.coroutines.awaitCancellation()
                    },
                    platformSynthesize = { null },
                    platformPrefixes = { null },
                    scope = backgroundScope,
                )
            val dns = RequestDns(n, dual) { _, v6 -> if (v6) listOf(v6(1)) else error("not asked") }
            assertEquals(listOf("[2001:db8::1]:443"), dns.resolution("a.example", 443).addresses(true).map { it.toString() })
            assertEquals(0, asked)
        }

    @Test fun negative_noSynthesisOnADualStackNetwork() =
        runTest {
            val n =
                Nat64(
                    ExpiryClock { 0L },
                    sourceFor = { d -> if (d.isIpv6) v6(9) else addr(100) },
                    query = { error("not asked") },
                    platformSynthesize = { error("not asked") },
                    platformPrefixes = { error("not asked") },
                )
            val dns = RequestDns(n, dual) { _, _ -> error("not looked up") }
            val lit = dns.resolution("93.184.216.34", 443)
            assertEquals(false, lit.ipv6Only)
            assertEquals(listOf("93.184.216.34:443"), lit.addresses(false).map { it.toString() })
        }
}
