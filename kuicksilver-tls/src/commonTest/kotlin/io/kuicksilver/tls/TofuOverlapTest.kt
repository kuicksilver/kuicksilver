// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * `TrustConfig.Tofu`, "the first key seen for a name is stored and later connections must present it", when several
 * connections make their first contact at once: the first to complete stores its key, and the others must have the same one.
 */
class TofuOverlapTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** A store that counts its writes; [beforePut] runs inside each, before the key is there. */
    private class Store(
        val beforePut: suspend (SpkiSha256) -> Unit = {},
    ) : TofuStore {
        val m = HashMap<String, SpkiSha256>()
        var puts = 0

        override suspend fun get(name: String) = m[name]

        override suspend fun put(
            name: String,
            pin: SpkiSha256,
        ) {
            puts++
            beforePut(pin)
            m[name] = pin
        }
    }

    private val one = Certificate(TestCerts.server)
    private val two = Certificate(TestCerts.serverOtherKey)

    /** A connection to `server.test` whose peer presented [leaf], verified and not committed yet. */
    private suspend fun contact(
        store: TofuStore,
        leaf: Certificate,
    ): Verification {
        val v = Verification(TcpFixtures.client { trust = TrustConfig.Tofu(store) })
        assertIs<VerifyResult.Accepted>(v.verify(listOf(leaf), HostName.normalize("server.test")))
        return v
    }

    private fun assertMismatch(e: TlsException.Verify) {
        val r = assertIs<VerifyReason.PinMismatch>(e.reason)
        assertEquals(listOf(two.spkiSha256), r.chainPins)
        assertEquals("server.test", r.host)
        assertEquals(listOf(two.spkiSha256), e.chain.map { it.spkiSha256 })
    }

    @Test fun negative_theSecondOfTwoFirstContactsMustHaveTheFirstsKey(): Unit =
        runBlocking {
            val store = Store()
            val a = contact(store, one)
            val b = contact(store, two)
            a.commitTrust()
            assertMismatch(assertFailsWith<TlsException.Verify> { b.commitTrust() })
            assertEquals(one.spkiSha256, store.m["server.test"], "the first key stays")
            assertEquals(1, store.puts)
            // the answer stays the same, also when the store has another key, or none, by then: this connection was refused
            for (later in listOf(one.spkiSha256, two.spkiSha256, null)) {
                if (later == null) store.m.clear() else store.m["server.test"] = later
                assertTrue(b.trustPending)
                assertMismatch(assertFailsWith<TlsException.Verify> { b.commitTrust() })
                assertEquals(later, store.m["server.test"])
            }
            assertEquals(1, store.puts)
        }

    /** A commit that failed stored nothing, so it does not count as one: the next call asks the store again. */
    @Test fun negative_aFailedCommitIsRepeatedNotSkipped(): Unit =
        runBlocking {
            var failures = 2
            val store = Store { if (failures-- > 0) throw IllegalStateException("disk full") }
            val v = contact(store, one)
            repeat(2) {
                assertFailsWith<TlsException.Protocol> { v.commitTrust() }
                assertTrue(v.trustPending)
                assertTrue(store.m.isEmpty())
            }
            v.commitTrust()
            assertFalse(v.trustPending)
            assertEquals(one.spkiSha256, store.m["server.test"])
            v.commitTrust() // nothing is left to remember
            assertEquals(3, store.puts)
        }

    /** The caller's own time limit ended the commit: the key is not stored, and the next call stores it. */
    @Test fun negative_aCancelledCommitIsRepeatedNotSkipped(): Unit =
        runBlocking {
            val writing = CompletableDeferred<Unit>()
            var hang = true
            val store =
                Store {
                    if (hang) {
                        writing.complete(Unit)
                        CompletableDeferred<Unit>().await()
                    }
                }
            val v = contact(store, one)
            val first = launch { v.commitTrust() }
            withTimeout(10.seconds) { writing.await() }
            assertTrue(v.trustPending, "being stored is not stored")
            withTimeout(10.seconds) { first.cancelAndJoin() }
            assertTrue(v.trustPending)
            hang = false
            v.commitTrust()
            assertFalse(v.trustPending)
            assertEquals(one.spkiSha256, store.m["server.test"])
        }

    /** Two commits of one connection at once: neither returns before the key is stored, and a mismatch is one for both. */
    @Test fun negative_twoCommitsAtOnceBothWaitForTheStore(): Unit =
        runBlocking {
            for (other in listOf(false, true)) {
                val writing = CompletableDeferred<Unit>()
                val gate = CompletableDeferred<Unit>()
                lateinit var store: Store
                store =
                    Store {
                        writing.complete(Unit)
                        gate.await()
                        if (other) {
                            store.m["server.test"] = one.spkiSha256
                            throw IllegalStateException("has another pin")
                        }
                    }
                val v = contact(store, two)
                val first = async { runCatching { v.commitTrust() } }
                withTimeout(10.seconds) { writing.await() }
                val second = async(start = CoroutineStart.UNDISPATCHED) { runCatching { v.commitTrust() } }
                assertFalse(second.isCompleted, "the key is not stored yet")
                gate.complete(Unit)
                val results = withTimeout(10.seconds) { listOf(first.await(), second.await()) }
                for (r in results) {
                    if (other) assertMismatch(assertIs<TlsException.Verify>(r.exceptionOrNull())) else r.getOrThrow()
                }
                assertEquals(other, v.trustPending)
                assertEquals(1, store.puts)
            }
        }

    @Test fun twoFirstContactsWithOneKeyBothPass(): Unit =
        runBlocking {
            val store = Store()
            val a = contact(store, one)
            val b = contact(store, one)
            a.commitTrust()
            b.commitTrust()
            assertEquals(one.spkiSha256, store.m["server.test"])
            assertEquals(1, store.puts, "a key that is there is not written again")
        }

    /** The look and the write are one step for a name: a second connection waits for a write under way. */
    @Test fun negative_aFirstContactWaitsForTheOneBeingStored(): Unit =
        runBlocking {
            val writing = CompletableDeferred<Unit>()
            val gate = CompletableDeferred<Unit>()
            val store =
                Store {
                    writing.complete(Unit)
                    gate.await()
                }
            val a = contact(store, one)
            // another configuration over the same store: the store is what they share
            val b = contact(store, two)
            val first = launch { a.commitTrust() }
            withTimeout(10.seconds) { writing.await() }
            val second = async(start = CoroutineStart.UNDISPATCHED) { runCatching { b.commitTrust() } }
            assertFalse(second.isCompleted, "it waits for the write under way")
            assertEquals(1, store.puts)
            gate.complete(Unit)
            withTimeout(10.seconds) { first.join() }
            assertMismatch(assertIs<TlsException.Verify>(withTimeout(10.seconds) { second.await() }.exceptionOrNull()))
            assertEquals(one.spkiSha256, store.m["server.test"])
        }

    /** A connection that goes away while it writes or waits leaves the turn to the next. */
    @Test fun aCancelledFirstContactHoldsNobodyUp(): Unit =
        runBlocking {
            val writing = CompletableDeferred<Unit>()
            val store =
                Store {
                    if (it == one.spkiSha256) {
                        writing.complete(Unit)
                        CompletableDeferred<Unit>().await()
                    }
                }
            val a = contact(store, one)
            val b = contact(store, one)
            val c = contact(store, two)
            val writer = launch { a.commitTrust() }
            withTimeout(10.seconds) { writing.await() }
            var seen: Throwable? = null
            val waiter =
                launch(start = CoroutineStart.UNDISPATCHED) {
                    try {
                        b.commitTrust()
                    } catch (t: Throwable) {
                        seen = t
                        throw t
                    }
                }
            val third = async(start = CoroutineStart.UNDISPATCHED) { c.commitTrust() }
            withTimeout(10.seconds) { waiter.cancelAndJoin() }
            assertIs<CancellationException>(seen)
            assertFalse(third.isCompleted)
            withTimeout(10.seconds) { writer.cancelAndJoin() }
            withTimeout(10.seconds) { third.await() }
            assertEquals(two.spkiSha256, store.m["server.test"], "the first contact that completed")
            assertEquals(0, TofuTurns.underWay())
        }

    /** Only the same name in the same store waits. */
    @Test fun anotherStoreIsNotHeldUp(): Unit =
        runBlocking {
            val writing = CompletableDeferred<Unit>()
            val gate = CompletableDeferred<Unit>()
            val slow =
                Store {
                    writing.complete(Unit)
                    gate.await()
                }
            val quick = Store()
            val a = contact(slow, one)
            val b = contact(quick, two)
            val first = launch { a.commitTrust() }
            withTimeout(10.seconds) { writing.await() }
            withTimeout(10.seconds) { b.commitTrust() }
            assertEquals(two.spkiSha256, quick.m["server.test"])
            gate.complete(Unit)
            withTimeout(10.seconds) { first.join() }
        }

    /** A store whose second look fails is a store that failed, as when it writes. */
    @Test fun negative_aStoreThatCannotBeReadAgainFailsTheConnection(): Unit =
        runBlocking {
            val boom = IllegalStateException("store unavailable")
            var looks = 0
            val store =
                object : TofuStore {
                    override suspend fun get(name: String): SpkiSha256? = if (looks++ == 0) null else throw boom

                    override suspend fun put(
                        name: String,
                        pin: SpkiSha256,
                    ) = error("written without a look")
                }
            val e = assertFailsWith<TlsException.Protocol> { contact(store, one).commitTrust() }
            assertSame(boom, e.cause)
        }

    /** Over TCP: another connection stored a key between this one's verification and its completion. */
    @Test fun negative_aTcpConnectionWithAnotherKeyThanTheOneStoredMeanwhileFails(): Unit =
        runBlocking {
            var looks = 0
            val store =
                object : TofuStore {
                    override suspend fun get(name: String): SpkiSha256? = if (looks++ == 0) null else two.spkiSha256

                    override suspend fun put(
                        name: String,
                        pin: SpkiSha256,
                    ) = error("the stored key was replaced")
                }
            val cache = SessionCache()
            val (cd, server) = connectServerFirst(TcpFixtures.client { trust = TrustConfig.Tofu(store) }, TcpFixtures.server(), cache)
            val e = assertFailsWith<TlsException.Verify> { withTimeout(10.seconds) { cd.await() } }
            assertIs<VerifyReason.PinMismatch>(e.reason)
            assertTrue(e.chain.isNotEmpty())
            // the server's handshake is complete: a TLS 1.3 client on OpenSSL can send no error alert after its Finished, and
            // ends with close_notify (docs/spec/rfc/9846.md, sections 6.1 and 6.2)
            server.assertEndedByCloseNotify()
            server.close()
            cache.close()
        }

    /** A connection to an address whose peer presented [one], the leaf that names `::1`. */
    private suspend fun contact(
        store: TofuStore,
        host: String,
    ): Pair<Verification, VerifyResult> {
        val v = Verification(TcpFixtures.client { trust = TrustConfig.Tofu(store) })
        return v to v.verify(listOf(one), HostName.normalize(host))
    }

    private val spellings =
        listOf(
            "::1",
            "[::1]",
            "0:0:0:0:0:0:0:1",
            "0:0:0:0:0:0:0:0001",
            "[0:0::1]",
            "::0001",
            "0000:0000:0000:0000:0000:0000:0000:0001",
            "::0.0.0.1",
            "0::1",
        )

    /** An IPv6 address is one name however it is spelled: a key stored for it holds for all of its spellings. */
    @Test fun negative_oneKeyForEverySpellingOfAnAddress(): Unit =
        runBlocking {
            for (first in spellings) {
                val store = Store()
                val (v, r) = contact(store, first)
                assertIs<VerifyResult.Accepted>(r, first)
                v.commitTrust()
                assertEquals(setOf("::1"), store.m.keys, first)
                for (then in spellings) {
                    store.m["::1"] = two.spkiSha256
                    assertIs<VerifyResult.Rejected>(contact(store, then).second, "$first, then $then")
                    store.m["::1"] = one.spkiSha256
                    assertIs<VerifyResult.Accepted>(contact(store, then).second, "$first, then $then")
                }
            }
        }

    /**
     * Up to 0.3.0-rc1 the store was given the address as the URL spelled it. Such an entry decides as the address's own, whatever
     * spelling is asked for now, and its key is stored under the address's name once a handshake with it completed.
     */
    @Test fun negative_aKeyUnderAnOlderSpellingIsNoFirstContact(): Unit =
        runBlocking {
            for (old in spellings.map { it.trim('[', ']') }) {
                for (now in spellings) {
                    val store = Store().apply { m[old] = two.spkiSha256 }
                    val (_, refused) = contact(store, now)
                    val reason = assertIs<VerifyReason.PinMismatch>(assertIs<VerifyResult.Rejected>(refused, "$old, $now").reason)
                    assertEquals("::1", reason.host)
                    assertEquals(mapOf(old to two.spkiSha256), store.m, "a refused key changes nothing")
                    store.m[old] = one.spkiSha256
                    val (v, r) = contact(store, now)
                    assertIs<VerifyResult.Accepted>(r, "$old, $now")
                    v.commitTrust()
                    assertEquals(one.spkiSha256, store.m["::1"], "$old, $now")
                }
            }
        }

    /**
     * The spellings people write: every group padded or none, the groups of the prefix padded and the rest not, all but the zero
     * groups padded; each with every `::`. How many there are is bounded for every address.
     */
    @Test fun negative_theUsualSpellingsOfAnAddressAreAskedFor() {
        fun of(text: String) = ipv6Spellings(ipLiteralBytes(HostName.normalize(text).value)!!)
        for (old in listOf(
            "2001:0db8::1",
            "2001:0db8::0001",
            "2001:0db8:0:0:0:0:0:1",
            "2001:0db8:0:0:0:0:0:0001",
            "2001:0db8:0:0::1",
            "2001:0db8:0000:0000:0000:0000:0000:0001",
            "2001:0db8:85a3:0:0:8a2e:0370:7334",
            "2001:0db8:85a3::8a2e:0370:7334",
            "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
            "2001:0db8:0a:0:1::5",
            "64:ff9b::192.0.2.33",
            "0064:ff9b::192.0.2.33",
            "0064:ff9b:0:0:0:0:c000:0221",
            "fe80::0202:b3ff:fe1e:8329",
        )) {
            val padded = old.replace(":0a:", ":000a:")
            assertTrue(padded in of(old), padded)
        }
        // every pattern of zero and short groups, up to the kind of the others
        val most = (0 until 256).maxOf { bits -> of((0 until 8).joinToString(":") { if (bits shr it and 1 == 0) "0" else "1" }).size }
        assertEquals(134, most)
    }

    /** The key under the address's name is the one that counts; an entry an older version left beside it is not asked for. */
    @Test fun negative_theAddressesOwnEntryDecides(): Unit =
        runBlocking {
            val store = Store()
            store.m["::1"] = two.spkiSha256
            store.m["0:0::1"] = one.spkiSha256
            assertIs<VerifyResult.Rejected>(contact(store, "[0:0::1]").second)
            store.m["::1"] = one.spkiSha256
            store.m["0:0::1"] = two.spkiSha256
            assertIs<VerifyResult.Accepted>(contact(store, "[0:0::1]").second)
        }

    /** A spelling no other can be led back to (one group of several padded) is found for a URL that has it. */
    @Test fun negative_anIrregularSpellingIsFoundByItself(): Unit =
        runBlocking {
            val store = Store().apply { m["0:00:0:000:0:0:0:1"] = two.spkiSha256 }
            assertIs<VerifyResult.Rejected>(contact(store, "[0:00:0:000:0:0:0:1]").second)
            store.m["0:00:0:000:0:0:0:1"] = one.spkiSha256
            val (v, r) = contact(store, "[0:00:0:000:0:0:0:1]")
            assertIs<VerifyResult.Accepted>(r)
            v.commitTrust()
            assertEquals(one.spkiSha256, store.m["::1"], "known under the address's name from then on")
        }

    /** The connection was trusted on the older entry: a store that cannot take the second name does not end it. */
    @Test fun aStoreThatCannotTakeTheNewNameKeepsWorking(): Unit =
        runBlocking {
            val store = Store { throw IllegalStateException("read-only") }.apply { m["0:0::1"] = one.spkiSha256 }
            val (v, r) = contact(store, "::1")
            assertIs<VerifyResult.Accepted>(r)
            v.commitTrust()
            assertFalse(v.trustPending, "the key is known: nothing is left to do")
            assertEquals(1, store.puts)
            assertEquals(setOf("0:0::1"), store.m.keys)
        }

    /** Another connection's first contact came between: the address has another key by now. */
    @Test fun negative_anOlderEntryDoesNotReplaceANewerKey(): Unit =
        runBlocking {
            val store = Store().apply { m["0:0::1"] = one.spkiSha256 }
            val (v, r) = contact(store, "::1")
            assertIs<VerifyResult.Accepted>(r)
            store.m["::1"] = two.spkiSha256
            assertFailsWith<TlsException.Verify> { v.commitTrust() }
            assertEquals(two.spkiSha256, store.m["::1"])
        }

    /**
     * A store with another writer (a second process) refuses a `put` for a name that has another pin by then, as its contract
     * says: the connection's key is not the first one seen, a mismatch and no failure of the store.
     */
    @Test fun negative_aKeyAnotherWriterStoredMeanwhileIsAMismatch(): Unit =
        runBlocking {
            for (older in listOf(false, true)) {
                lateinit var store: Store
                store =
                    Store {
                        store.m["::1"] = two.spkiSha256
                        throw IllegalStateException("has another pin")
                    }
                if (older) store.m["0:0::1"] = one.spkiSha256
                val (v, r) = contact(store, "::1")
                assertIs<VerifyResult.Accepted>(r)
                val e = assertFailsWith<TlsException.Verify>("older entry: $older") { v.commitTrust() }
                assertEquals(listOf(one.spkiSha256), assertIs<VerifyReason.PinMismatch>(e.reason).chainPins)
                assertEquals(listOf(one.spkiSha256), e.chain.map { it.spkiSha256 })
                assertEquals(1, store.puts)
                assertEquals(0, TofuTurns.underWay())
            }
        }

    /** A store that failed and has no other key now failed: its own exception, whatever the look after it does. */
    @Test fun negative_aFailedPutWithoutAnotherKeyIsTheStoresFailure(): Unit =
        runBlocking {
            for (after in listOf("nothing", "the key", "a failure")) {
                val boom = IllegalStateException("disk full")
                var put = false
                val store =
                    object : TofuStore {
                        override suspend fun get(name: String): SpkiSha256? =
                            when {
                                !put || after == "nothing" -> null
                                after == "the key" -> one.spkiSha256
                                else -> error("no look either")
                            }

                        override suspend fun put(
                            name: String,
                            pin: SpkiSha256,
                        ) {
                            put = true
                            throw boom
                        }
                    }
                val e = assertFailsWith<TlsException.Protocol>(after) { contact(store, one).commitTrust() }
                assertSame(boom, e.cause, after)
            }
        }
}
