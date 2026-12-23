// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.ktor.utils.io.readAvailable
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
import kotlin.test.assertNull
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
            assertFalse(b.trustPending)
            b.commitTrust() // nothing is left to remember
            assertEquals(one.spkiSha256, store.m["server.test"])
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
            val (cd, sd) = connect(TcpFixtures.client { trust = TrustConfig.Tofu(store) }, TcpFixtures.server(), clientCache = cache)
            val e = assertFailsWith<TlsException.Verify> { withTimeout(10.seconds) { cd.await() } }
            assertIs<VerifyReason.PinMismatch>(e.reason)
            assertTrue(e.chain.isNotEmpty())
            // the server's handshake is complete, and what ends its connection is close_notify: a TLS 1.3 client on OpenSSL
            // can send no error alert after its Finished (docs/spec/rfc/9846.md, section 6.2)
            val server = withTimeout(10.seconds) { sd.await() }
            assertEquals(-1, withTimeout(10.seconds) { server.input.readAvailable(ByteArray(1), 0, 1) })
            assertNull(server.input.closedCause)
            server.close()
            cache.close()
        }
}
