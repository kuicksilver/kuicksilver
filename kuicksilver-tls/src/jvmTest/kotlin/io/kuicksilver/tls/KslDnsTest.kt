// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.tls

import io.kuicksilver.native.KslConst
import io.kuicksilver.native.KslLoader
import io.kuicksilver.testkit.SteppedTestScope
import io.kuicksilver.testkit.steppedTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** `ksl_dns_query` through [KslDns]: the bound on lookups at once, the answer forms, and real lookups where they can run. */
class KslDnsTest {
    @AfterTest fun reset() {
        KslDns.queryForTest = null
    }

    /** Lookups held by [hangingResolver], each blocking its thread until [release]; [allIn] once every slot has one in it. */
    private class Hanging {
        val entered = AtomicInteger()
        val allIn = CompletableDeferred<Unit>()
        private val latch = CountDownLatch(1)

        fun lookup(): ByteArray {
            if (entered.incrementAndGet() == KslDns.MAX_CONCURRENT) allIn.complete(Unit)
            latch.await()
            return byteArrayOf()
        }

        fun release() = latch.countDown()
    }

    private fun hangingResolver() = Hanging().also { h -> KslDns.queryForTest = { _, _, _, _ -> h.lookup() } }

    /** One query on the test's clock, its lookup on the test's threads. */
    private fun SteppedTestScope.ask(timeout: Duration): Deferred<KslDnsAnswer?> =
        CoroutineScope(Job() + seams.dispatcher + seams).async { KslDns.query("a.example", 65, timeout) }

    /** Every slot is free: that many lookups are in the resolver at once. */
    private suspend fun SteppedTestScope.assertEverySlotIsFree() {
        val resolver = hangingResolver()
        val calls = List(KslDns.MAX_CONCURRENT) { ask(60.seconds) }
        try {
            withTimeout(10.seconds) { resolver.allIn.await() }
        } finally {
            resolver.release()
        }
        withTimeout(10.seconds) { calls.awaitAll() }.forEach { assertIs<KslDnsAnswer.Records>(it) }
    }

    @Test fun negative_concurrencyCapped() =
        steppedTest {
            val resolver = hangingResolver()
            try {
                val calls = List(KslDns.MAX_CONCURRENT) { ask(30.seconds) }
                withTimeout(10.seconds) { resolver.allIn.await() }
                // a fifth waits for a permit, to its own timeout
                val fifth = ask(5.seconds)
                clock.awaitTimer(5.seconds)
                assertEquals(KslDns.MAX_CONCURRENT, KslDns.inFlightForTest)
                clock.advance(5.seconds)
                assertNull(withTimeout(10.seconds) { fifth.await() })
                // and one more is still waiting when the four end
                val sixth = ask(20.seconds)
                clock.awaitTimer(20.seconds)
                assertEquals(KslDns.MAX_CONCURRENT, resolver.entered.get())
                resolver.release()
                withTimeout(10.seconds) { (calls + sixth).awaitAll() }.forEach { assertIs<KslDnsAnswer.Records>(it) }
                assertEverySlotIsFree() // so whatever took one has ended
                assertEquals(KslDns.MAX_CONCURRENT + 1, resolver.entered.get(), "the fifth never reached the resolver, the sixth did")
            } finally {
                resolver.release()
            }
        }

    /**
     * The wait for a slot is inside the caller's timeout: with every slot held by a lookup that hangs, one more query
     * answers null at its own timeout instead of waiting for as long as the resolver takes. Its place in the queue goes
     * with it: once the held lookups end, every slot is free again.
     */
    @Test fun negative_aQueryWaitingForASlotEndsAtItsTimeout(): Unit =
        steppedTest {
            val resolver = hangingResolver()
            try {
                val held = List(KslDns.MAX_CONCURRENT) { ask(60.seconds) }
                withTimeout(10.seconds) { resolver.allIn.await() }
                // twice, and one more cancelled by its caller: none leaves a permit taken
                for (timeout in listOf(300.milliseconds, 1.milliseconds)) {
                    val late = ask(timeout)
                    clock.awaitTimer(timeout)
                    clock.advance(timeout)
                    assertNull(withTimeout(10.seconds) { late.await() })
                }
                val cancelled = ask(50.seconds)
                clock.awaitTimer(50.seconds)
                withTimeout(10.seconds) { cancelled.cancelAndJoin() }
                assertEquals(KslDns.MAX_CONCURRENT, resolver.entered.get(), "none of them reached the resolver")
                resolver.release()
                withTimeout(10.seconds) { held.awaitAll() }
                assertEverySlotIsFree()
                assertEquals(KslDns.MAX_CONCURRENT, resolver.entered.get(), "none of them reached the resolver later")
            } finally {
                resolver.release()
            }
        }

    @Test fun negative_hangingLookupIsLeftBehindAtTheTimeout() =
        steppedTest {
            val resolver = hangingResolver()
            try {
                // the caller stops waiting (Windows' DnsQuery_W takes no timeout); the lookup ends on its own later
                val call = ask(1.seconds)
                clock.awaitTimer(1.seconds)
                clock.advance(1.seconds)
                assertNull(withTimeout(10.seconds) { call.await() })
                assertEquals(1, KslDns.inFlightForTest, "the lookup is left behind and keeps its slot")
            } finally {
                resolver.release()
            }
            assertEverySlotIsFree()
        }

    @Test fun negative_aLibraryWithoutTheCallAnswersNothing() =
        runBlocking {
            // an older native library without dnsQuery: UnsatisfiedLinkError, which must not reach the request
            KslDns.queryForTest = { _, _, _, _ -> throw UnsatisfiedLinkError("dnsQuery") }
            assertNull(KslDns.query("a.example", 65, 1.seconds))
        }

    @Test fun answerForms() {
        assertEquals(emptyList(), assertIs<KslDnsAnswer.Records>(KslDns.decode(byteArrayOf())).records)
        assertContentEquals(
            byteArrayOf(9, 8),
            assertIs<KslDnsAnswer.Message>(KslDns.decode(byteArrayOf(KslConst.DNS_MESSAGE.toByte(), 9, 8))).bytes,
        )
        val list =
            byteArrayOf(KslConst.DNS_RECORDS.toByte(), 0, 0, 1, 44, 3, 'a'.code.toByte(), '.'.code.toByte(), 'b'.code.toByte(), 0, 2, 7, 7)
        val r = assertIs<KslDnsAnswer.Records>(KslDns.decode(list)).records.single()
        assertEquals("a.b", r.owner)
        assertEquals(300, r.ttlSeconds)
        assertContentEquals(byteArrayOf(7, 7), r.rdata)
        for (n in 2 until list.size) assertNull(KslDns.decode(list.copyOf(n)), "cut at $n")
        assertNull(KslDns.decode(byteArrayOf(9)))
    }

    @Test fun fakeServerAnswerParses() {
        assumeTrue(System.getProperty("os.name").lowercase().startsWith("linux"), "a resolver address with a port: Linux only")
        KslLoader.ensureLoaded()
        DatagramSocket(0, InetAddress.getLoopbackAddress()).use { sock ->
            var queryId = -1
            val server =
                thread {
                    val q = DatagramPacket(ByteArray(512), 512)
                    sock.soTimeout = 5000
                    sock.receive(q)
                    queryId = (q.data[0].toInt() and 0xff) shl 8 or (q.data[1].toInt() and 0xff)
                    val r =
                        CANNED.copyOf().also {
                            it[0] = q.data[0]
                            it[1] = q.data[1]
                        }
                    sock.send(DatagramPacket(r, r.size, q.socketAddress))
                }
            val port = sock.localPort
            val addr =
                ByteArray(KslConst.UDP_ADDR_LEN).also {
                    it[0] = 4
                    it[2] = (port shr 8).toByte()
                    it[3] = port.toByte()
                    it[4] = 127
                    it[7] = 1
                }
            val answer = runBlocking { KslDns.query("a.example", 65, 2.seconds, addr) }
            server.join()
            val m = assertIs<KslDnsAnswer.Message>(answer).bytes
            assertEquals(queryId, (m[0].toInt() and 0xff) shl 8 or (m[1].toInt() and 0xff))
            assertContentEquals(CANNED.copyOfRange(2, CANNED.size), m.copyOfRange(2, m.size))
        }
    }

    @Test fun liveCloudflareHasH3() {
        assumeTrue(System.getenv("KSL_LIVE_DNS") == "1", "KSL_LIVE_DNS=1 asks the system resolver for cloudflare.com")
        KslLoader.ensureLoaded()
        val answer = runBlocking { KslDns.query("cloudflare.com", 65, 5.seconds) }
        val bytes =
            when (answer) {
                is KslDnsAnswer.Message -> answer.bytes
                is KslDnsAnswer.Records -> answer.records.fold(ByteArray(0)) { a, r -> a + r.rdata }
                null -> ByteArray(0)
            }
        assertTrue(
            (0 until bytes.size - 2).any {
                bytes[it].toInt() == 2 && bytes[it + 1] == 'h'.code.toByte() &&
                    bytes[it + 2] == '3'.code.toByte()
            },
            "no h3 in $answer",
        )
    }

    private companion object {
        /** A response to `a.example HTTPS IN` with one record `1 . alpn=h3` (the ID is the query's). */
        val CANNED =
            byteArrayOf(
                0,
                0,
                0x81.toByte(),
                0x80.toByte(),
                0,
                1,
                0,
                1,
                0,
                0,
                0,
                0,
                1,
                'a'.code.toByte(),
                7,
                'e'.code.toByte(),
                'x'.code.toByte(),
                'a'.code.toByte(),
                'm'.code.toByte(),
                'p'.code.toByte(),
                'l'.code.toByte(),
                'e'.code.toByte(),
                0,
                0,
                0x41,
                0,
                1,
                0xc0.toByte(),
                0x0c,
                0,
                0x41,
                0,
                1,
                0,
                0,
                1,
                0x2c,
                0,
                0x0a,
                0,
                1,
                0,
                0,
                1,
                0,
                3,
                2,
                'h'.code.toByte(),
                '3'.code.toByte(),
            )
    }
}
