// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)

package io.kuicksilver.quic.runtime

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.core.AddressClass
import io.kuicksilver.quic.endpoint.ConnectionSlots
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.util.concurrent.CyclicBarrier
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The counters a loop group's loops share, under real threads: the tests of the limits themselves (DispatchedGroupTest,
 * LoopGroupTest) run every loop on one thread. A thread stands for each loop; in every step they start at once and work on the
 * same counters, in a seeded order, and what they got is counted exactly.
 */
class SharedCountersConcurrencyTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Threads that run the steps of a round together: each step starts for all of them at once. */
    private class Workers(
        private val n: Int,
    ) : AutoCloseable {
        private val barrier = CyclicBarrier(n + 1)
        private val failed = AtomicReference<Throwable?>(null)

        /** Workers awake in this step: a barrier wakes them one after the other, so the first ones spin until the last is there. */
        private val awake = AtomicInteger()

        @Volatile private var step: ((worker: Int) -> Unit)? = null
        private val threads =
            List(n) { w ->
                Thread {
                    while (true) {
                        meet()
                        val s = step ?: break
                        awake.incrementAndGet()
                        var spins = 0
                        while (awake.get() < n) if (++spins < 10_000) Thread.onSpinWait() else Thread.yield()
                        runCatching { s(w) }.onFailure { failed.compareAndSet(null, it) }
                        meet()
                    }
                }.apply {
                    isDaemon = true
                    start()
                }
            }

        private fun meet() = barrier.await(20, TimeUnit.SECONDS)

        fun all(what: (worker: Int) -> Unit) {
            step = what
            awake.set(0)
            meet()
            meet()
            failed.get()?.let { throw AssertionError("a worker failed", it) }
        }

        override fun close() {
            step = null
            runCatching { meet() }
            threads.forEach { it.join(20_000) }
        }
    }

    @Test fun negative_connectionSlotsAreCountedExactlyAcrossThreads() {
        val slots = ConnectionSlots.Shared(Random(1))
        val ips = List(3) { AddressClass.IpKey(byteArrayOf(10, 0, 0, it.toByte())) }
        val orders = List(LOOPS) { Random(100 + it) }
        val mine = List(LOOPS) { ArrayList<Int>() }
        val tried = List(LOOPS) { IntArray(ips.size) }

        fun taken(ip: Int) = mine.sumOf { m -> m.count { it == ip } }
        Workers(LOOPS).use { workers ->
            repeat(ROUNDS) { round ->
                val byAddress = round % 2 == 0
                val total = if (byAddress) 1000 else LIMIT
                val perIp = if (byAddress) 2 else null
                workers.all { w ->
                    tried[w].fill(0)
                    repeat(TRIES) {
                        val ip = orders[w].nextInt(ips.size)
                        tried[w][ip]++
                        if (slots.acquire(ips[ip], total, perIp) >= 0) mine[w] += ip
                    }
                }
                if (byAddress) {
                    for (ip in ips.indices) assertEquals(minOf(2, tried.sumOf { it[ip] }), taken(ip), "round $round: slots of address $ip")
                }
                val held = mine.sumOf { it.size }
                if (!byAddress) assertEquals(LIMIT, held, "round $round: slots of the endpoint")
                assertEquals(held, slots.total, "round $round: the total")
                assertEquals(ips.indices.count { taken(it) > 0 }, slots.addresses, "round $round: the addresses")
                // given back while others are taken
                workers.all { w ->
                    repeat(CHURN) {
                        mine[w].removeLastOrNull()?.let { ip -> slots.release(ips[ip]) }
                        val ip = orders[w].nextInt(ips.size)
                        if (slots.acquire(ips[ip], total, perIp) >= 0) mine[w] += ip
                        check(slots.total <= total) { "the limit $total was passed" }
                    }
                }
                assertEquals(mine.sumOf { it.size }, slots.total, "round $round: the total after the changes")
                for (ip in ips.indices) if (perIp != null) assertTrue(taken(ip) <= perIp, "round $round: address $ip holds ${taken(ip)}")
                workers.all { w ->
                    for (ip in mine[w]) slots.release(ips[ip])
                    mine[w].clear()
                }
                assertEquals(0, slots.total, "round $round: every slot is given back")
                assertEquals(0, slots.addresses, "round $round: no address is left")
            }
        }
    }

    @Test fun negative_theSharedAcceptQueueIsCountedExactlyAcrossThreads() {
        val net = MemoryNetwork()
        val config =
            QuicEndpointConfig
                .Builder()
                .apply {
                    server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                    acceptQueue = LIMIT
                    runtime { crypto = NullCryptoProvider }
                    loops = LOOPS
                    connectionIdLength = 9
                }.build()
        val pairs = List(LOOPS) { CorePair() }
        val ios = List(LOOPS) { net.open(InetSocketAddress("10.0.0.${it + 2}", 2222)) }
        val group = runBlocking { LoopGroup.create(config, ios) }
        val loops = List(LOOPS) { group.loopForTest(it) }
        // no loop has traffic: a connection of each is handed over again and again by the thread that stands for the loop
        val connections = List(LOOPS) { ConnectionRuntime(loops[it], pairs[it].client).apply { serverSide = true } }
        try {
            fun handedOver() = loops.sumOf { it.acceptHandOffsForTest }

            fun offer(
                w: Int,
                times: Int,
            ) = repeat(times) {
                connections[w].handedOff = false
                loops[w].onHandshakeCompleted(connections[w])
            }

            fun take(times: Int) = runBlocking { withTimeout(10.seconds) { repeat(times) { group.accept() } } }

            fun waiting() = loops[0].pendingAcceptForTest
            var accepted = 0L
            Workers(LOOPS + LIMIT).use { workers ->
                repeat(ROUNDS) { round ->
                    workers.all { w -> if (w < LOOPS) offer(w, TRIES) }
                    assertEquals(LIMIT, waiting(), "round $round: connections waiting")
                    assertEquals(accepted + LIMIT, handedOver(), "round $round: connections handed over")
                    workers.all { w -> if (w >= LOOPS) take(1) }
                    accepted += LIMIT
                    assertEquals(0, waiting(), "round $round: every slot is given back")
                    // taken while others are handed over: a loop goes on until the queue took CHURN of its own
                    workers.all { w ->
                        if (w < LOOPS) {
                            val until = loops[w].acceptHandOffsForTest + CHURN
                            while (loops[w].acceptHandOffsForTest < until) {
                                offer(w, 1)
                                check(waiting() <= LIMIT) { "${waiting()} waiting" }
                            }
                        } else {
                            take(LOOPS * CHURN / LIMIT)
                        }
                    }
                    accepted += LOOPS * CHURN
                    assertEquals(accepted, handedOver(), "round $round: handed over and taken")
                    assertEquals(0, waiting(), "round $round: every slot is given back again")
                }
            }
        } finally {
            connections.forEach { it.forgotten() } // no loop has them in its table
            group.close()
            pairs.forEach { it.close() }
        }
    }

    private companion object {
        const val LOOPS = 4
        const val TRIES = 3
        const val LIMIT = 5

        /** What each loop takes and gives back in a round; [LIMIT] threads share the four loops' connections evenly. */
        const val CHURN = 100
        const val ROUNDS = 100
    }
}
