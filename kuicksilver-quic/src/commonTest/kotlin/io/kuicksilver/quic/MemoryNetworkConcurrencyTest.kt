// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * The in-memory network is shared by endpoints whose loops run on several threads at once (`loops = 2`, dispatched groups,
 * supplied dispatchers): sockets are opened and closed, addresses cut and restored, and datagrams delivered from all of them
 * together. Each test starts its threads behind one gate so they meet in the network, then checks that nothing was lost:
 * every socket opened is reachable, every cut holds, and every datagram is counted once, delivered or dropped, and a
 * fault injected for a number of sends fails exactly that many. A plain HashMap, HashSet and `++` counters lost entries
 * and counts here.
 */
@OptIn(ExperimentalAtomicApi::class)
class MemoryNetworkConcurrencyTest {
    private val threads = 8

    /** Runs [body] for each of [threads] workers on [Dispatchers.Default], all released together. */
    private fun together(body: (worker: Int) -> Unit) =
        runBlocking {
            withContext(Dispatchers.Default) {
                val go = CompletableDeferred<Unit>()
                coroutineScope {
                    repeat(threads) { w ->
                        launch {
                            go.await()
                            body(w)
                        }
                    }
                    go.complete(Unit)
                }
            }
        }

    private fun addr(
        worker: Int,
        i: Int,
    ) = InetSocketAddress("10.1.$worker.${i % 250 + 1}", 1000 + i)

    @Test fun socketsOpenedOnSeveralThreadsAtOnceAreAllBound() {
        val perWorker = PER_WORKER
        repeat(TABLE_ROUNDS) {
            val net = MemoryNetwork()
            together { w -> repeat(perWorker) { i -> net.open(addr(w, i)) } }
            val from = InetSocketAddress("10.0.0.1", 1)
            for (w in 0 until threads) {
                for (i in 0 until perWorker) net.deliver(from, addr(w, i), byteArrayOf(1))
            }
            assertEquals(0L, net.dropped, "every socket opened is bound: none of the opens was lost")
        }
    }

    @Test fun socketsClosedWhileOthersOpenLeaveOnlyTheOpenOnesBound() {
        val perWorker = PER_WORKER
        repeat(TABLE_ROUNDS) {
            val net = MemoryNetwork()
            val early = (0 until perWorker).map { i -> net.open(addr(0, i)) }
            together { w ->
                if (w == 0) early.forEach { it.close() } else repeat(perWorker) { i -> net.open(addr(w, i)) }
            }
            val from = InetSocketAddress("10.0.0.1", 1)
            for (i in 0 until perWorker) net.deliver(from, addr(0, i), byteArrayOf(1))
            assertEquals(perWorker.toLong(), net.dropped, "the closed ones are gone")
            for (w in 1 until threads) {
                for (i in 0 until perWorker) net.deliver(from, addr(w, i), byteArrayOf(1))
            }
            assertEquals(perWorker.toLong(), net.dropped, "the ones opened meanwhile all stayed bound")
        }
    }

    /**
     * Opens and closes on all threads at once into one small table: every change copies the snapshot the other threads
     * copy at the same moment. On Kotlin/Native that crashed the process (SIGSEGV in `HashMap.putAll` under
     * `MemoryNetwork.open`) until each snapshot's views were made before it was published (io.kuicksilver.native.SharedMap).
     */
    @Test fun socketsOpenedAndClosedOnSeveralThreadsAtOnceKeepTheTableWhole() {
        val net = MemoryNetwork()
        together { w ->
            val a = InetSocketAddress("10.2.$w.1", 1000 + w)
            repeat(CHURN) { net.open(a).close() }
            net.open(a)
        }
        val from = InetSocketAddress("10.0.0.1", 1)
        for (w in 0 until threads) net.deliver(from, InetSocketAddress("10.2.$w.1", 1000 + w), byteArrayOf(1))
        assertEquals(0L, net.dropped, "the socket each thread left open is bound")
        net.deliver(from, InetSocketAddress("10.2.0.1", 999), byteArrayOf(1))
        assertEquals(1L, net.dropped, "and nothing else")
    }

    @Test fun addressesCutOnSeveralThreadsAtOnceAreAllCut() {
        val perWorker = PER_WORKER
        repeat(TABLE_ROUNDS) {
            val net = MemoryNetwork()
            for (w in 0 until threads) repeat(perWorker) { i -> net.open(addr(w, i)) }
            together { w -> repeat(perWorker) { i -> net.cut(addr(w, i)) } }
            val from = InetSocketAddress("10.0.0.1", 1)
            for (w in 0 until threads) {
                for (i in 0 until perWorker) net.deliver(from, addr(w, i), byteArrayOf(1))
            }
            assertEquals((threads * perWorker).toLong(), net.dropped, "every cut holds")
            together { w -> repeat(perWorker) { i -> net.uncut(addr(w, i)) } }
            for (w in 0 until threads) {
                for (i in 0 until perWorker) net.deliver(from, addr(w, i), byteArrayOf(1))
            }
            assertEquals((threads * perWorker).toLong(), net.dropped, "every uncut holds")
        }
    }

    @Test fun datagramsDeliveredOnSeveralThreadsAtOnceAreEachCountedOnce() {
        val perWorker = 20_000
        val net = MemoryNetwork()
        val target = net.open(InetSocketAddress("10.0.0.2", 2222)) // its receive buffer (256) overflows: most are dropped
        val nowhere = InetSocketAddress("10.0.0.9", 9)
        together { w ->
            val from = InetSocketAddress("10.0.0.1", 3000 + w)
            repeat(perWorker) { i -> net.deliver(from, if (i % 2 == 0) target.localAddress else nowhere, byteArrayOf(0)) }
        }
        val total = (threads * perWorker).toLong()
        assertEquals(total, net.dropped + target.received, "each datagram is either received or dropped, once")
        assertEquals(256L, target.received, "the receive buffer took exactly its size")
    }

    /** Each worker's own one-datagram batch to [to]. */
    private fun batchTo(to: InetSocketAddress) =
        PacketBatch(1).apply {
            setAddress(0, to)
            setLength(0, 1)
        }

    @Test fun aCountedSendFailureFailsExactlyThatManyConcurrentSends() {
        repeat(ROUNDS) {
            val net = MemoryNetwork()
            val target = net.open(InetSocketAddress("10.0.0.2", 2222))
            val io = net.open(InetSocketAddress("10.0.0.1", 1111))
            io.sendFailuresLeft = 5
            io.sendFailure = kotlinx.io.IOException("test")
            val thrown = AtomicInt(0)
            together {
                val b = batchTo(target.localAddress)
                repeat(50) {
                    try {
                        io.trySend(b)
                    } catch (_: kotlinx.io.IOException) {
                        thrown.incrementAndFetch()
                    }
                }
            }
            assertEquals(5, thrown.load(), "five failures, however many threads send")
            assertEquals(null, io.sendFailure, "and then it clears")
        }
    }

    @Test fun aRefusalThenThrowIsTakenByExactlyOneConcurrentSend() {
        repeat(ROUNDS) {
            val net = MemoryNetwork()
            val target = net.open(InetSocketAddress("10.0.0.2", 2222))
            val io = net.open(InetSocketAddress("10.0.0.1", 1111))
            io.refuseThenThrow = true
            val thrown = AtomicInt(0)
            together {
                val b = batchTo(target.localAddress)
                repeat(50) {
                    try {
                        io.trySend(b)
                    } catch (_: kotlinx.io.IOException) {
                        thrown.incrementAndFetch()
                    }
                }
            }
            assertEquals(1, thrown.load(), "one send throws")
            assertEquals(listOf(target.localAddress), io.takeDfRefusals(), "and one slot is reported refused")
        }
    }

    private companion object {
        /** Each round is a fresh network; a race that slips through one round is caught in a later one. */
        const val ROUNDS = 20

        /**
         * Rounds and changes per worker of the tests that fill a table: every change copies the table on write, so a round
         * costs (workers x [PER_WORKER])^2 copied entries; 8 x 200 and 20 rounds took 20 to 65 s per test on the arm64 CI
         * runners. 8 x 64 changes still race (the threads meet behind one gate and each copy is shared by the others).
         */
        const val TABLE_ROUNDS = 10
        const val PER_WORKER = 64

        /** Opens and closes per thread in the churn test: a few seconds of copies racing on the slowest CI runner. */
        const val CHURN = 5_000
    }
}
