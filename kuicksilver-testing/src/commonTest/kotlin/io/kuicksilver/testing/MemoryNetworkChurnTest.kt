// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testing

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.Ecn
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlin.concurrent.atomics.AtomicIntArray
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * One [MemoryNetwork] shared by endpoint loops on several threads: sockets opened, closed and cut on all of them at once. Every
 * change copies the snapshot the other threads copy at the same moment, which on Kotlin/Native is safe only because each
 * snapshot's views are made before it is published (io.kuicksilver.native.SharedMap). A guard: this public table never
 * crashed here without that (the same race did in the quic module's MemoryDatagramIo, MemoryNetworkConcurrencyTest), but
 * the tables and their bookkeeping must stay whole under churn. The sockets hold one datagram: a socket costs little to
 * make, so the threads meet in the table more often.
 */
@OptIn(ExperimentalKuicksilverApi::class, ExperimentalAtomicApi::class)
class MemoryNetworkChurnTest {
    private fun together(body: (worker: Int) -> Unit) =
        runBlocking {
            withContext(Dispatchers.Default) {
                val go = CompletableDeferred<Unit>()
                coroutineScope {
                    repeat(THREADS) { w ->
                        launch {
                            go.await()
                            body(w)
                        }
                    }
                    go.complete(Unit)
                }
            }
        }

    private fun addr(w: Int) = InetSocketAddress("10.2.$w.1", 1000 + w)

    @Test fun socketsOpenedAndClosedOnEightThreadsAtOnceKeepTheTableWhole() {
        val net = MemoryNetwork(receiveBuffer = 1)
        together { w ->
            repeat(CHURN) { net.open(addr(w)).close() }
            net.open(addr(w))
        }
        val from = net.open(InetSocketAddress("10.0.0.1", 1)) as MemorySocket
        for (w in 0 until THREADS) net.deliver(from, null, addr(w), byteArrayOf(1), Ecn.NotEct)
        assertEquals(0L, net.dropped, "the socket each thread left open is bound")
        net.deliver(from, null, InetSocketAddress("10.2.0.1", 999), byteArrayOf(1), Ecn.NotEct)
        assertEquals(1L, net.dropped, "and nothing else")
    }

    @Test fun ephemeralPortsTakenAndFreedOnEightThreadsAtOnceAreEachBoundOnce() {
        val net = MemoryNetwork(receiveBuffer = 1)
        val from = net.open(InetSocketAddress("10.0.0.1", 1)) as MemorySocket
        val holders = AtomicIntArray(PORTS) // sockets open on each port of the one host all threads bind on

        fun open(): DatagramIo {
            val s = net.open(InetSocketAddress(HOST, 0))
            check(s.localAddress.port >= FIRST_PORT) { "an ephemeral port: ${s.localAddress}" }
            check(holders.addAndFetchAt(s.localAddress.port - FIRST_PORT, 1) == 1) { "bound twice: ${s.localAddress}" }
            return s
        }

        fun close(s: DatagramIo) {
            holders.addAndFetchAt(s.localAddress.port - FIRST_PORT, -1) // before the port is free for another thread
            s.close()
        }
        // the ports wrap around twice (THREADS * CHURN opens): these sockets are in the way each time
        check(THREADS * CHURN > 2 * PORTS)
        val kept = List(THREADS) { open() }
        together { repeat(CHURN) { close(open()) } }
        for (s in kept) net.deliver(from, null, s.localAddress, byteArrayOf(1), Ecn.NotEct)
        assertEquals(0L, net.dropped, "the sockets kept open are bound")
        kept.forEach(::close)
        for (port in FIRST_PORT until FIRST_PORT + PORTS) net.deliver(from, null, InetSocketAddress(HOST, port), byteArrayOf(1), Ecn.NotEct)
        assertEquals(PORTS.toLong(), net.dropped, "every socket closed is gone, whatever its port")
        // a closed socket left in the table drops datagrams too, but keeps its port: open says so
        for (port in FIRST_PORT until FIRST_PORT + PORTS) net.open(InetSocketAddress(HOST, port)).close()
    }

    @Test fun cutsAndRestoresOnEightThreadsAtOnceLeaveNoAddressCut() {
        val net = MemoryNetwork(receiveBuffer = 1)
        repeat(THREADS) { net.open(addr(it)) }
        together { w -> repeat(CHURN) { net.cut(addr(w)).also { net.restore(addr(w)) } } }
        val from = net.open(InetSocketAddress("10.0.0.1", 1)) as MemorySocket
        for (w in 0 until THREADS) net.deliver(from, null, addr(w), byteArrayOf(1), Ecn.NotEct)
        assertEquals(0L, net.dropped, "every address restored")
    }

    private companion object {
        const val THREADS = 8
        const val HOST = "10.3.0.1"

        /** The dynamic ports a [MemoryNetwork] assigns: 49152..65535. */
        const val FIRST_PORT = 49152
        const val PORTS = 65536 - FIRST_PORT

        /** Changes per thread: a few seconds of copies racing on the slowest CI runner. */
        const val CHURN = 5_000
    }
}
