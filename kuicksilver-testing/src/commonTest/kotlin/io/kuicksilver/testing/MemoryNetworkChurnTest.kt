// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testing

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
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
@OptIn(ExperimentalKuicksilverApi::class)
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
        val from = InetSocketAddress("10.0.0.1", 1)
        for (w in 0 until THREADS) net.deliver(from, addr(w), byteArrayOf(1))
        assertEquals(0L, net.dropped, "the socket each thread left open is bound")
        net.deliver(from, InetSocketAddress("10.2.0.1", 999), byteArrayOf(1))
        assertEquals(1L, net.dropped, "and nothing else")
    }

    @Test fun ephemeralPortsTakenAndFreedOnEightThreadsAtOnceAreEachBoundOnce() {
        val net = MemoryNetwork(receiveBuffer = 1)
        together { w ->
            repeat(CHURN) {
                val s = net.open(InetSocketAddress("10.3.$w.1", 0))
                check(s.localAddress.port >= 49152) { "an ephemeral port: ${s.localAddress}" }
                s.close()
            }
        }
        net.deliver(InetSocketAddress("10.0.0.1", 1), InetSocketAddress("10.3.0.1", 49152), byteArrayOf(1))
        assertEquals(1L, net.dropped, "every socket closed is gone")
    }

    @Test fun cutsAndRestoresOnEightThreadsAtOnceLeaveNoAddressCut() {
        val net = MemoryNetwork(receiveBuffer = 1)
        repeat(THREADS) { net.open(addr(it)) }
        together { w -> repeat(CHURN) { net.cut(addr(w)).also { net.restore(addr(w)) } } }
        val from = InetSocketAddress("10.0.0.1", 1)
        for (w in 0 until THREADS) net.deliver(from, addr(w), byteArrayOf(1))
        assertEquals(0L, net.dropped, "every address restored")
    }

    private companion object {
        const val THREADS = 8

        /** Changes per thread: a few seconds of copies racing on the slowest CI runner. */
        const val CHURN = 5_000
    }
}
