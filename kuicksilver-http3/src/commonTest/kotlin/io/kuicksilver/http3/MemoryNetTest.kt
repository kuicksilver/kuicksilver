// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.http3.runtime.h3Test
import io.kuicksilver.testkit.virtualTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds

/**
 * The in-memory network of the HTTP/3 tests delays datagrams as a path with a fixed delay does, in order. It held each one
 * back in a coroutine of its own, and those woke on several threads at once: about two in five datagrams of a burst arrived
 * out of order, QUIC took the reordering for loss (RFC 9002 section 6.1, three packets), and the congestion window of a
 * test over a delayed path stayed at a few packets (WebTransportServerSessionsTest took 2 s here and over 10 s on a loaded
 * CI host, CI run 12 of integration-39).
 */
class MemoryNetTest {
    private val a = InetSocketAddress("10.0.0.1", 1111)
    private val b = InetSocketAddress("10.0.0.2", 443)

    /** The numbers of the next [n] datagrams in the inbox, in arrival order. */
    private suspend fun MemoryIo.receiveAll(n: Int): List<Int> =
        List(n) {
            val d = inbox.receive().first
            (d[0].toInt() and 0xff) or (d[1].toInt() shl 8)
        }

    private fun datagram(i: Int) = byteArrayOf(i.toByte(), (i shr 8).toByte())

    /** On real threads: datagrams held back in coroutines of their own overtake each other only when several threads run them. */
    @Test fun negative_aBurstOverADelayedPathArrivesInOrder() =
        h3Test {
            val net = MemoryNet()
            net.open(a)
            val to = net.open(b)
            net.delay = 5.milliseconds
            val n = 2_000
            for (i in 0 until n) net.deliver(a, b, datagram(i))
            assertEquals((0 until n).toList(), to.receiveAll(n))
        }

    /** A datagram sent once the delay dropped to zero does not overtake the ones still held back. */
    @Test fun negative_aDelayThatDropsToZeroDoesNotReorder() =
        virtualTest {
            val net = MemoryNet(seams)
            net.open(a)
            val to = net.open(b)
            net.delay = 50.milliseconds
            for (i in 0 until 10) net.deliver(a, b, datagram(i))
            net.delay = Duration.ZERO
            for (i in 10 until 20) net.deliver(a, b, datagram(i))
            assertEquals((0 until 20).toList(), to.receiveAll(20))
        }

    /** A delay that shrinks while datagrams are held back keeps their order: the later ones wait behind the earlier. */
    @Test fun negative_aShrinkingDelayDoesNotReorder() =
        virtualTest {
            val net = MemoryNet(seams)
            net.open(a)
            val to = net.open(b)
            net.delay = 50.milliseconds
            for (i in 0 until 10) net.deliver(a, b, datagram(i))
            net.delay = 1.milliseconds
            for (i in 10 until 20) net.deliver(a, b, datagram(i))
            assertEquals((0 until 20).toList(), to.receiveAll(20))
        }

    /** Without a delay the datagram is in the receiver's inbox when [MemoryNet.deliver] returns. */
    @Test fun withoutADelayTheDatagramIsThereAtOnce() =
        h3Test {
            val net = MemoryNet()
            net.open(a)
            val to = net.open(b)
            net.deliver(a, b, datagram(7))
            val got = to.inbox.tryReceive().getOrNull()
            assertEquals(7, got?.first?.get(0)?.toInt())
        }
}
