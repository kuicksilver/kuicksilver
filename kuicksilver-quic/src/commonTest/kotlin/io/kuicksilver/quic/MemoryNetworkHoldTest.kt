// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import kotlinx.coroutines.runBlocking
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

/**
 * The in-memory network's hold ([MemoryNetwork.hold]): what it keeps reaches its address in order, and nothing sent later
 * overtakes it, not even a datagram a loop sends while the test thread is releasing it. A later one that did let the
 * client's probe and everything clocked out behind it reach the server before the kept packets, which the server then
 * dropped as reordered beyond recovery: the DATAGRAMs in them never came (sendDatagramUnderRejectSuspendsUntilSpace, CI run
 * 46945160767).
 */
class MemoryNetworkHoldTest {
    private val net = MemoryNetwork()
    private val a = net.open(InetSocketAddress("10.0.0.1", 1111))
    private val b = net.open(InetSocketAddress("10.0.0.2", 2222))

    @AfterTest fun closeSockets() {
        a.close()
        b.close()
    }

    private fun send(tag: Int) = net.deliver(a.localAddress, b.localAddress, byteArrayOf(tag.toByte()))

    /** Tags in [b]'s receive buffer, oldest first. */
    private fun inbox(): List<Int> =
        buildList {
            while (true) add((b.inbox.tryReceive().getOrNull() ?: break).first[0].toInt())
        }

    @Test fun aDatagramSentRacingTheReleaseGoesBehindWhatTheHoldKept() {
        net.hold(b.localAddress)
        send(1)
        send(2)
        assertEquals(emptyList(), inbox(), "held")
        // a loop's send between the hold being lifted and the kept datagrams being handed on
        net.releaseHookForTest = { send(3) }
        assertEquals(2, net.release(b.localAddress), "the release counts what the hold kept")
        net.releaseHookForTest = null
        send(4)
        assertEquals(listOf(1, 2, 3, 4), inbox(), "in the order sent: the racing one did not overtake the kept ones")
        assertEquals(4L, b.received)
    }

    @Test fun aSecondHoldKeepsAgainAndCountsAfresh() {
        net.hold(b.localAddress)
        send(1)
        assertEquals(1, net.release(b.localAddress))
        assertEquals(0, net.release(b.localAddress), "released already: nothing kept")
        assertFailsWith<IllegalStateException> { runBlocking { net.awaitHeld(b.localAddress, 1) } }
        net.hold(b.localAddress)
        send(2)
        send(3)
        assertEquals(listOf(1), inbox(), "the second hold keeps")
        assertEquals(2, net.release(b.localAddress))
        assertEquals(listOf(2, 3), inbox())
    }

    @Test fun anAddressNeverHeldGetsItsDatagramsAtOnce() {
        assertEquals(0, net.release(b.localAddress))
        send(7)
        assertEquals(listOf(7), inbox())
        assertNull(b.inbox.tryReceive().getOrNull())
    }
}
