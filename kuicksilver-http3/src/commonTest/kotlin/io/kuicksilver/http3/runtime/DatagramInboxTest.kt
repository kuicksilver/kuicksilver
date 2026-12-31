// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The queue of a stream's received datagrams and the bounds of all of them together. */
class DatagramInboxTest {
    private var dropped = 0

    private fun inbox(all: DatagramInboxes) = DatagramInbox(all) { dropped += it }

    private suspend fun DatagramInbox.sizes(): List<Int> = List(heldForTest) { receive()!!.size }

    /** DATAGRAM capsules may be long: 1 MiB per stream whatever their number, and one longer than that still comes. */
    @Test fun negative_aStreamHoldsBoundedBytes() =
        virtualTest {
            val all = DatagramInboxes(128)
            val a = inbox(all).also { it.openCapsules() }
            repeat(40) { a.offerCapsule(ByteArray(65_536 - it)) }
            assertEquals(40 - 16, dropped)
            assertEquals(List(16) { 65_536 - 24 - it }, a.sizes())
            a.offerCapsule(ByteArray(10))
            a.offerCapsule(ByteArray(2_000_000))
            assertEquals(40 - 16 + 1, dropped)
            assertEquals(listOf(2_000_000), a.sizes())
            assertEquals(0L to 0L, all.heldForTest)
        }

    /** A queue configured longer than the 1 MiB takes at 2 KiB each has the bytes for it. */
    @Test fun aLongQueueHoldsItsDatagrams() =
        virtualTest {
            val a = inbox(DatagramInboxes(4096))
            repeat(4096) { a.offer(ByteArray(1400)) }
            assertEquals(0, dropped)
            assertEquals(4096, a.heldForTest)
        }

    /** All streams together hold four times the bytes of one, and the newest datagram of each. */
    @Test fun negative_allStreamsHoldBoundedBytes() =
        virtualTest {
            val all = DatagramInboxes(128)
            val many = List(100) { inbox(all).also { i -> i.openCapsules() } }
            for ((n, i) in many.withIndex()) {
                repeat(16) { i.offerCapsule(ByteArray(65_536)) }
                assertTrue(all.heldForTest.second <= maxOf(4L * 1_048_576, (n + 1) * 65_536L), "stream $n")
            }
            assertEquals(100L to 100 * 65_536L, all.heldForTest)
            assertEquals(1600 - 100, dropped)
        }

    /** A stream that is over leaves the total; its reader still gets what it has, and nothing is taken off twice. */
    @Test fun aReleasedStreamCountsNoMore() =
        virtualTest {
            val all = DatagramInboxes(4)
            val a = inbox(all)
            val b = inbox(all)
            repeat(3) { a.offer(byteArrayOf(1)) }
            repeat(2) { b.offer(byteArrayOf(2, 2)) }
            a.endQuic()
            a.release()
            a.release()
            assertEquals(2L to 4L, all.heldForTest)
            assertEquals(listOf(1, 1, 1), a.sizes())
            assertEquals(2L to 4L, all.heldForTest)
            assertNull(a.receive())
        }

    /** A reader cancelled after a datagram woke it and before it ran leaves the datagram to the next one. */
    @Test fun negative_aCancelledReceiverLosesNothing() =
        virtualTest {
            val a = inbox(DatagramInboxes(4))
            val first = launch(start = CoroutineStart.UNDISPATCHED) { a.receive() }
            val second = async(start = CoroutineStart.UNDISPATCHED) { a.receive() }
            a.offer(byteArrayOf(7))
            first.cancelAndJoin()
            assertContentEquals(byteArrayOf(7), second.await())
            assertEquals(0, a.heldForTest)
        }

    /** Every reader that waits sees the end, and one that reads on finds what was there before it. */
    @Test fun theEndReachesEveryReader() =
        virtualTest {
            val a = inbox(DatagramInboxes(4))
            val waiting = List(3) { async(start = CoroutineStart.UNDISPATCHED) { a.receive() } }
            a.endQuic()
            assertEquals(listOf(null, null, null), waiting.awaitAll())
        }

    /** The end is of both sources: QUIC datagrams that stopped say nothing of capsules still in the stream, and the other way. */
    @Test fun itEndsWithBothSources() =
        virtualTest {
            val a = inbox(DatagramInboxes(4))
            a.endQuic()
            a.openCapsules() // the Capsule Protocol begins on a stream whose bytes and FIN all came
            a.offerCapsule(byteArrayOf(1))
            a.offer(byteArrayOf(2)) // behind the end
            assertEquals(1, dropped)
            assertEquals(1, a.receive()!!.size)
            val reader = async(start = CoroutineStart.UNDISPATCHED) { a.receive() }
            a.endCapsules()
            assertNull(reader.await())
            a.offerCapsule(byteArrayOf(3))
            assertEquals(2, dropped)
            assertNull(a.receive())
        }

    /** A test that comes with the protocol on the stream judges what waits already, also behind the stream's end, and keeps the order. */
    @Test fun aLateTestJudgesWhatWaits() =
        virtualTest {
            val all = DatagramInboxes(8)
            val a = inbox(all)
            for (b in 1..5) a.offer(byteArrayOf(b.toByte()))
            a.endQuic()
            a.openCapsules()
            a.admitOnly { it[0] % 2 == 1 }
            a.offerCapsule(byteArrayOf(6)) // its parser judged it
            a.endCapsules()
            assertEquals(4L to 4L, all.heldForTest)
            assertEquals(listOf<Byte>(1, 3, 5, 6), a.asFlow().toList().map { it[0] })
            assertEquals(0, dropped)
        }

    /** Two readers that begin to wait while the test judges are both woken by the one signal for what it let through. */
    @Test fun aLateTestWakesEveryReader() =
        virtualTest {
            val a = inbox(DatagramInboxes(8))
            repeat(2) { a.offer(byteArrayOf(it.toByte())) }
            val readers = ArrayList<Deferred<ByteArray?>>()
            a.admitOnly {
                readers += async(start = CoroutineStart.UNDISPATCHED) { a.receive() }
                true
            }
            assertEquals(listOf<Byte?>(0, 1), withTimeout(PROMPT) { readers.awaitAll() }.map { it?.get(0) }.sortedBy { it })
        }

    /** Readers on several threads get every datagram once while it is offered and cut. */
    @Test fun readersOnThreadsShareWhatComes() =
        h3Test {
            val all = DatagramInboxes(16)
            var lost = 0
            val a = DatagramInbox(all) { lost += it } // offered to by one coroutine
            val readers = List(4) { async(Dispatchers.Default) { a.asFlow().toList().size } }
            repeat(20_000) { a.offer(ByteArray(3)) }
            a.endQuic()
            assertEquals(20_000, readers.awaitAll().sum() + lost)
            assertEquals(0L to 0L, all.heldForTest)
        }
}
