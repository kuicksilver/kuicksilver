// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.DatagramPacketWriter
import io.kuicksilver.quic.DatagramPolicy
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** Datagrams under Reject in the send queue: kept once accepted, their senders wait for room; and every drop is counted once. */
@OptIn(ExperimentalKuicksilverApi::class, kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
class DatagramWaitingTest {
    /** Takes [limit] datagrams, of [maxPayload] bytes at most. */
    private class Sink(
        var limit: Int = Int.MAX_VALUE,
        override val maxPayload: Int = 1168,
    ) : DatagramPacketWriter {
        val out = ArrayList<ByteArray>()
        override val remaining: Int get() = if (out.size < limit) Int.MAX_VALUE else -1

        override fun write(
            data: ByteArray,
            offset: Int,
            length: Int,
            id: Long,
        ): Boolean {
            if (out.size >= limit) return false
            out += data.copyOfRange(offset, offset + length)
            return true
        }

        val numbers get() = out.map { it[0].toInt() }
    }

    private class Over : Exception()

    private fun numbered(
        n: Int,
        size: Int = 10,
    ) = ByteArray(size).also { it[0] = n.toByte() }

    private fun test(block: suspend CoroutineScope.() -> Unit) = runBlocking { withTimeout(20.seconds) { block() } }

    /** Offers [n] in [group] and runs it up to its first suspension, here. */
    private fun CoroutineScope.waiting(
        q: DatagramSendQueue,
        n: Int,
        group: Long = 4,
        end: Deferred<Unit>? = null,
        admissible: () -> Unit = {},
    ) = async(start = CoroutineStart.UNDISPATCHED) {
        runCatching { q.offerWaiting(numbered(n), 3, group, end?.let { e -> { e.onJoin {} } }, admissible) }
    }

    private fun fill(
        q: DatagramSendQueue,
        count: Int,
        group: Long = 4,
    ) = repeat(count) { assertTrue(q.offer(numbered(it), DatagramPolicy.Reject, 3, group)) }

    private fun send(
        q: DatagramSendQueue,
        limit: Int = Int.MAX_VALUE,
    ): List<Int> {
        q.applyCommands()
        return Sink(limit).also { q.onTransmit(it) }.numbers
    }

    @Test fun rejectRefusesOnlyWhenItsOwnGroupIsFull() {
        val q = DatagramSendQueue(4, 1000)
        fill(q, 4)
        assertFalse(q.offer(numbered(9), DatagramPolicy.Reject, 3, 4))
        assertTrue(q.offer(numbered(9), DatagramPolicy.Reject, 3, 8), "another group has room of its own")
        assertEquals(0, q.dropped)
        send(q, 1)
        assertTrue(q.offer(numbered(9), DatagramPolicy.Reject, 3, 4), "one left")
        assertFalse(q.offer(numbered(9), DatagramPolicy.Reject, 3, 4))
    }

    /** The byte bound counts too; a datagram larger than all of it goes when it is alone, or its sender would wait for ever. */
    @Test fun aDatagramLargerThanTheByteBoundGoesAlone() =
        test {
            val q = DatagramSendQueue(4, 15)
            assertTrue(q.offer(numbered(1), DatagramPolicy.Reject, 3, 4))
            assertFalse(q.offer(numbered(2), DatagramPolicy.Reject, 3, 4), "20 bytes of 15")
            val large = async(start = CoroutineStart.UNDISPATCHED) { q.offerWaiting(numbered(3, 100), 3, 4, null) {} }
            assertFalse(large.isCompleted)
            assertEquals(listOf(1), send(q))
            large.await()
            assertEquals(listOf(3), send(q))
        }

    /** A flood of droppable datagrams, of the same group and of another, evicts none that was accepted under Reject. */
    @Test fun negative_aFloodEvictsNoKeptDatagram() {
        val q = DatagramSendQueue(8, 1_048_576)
        fill(q, 8)
        repeat(500) {
            q.offer(numbered(100), DatagramPolicy.DropOldest, 0, 4)
            q.offer(numbered(101), DatagramPolicy.LatestWins(it % 20), 0, 8)
            if (it % 7 == 0) q.applyCommands(evict = true)
        }
        q.applyCommands(evict = true)
        val sink = Sink()
        while (q.hasPending()) q.onTransmit(sink)
        assertEquals((0 until 8).toList(), sink.numbers.filter { it < 100 }, "all, in order")
        assertEquals(8, sink.numbers.count { it >= 100 }, "the droppable ones keep to their own bound")
        assertEquals(1000L - 8, q.dropped)
    }

    /** A flood in one group, whatever its policy, does not keep another group's sender waiting. */
    @Test fun negative_aFloodStarvesNoWaitingSender() =
        test {
            val q = DatagramSendQueue(4, 1000)
            fill(q, 4)
            val w = waiting(q, 50)
            repeat(100) { q.offer(numbered(100), DatagramPolicy.DropOldest, 3, 8) }
            fill(q, 4, group = 12)
            q.applyCommands(evict = true)
            // the group's own turn frees a place, with the flood's queue still full
            val sink = Sink(3)
            q.onTransmit(sink)
            assertTrue(sink.numbers.any { it == 0 }, "group 4 had its turn: ${sink.numbers}")
            w.await().getOrThrow()
        }

    /** The waiting senders go in the order they came, one per datagram that left; a dropping or refusing call overtakes no one. */
    @Test fun waitingSendersGoInOrder() =
        test {
            val q = DatagramSendQueue(2, 1000)
            fill(q, 2)
            val ws = List(3) { waiting(q, 10 + it) }
            for (i in ws.indices) {
                send(q, 1)
                assertFalse(q.offer(numbered(99), DatagramPolicy.Reject, 3, 4), "others wait already")
                ws[i].await().getOrThrow()
                assertTrue(ws.drop(i + 1).none { it.isCompleted }, "one place, one sender")
            }
            assertEquals(listOf(11, 12), send(q))
        }

    /** A cancelled sender handed nothing over, holds no room and keeps nobody behind it waiting. */
    @Test fun negative_aCancelledSenderSendsNothing() =
        test {
            val q = DatagramSendQueue(2, 1000)
            fill(q, 2)
            val head = waiting(q, 10)
            val second = waiting(q, 11)
            val third = waiting(q, 12)
            second.cancelAndJoin()
            head.cancelAndJoin()
            assertEquals(2, q.count.load())
            assertEquals(listOf(0, 1), send(q))
            third.await().getOrThrow()
            assertTrue(q.offer(numbered(13), DatagramPolicy.Reject, 3, 4), "no room was lost to the cancelled ones")
            assertEquals(listOf(12, 13), send(q))
            assertEquals(0, q.dropped)
        }

    /** Cancelled when the room was already its own to take: the place goes to the next. */
    @Test fun negative_aSenderCancelledAsRoomComesHandsItOn() =
        test {
            val q = DatagramSendQueue(1, 1000)
            fill(q, 1)
            val head = waiting(q, 10)
            val next = waiting(q, 11)
            send(q) // wakes the head, which has not run yet
            head.cancelAndJoin()
            next.await().getOrThrow()
            assertEquals(listOf(11), send(q))
        }

    /** What it watches completes, or its limits change: the sender is asked again, and so is each one behind it. */
    @Test fun aWaitingSenderEndsWithWhatItWaitsFor() =
        test {
            val q = DatagramSendQueue(1, 1000)
            fill(q, 1)
            val end = CompletableDeferred<Unit>()
            val ended = List(3) { waiting(q, it, end = end) { if (end.isCompleted) throw Over() } }
            end.complete(Unit)
            ended.forEach { assertFailsWith<Over> { it.await().getOrThrow() } }

            var fits = true
            val limited = List(3) { waiting(q, it) { if (!fits) throw Over() } }
            fits = false
            q.wakeWaiting()
            limited.forEach { assertFailsWith<Over> { it.await().getOrThrow() } }
            assertEquals(1, q.count.load(), "nothing of theirs was handed over")
        }

    /** A completed [end] that ends nothing is no reason to spin: the sender goes on waiting for room. */
    @Test fun negative_anEndThatIsNoneLeavesItWaiting() =
        test {
            val q = DatagramSendQueue(1, 1000)
            fill(q, 1)
            var asked = 0
            val w = waiting(q, 10, end = CompletableDeferred(Unit)) { asked++ }
            assertTrue(asked <= 4, "asked $asked times")
            assertFalse(w.isCompleted)
            send(q)
            w.await().getOrThrow()
            assertEquals(listOf(10), send(q))
        }

    @Test fun aWaitingSenderEndsWithItsGroupAndWithTheQueue() =
        test {
            for (closeAll in listOf(false, true)) {
                val q = DatagramSendQueue(1, 1000)
                q.startGroup(4)
                var over = false
                fill(q, 1)
                val ws = List(2) { waiting(q, it) { if (over) throw Over() } }
                over = true
                if (closeAll) q.close() else q.endGroup(4)
                ws.forEach { assertFailsWith<Over> { it.await().getOrThrow() } }
                if (closeAll) assertEquals(0, q.count.load()) else assertEquals(listOf(0), send(q))
            }
        }

    /** Within a group what was sent first leaves first, whatever its policy: the two ways to the loop are read in one order. */
    @Test fun aGroupsOrderHoldsAcrossPolicies() {
        val q = DatagramSendQueue(16, 1_048_576)
        val rnd = Random(7)
        repeat(16) { q.offer(numbered(it), if (rnd.nextBoolean()) DatagramPolicy.Reject else DatagramPolicy.DropOldest, 3, 4) }
        assertEquals((0 until 16).toList(), send(q))
    }

    /** Every accepted datagram is sent, dropped (counted once, by whichever step) or still held: at any moment, over random traffic. */
    @Test fun everyDropIsCountedOnce() {
        repeat(200) { seed ->
            val rnd = Random(seed)
            val q = DatagramSendQueue(1 + rnd.nextInt(8), if (rnd.nextBoolean()) 60 else 100_000)
            var accepted = 0L
            var sent = 0L
            repeat(300) {
                val group = listOf(DatagramSendQueue.NO_GROUP, 4L, 8L)[rnd.nextInt(3)]
                when (rnd.nextInt(12)) {
                    0 -> {
                        q.applyCommands(evict = rnd.nextBoolean())
                    }

                    1 -> {
                        sent += Sink(rnd.nextInt(6)).also { s -> q.onTransmit(s) }.out.size
                    }

                    2 -> {
                        sent += Sink(rnd.nextInt(6), maxPayload = 20).also { s -> q.onTransmit(s) }.out.size
                    }

                    3 -> {
                        if (rnd.nextInt(10) == 0) q.dropQueued() else q.evictForPending()
                    }

                    4 -> {
                        if (rnd.nextInt(4) == 0) q.endGroup(group)
                    }

                    else -> {
                        val policy =
                            when (rnd.nextInt(3)) {
                                0 -> DatagramPolicy.Reject
                                1 -> DatagramPolicy.LatestWins(rnd.nextInt(3))
                                else -> DatagramPolicy.DropOldest
                            }
                        if (q.offer(ByteArray(1 + rnd.nextInt(30)), policy, rnd.nextInt(-1, 8), group)) accepted++
                    }
                }
                assertEquals(accepted, sent + q.dropped + q.count.load(), "seed $seed, step $it")
            }
            val before = q.dropped
            q.close()
            assertEquals(0, q.count.load(), "seed $seed: nothing is held after the end")
            assertEquals(0L, q.bytes.load(), "seed $seed")
            assertEquals(before, q.dropped, "what the end left is not counted")
        }
    }

    /** Many senders on many threads against a loop that takes a few at a time: all arrive, never more held than the bound. */
    @Test fun negative_racingSendersLoseNothing() =
        test {
            val q = DatagramSendQueue(8, 1_048_576)
            val got = HashMap<Int, Int>()
            var most = 0
            val loop =
                launch(Dispatchers.Default) {
                    for (u in q.signal) {
                        do {
                            val more =
                                q.drain {
                                    most = maxOf(most, q.count.load())
                                    val s = Sink(3)
                                    q.onTransmit(s)
                                    for (d in s.out) got[d[0].toInt()] = (got[d[0].toInt()] ?: 0) + 1
                                }
                        } while (more || q.hasPending())
                        if (got.values.sum() == 16 * 300) break
                    }
                }
            List(16) { n ->
                async(Dispatchers.Default) {
                    repeat(300) {
                        val d = numbered(n)
                        if (!q.offer(d, DatagramPolicy.Reject, 3, 4L)) q.offerWaiting(d, 3, 4L, null) {}
                    }
                }
            }.awaitAll()
            loop.join() // it ends once all of them arrived
            assertEquals((0 until 16).associateWith { 300 }, got)
            assertTrue(most <= 8, "held at most $most")
            assertEquals(0, q.dropped)
        }
}
