// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.DatagramPacketWriter
import io.kuicksilver.quic.DatagramPolicy
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.decrementAndFetch
import kotlin.concurrent.atomics.incrementAndFetch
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
        admissible: () -> Unit = {},
    ) = async(start = CoroutineStart.UNDISPATCHED) {
        runCatching { q.offerWaiting(numbered(n), 3, group, admissible) }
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
            val large = async(start = CoroutineStart.UNDISPATCHED) { q.offerWaiting(numbered(3, 100), 3, 4) {} }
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

    /** Its limits change, or what it may do: each waiting sender is asked again, in its turn, and one that may go on waits on. */
    @Test fun aWaitingSenderIsAskedAgainWhenWoken() =
        test {
            val q = DatagramSendQueue(1, 1000)
            fill(q, 1)
            var fits = true
            var asked = 0
            val limited = List(3) { waiting(q, it) { if (!fits) throw Over() } }
            val other = waiting(q, 10) { asked++ }
            q.wakeWaiting()
            kotlinx.coroutines.yield()
            assertTrue(limited.none { it.isCompleted })
            fits = false
            q.wakeWaiting()
            limited.forEach { assertFailsWith<Over> { it.await().getOrThrow() } }
            assertEquals(1, q.count.load(), "nothing of theirs was handed over")
            assertFalse(other.isCompleted)
            assertTrue(asked <= 4, "asked $asked times")
            send(q)
            other.await().getOrThrow()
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
                assertEquals(0, q.count.load())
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
                        if (!q.offer(d, DatagramPolicy.Reject, 3, 4L)) q.offerWaiting(d, 3, 4L) {}
                    }
                }
            }.awaitAll()
            loop.join() // it ends once all of them arrived
            assertEquals((0 until 16).associateWith { 300 }, got)
            assertTrue(most <= 8, "held at most $most")
            assertEquals(0, q.dropped)
        }

    /** However many streams come and go, all together hold four times a stream's bounds and one datagram a stream, no more. */
    @Test fun negative_theTotalHoldsWhateverStreamsComeAndGo() {
        for (maxBytes in listOf(1_000L, 25L)) { // the count decides, then the bytes: two datagrams a stream
            val q = DatagramSendQueue(4, maxBytes)
            val open = ArrayDeque<Long>()
            val rnd = Random(maxBytes)
            var most = 0L
            var mostBytes = 0L
            for (g in 1L..5_000L) {
                open.addLast(g)
                while (q.offer(numbered(1), DatagramPolicy.Reject, 3, g)) {}
                q.offer(numbered(1), DatagramPolicy.Reject, 3, open[rnd.nextInt(open.size)])
                if (rnd.nextBoolean()) q.applyCommands()
                most = maxOf(most, q.keptForTest.first)
                mostBytes = maxOf(mostBytes, q.keptForTest.second)
                assertTrue(q.queuedForTest(g) <= 4)
                if (open.size == 30) repeat(1 + rnd.nextInt(29)) { q.endGroup(open.removeFirst()) }
            }
            assertTrue(most <= 4 * 4 + 30, "$most datagrams")
            assertTrue(mostBytes <= 4 * maxBytes + 30 * 10, "$mostBytes bytes")
            assertTrue(if (maxBytes == 25L) mostBytes > 100 else most > 16, "the total was reached: $most, $mostBytes bytes")
            open.forEach { q.endGroup(it) }
            assertEquals(0, q.count.load())
            assertEquals(0L to 0L, q.keptForTest)
        }
    }

    /** With the total taken, a group that comes gets its part as datagrams leave: those above theirs are refused until then. */
    @Test fun theTotalIsSharedOutAsGroupsCome() = sharedOut(DatagramSendQueue(4, 100_000))

    /** As above, where the bytes bound it and not the count. */
    @Test fun theTotalOfBytesIsSharedOutAsGroupsCome() = sharedOut(DatagramSendQueue(100, 4 * 1100))

    /** [q] has room for 4 datagrams of 1100 bytes in a group, and for 16 in all. */
    private fun sharedOut(q: DatagramSendQueue) {
        val old = listOf(4L, 8L, 12L, 16L)
        val more = { g: Long -> while (q.offer(numbered(g.toInt(), 1100), DatagramPolicy.Reject, 3, g)) {} }
        old.forEach(more)
        assertEquals(16, q.count.load())
        val new = listOf(20L, 24L, 28L, 32L)
        repeat(40) {
            new.forEach(more)
            old.forEach(more)
            send(q, 1)
        }
        q.applyCommands()
        assertTrue(q.count.load() >= 15, "all but the last to leave is taken again: ${q.count.load()}")
        (old + new).forEach { assertTrue(q.queuedForTest(it) in 0..2, "group $it holds ${q.queuedForTest(it)}, of 16 for 8 groups") }
    }

    /** The total is full of datagrams that cannot leave: the senders of other groups go on all the same, one at a time. */
    @Test fun negative_aTotalFullOfStalledDatagramsStopsNobody() =
        test {
            val q = DatagramSendQueue(4, 1_000)
            val stalled = (1L..4L).map { 100 + it }
            for (g in stalled) repeat(4) { assertTrue(q.offer(numbered(99), DatagramPolicy.Reject, 7, g)) }
            assertEquals(16L, q.keptForTest.first)
            val senders =
                (1..8).map { n ->
                    async(start = CoroutineStart.UNDISPATCHED) {
                        repeat(20) { q.offerWaiting(numbered(n), 0, n.toLong()) {} }
                    }
                }
            // more urgent, so only theirs leave
            val sent = ArrayList<Int>()
            while (senders.any { !it.isCompleted } || sent.size < 160) {
                q.applyCommands()
                val one = Sink(1).also { q.onTransmit(it) }.numbers
                assertTrue(one.isNotEmpty() && one[0] != 99, "a sender waits with nothing of its own queued: ${sent.size} sent")
                sent += one
                kotlinx.coroutines.yield()
            }
            assertEquals((1..8).associateWith { 20 }, sent.groupingBy { it }.eachCount())
            assertEquals(listOf(4, 4, 4, 4), stalled.map { q.queuedForTest(it) })
        }

    /** The stream's end is known to the core before the queue learns of it: a packet built in between carries none of its datagrams. */
    @Test fun negative_aClosedStreamsDatagramNeverLeaves() {
        for (policy in listOf(DatagramPolicy.Reject, DatagramPolicy.DropOldest)) {
            var closed = -1L
            val q = DatagramSendQueue(16, 1_000) { it != closed }
            for (g in listOf(4L, 8L, DatagramSendQueue.NO_GROUP)) repeat(3) { q.offer(numbered(maxOf(g, 0L).toInt()), policy, 3, g) }
            q.applyCommands()
            closed = 4
            val sink = Sink()
            while (q.hasPending()) q.onTransmit(sink)
            assertEquals(listOf(0, 0, 0, 8, 8, 8), sink.numbers.sorted())
            assertEquals(3, q.dropped)
            assertEquals(0L to 0L, q.keptForTest)
        }
    }

    /** A first sender that found its group's admission just before the group, or the queue, ended: what it makes there is closed. */
    @Test fun negative_aFirstSenderAfterTheEndFindsNoOpenChannel() {
        for (closeAll in listOf(false, true)) {
            val q = DatagramSendQueue(4, 1_000)
            q.startGroup(4)
            val found = q.admissionForTest(4)!!
            if (closeAll) q.close() else q.endGroup(4)
            val keep = q.keepOf(found)
            val late = DatagramSendQueue.Cmd(numbered(1), DatagramPolicy.Reject, 3, 4)
            assertTrue(keep.channel.trySend(late).isClosed, "a datagram put here would wait for ever")
            assertTrue(keep.room.tryReceive().isClosed, "a sender that waits here would")
        }
    }

    /** Two hand-overs that come between the loop's reads of the group's two channels: the first one still leaves first. */
    @Test fun negative_aGroupsOrderHoldsForHandOversBetweenTheReads() {
        val q = DatagramSendQueue(8, 1_000)
        q.startGroup(4)
        var n = 0
        val a = q.admissionForTest(4)!!
        a.held.incrementAndFetch() // the first sender counted its datagram and has not handed it over yet
        a.betweenReadsForTest = {
            if (n == 0) {
                a.held.decrementAndFetch()
                for (policy in listOf(DatagramPolicy.Reject, DatagramPolicy.DropOldest)) q.offer(numbered(++n), policy, 3, 4)
            }
        }
        assertEquals(listOf(1, 2), send(q))
    }

    private fun ByteArray.number() = (0..3).fold(0) { a, i -> a or ((this[i].toInt() and 255) shl (8 * i)) }

    /**
     * Senders on several threads that are cancelled or told to end at random, groups that end, limits that change, against a
     * loop on one thread: a call that returned was sent exactly once (or dropped with its group), one that threw was not, and
     * no room is lost.
     */
    @Test fun aCallThatReturnedWasSentAndOneThatThrewWasNot() =
        test {
            var threwInAll = 0
            repeat(30) { seed ->
                val rnd = Random(seed)
                val q = DatagramSendQueue(1 + rnd.nextInt(6), if (rnd.nextBoolean()) 100 else 100_000)
                val ending = seed % 3 == 0
                val sent = HashMap<Int, Int>()
                val ids = AtomicInt(0)
                val done = AtomicInt(0)
                val loop =
                    launch(Dispatchers.Default) {
                        val r = Random(seed + 1000)
                        while (true) {
                            val last = done.load() == 1
                            val more =
                                q.drain {
                                    val s = Sink(r.nextInt(4)).also { q.onTransmit(it) }
                                    for (d in s.out) d.number().let { sent[it] = (sent[it] ?: 0) + 1 }
                                }
                            if (r.nextInt(20) == 0) q.wakeWaiting()
                            if (ending && r.nextInt(30) == 0) q.endGroup(4L * r.nextInt(3))
                            if (last && !more && q.count.load() == 0) break
                            kotlinx.coroutines.yield()
                        }
                    }
                val results =
                    List(8) { n ->
                        async(Dispatchers.Default) {
                            val r = Random(seed * 100 + n)
                            val returned = ArrayList<Int>()
                            val threw = ArrayList<Int>()
                            repeat(40) {
                                val id = ids.fetchAndAdd(1)
                                val data = ByteArray(4 + r.nextInt(50)) { if (it < 4) (id ushr (8 * it)).toByte() else 0 }
                                val group = if (r.nextInt(4) == 0) DatagramSendQueue.NO_GROUP else 4L * r.nextInt(3)
                                val urgency = r.nextInt(-1, 8)
                                val end = CompletableDeferred<Unit>()
                                val call =
                                    async(start = if (r.nextBoolean()) CoroutineStart.UNDISPATCHED else CoroutineStart.DEFAULT) {
                                        runCatching {
                                            if (!q.offer(data, DatagramPolicy.Reject, urgency, group)) {
                                                q.offerWaiting(data, urgency, group) { if (end.isCompleted) throw Over() }
                                            }
                                        }.isSuccess.also { (if (it) returned else threw).add(id) }
                                    }
                                when (r.nextInt(5)) {
                                    0 -> {
                                        call.cancel()
                                    }

                                    1 -> {
                                        end.complete(Unit)
                                        q.wakeWaiting()
                                    }
                                }
                                call.join()
                            }
                            returned to threw
                        }
                    }.awaitAll()
                done.store(1)
                loop.join()
                for (id in results.flatMap { it.first }) {
                    assertTrue(
                        sent[id] == 1 || (ending && sent[id] == null),
                        "seed $seed: $id, ${sent[id]}",
                    )
                }
                for (id in results.flatMap { it.second }) assertEquals(null, sent[id], "seed $seed: threw, yet sent: $id")
                assertEquals(0L to 0L, q.keptForTest, "seed $seed")
                assertEquals(0L, q.bytes.load())
                threwInAll += results.sumOf { it.second.size }
            }
            assertTrue(threwInAll > 100, "$threwInAll calls threw")
        }
}
