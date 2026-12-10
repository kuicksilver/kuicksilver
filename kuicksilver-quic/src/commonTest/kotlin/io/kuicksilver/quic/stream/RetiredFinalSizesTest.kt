// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.stream

import kotlin.test.Test
import kotlin.test.assertEquals

/** The bounded record of retired streams' final sizes (RFC 9000 section 4.5). */
class RetiredFinalSizesTest {
    @Test fun keepsTheFinalSizeOfEachRetiredStream() {
        val r = RetiredFinalSizes()
        assertEquals(-1, r.finalSizeOf(0), "nothing retired yet")
        assertEquals(0, r.size)
        for (i in 0 until 20L) r.add(i * 4, 100 + i)
        assertEquals(20, r.size)
        for (i in 0 until 20L) assertEquals(100 + i, r.finalSizeOf(i * 4))
        assertEquals(-1, r.finalSizeOf(2), "a stream that was not retired")
        r.add(1000, 0)
        assertEquals(0, r.finalSizeOf(1000), "a final size of zero is a final size")
    }

    /** At the bound the oldest record makes room for the newest, at every position of the ring. */
    @Test fun negative_keepsNoMoreThanItsBoundAndForgetsTheOldestFirst() {
        val r = RetiredFinalSizes()
        val total = RetiredFinalSizes.MAX * 3 + 5
        for (i in 0 until total.toLong()) {
            r.add(i, i + 7)
            assertEquals(minOf(i + 1, RetiredFinalSizes.MAX.toLong()), r.size.toLong())
            val oldestKept = maxOf(0, i - RetiredFinalSizes.MAX + 1)
            assertEquals(oldestKept + 7, r.finalSizeOf(oldestKept), "after $i: the oldest kept")
            assertEquals(i + 7, r.finalSizeOf(i), "after $i: the newest")
            if (oldestKept > 0) assertEquals(-1, r.finalSizeOf(oldestKept - 1), "after $i: the one before the oldest kept is gone")
        }
    }

    /** Streams whose IDs are used again are forgotten; the rest keep their order of age. */
    @Test fun negative_removedStreamsAreForgottenAndTheRestKeepTheirAge() {
        for (filled in intArrayOf(5, RetiredFinalSizes.MAX, RetiredFinalSizes.MAX + 13)) {
            val r = RetiredFinalSizes()
            for (i in 0 until filled.toLong()) r.add(i, i)
            r.removeIf { it % 2 == 0L }
            val first = maxOf(0, filled - RetiredFinalSizes.MAX).toLong()
            for (i in first until filled) assertEquals(if (i % 2 == 0L) -1L else i, r.finalSizeOf(i), "$filled added, stream $i")
            val kept = (first until filled).count { it % 2 != 0L }
            assertEquals(kept, r.size)
            // the ring goes on from there: filling it again evicts the oldest kept record first
            for (i in 0 until (RetiredFinalSizes.MAX - kept).toLong()) r.add(10_000 + i, 1)
            assertEquals(RetiredFinalSizes.MAX, r.size)
            val oldest = (first until filled).first { it % 2 != 0L }
            assertEquals(oldest, r.finalSizeOf(oldest), "$filled added: the oldest is still there at the bound")
            r.add(20_000, 2)
            assertEquals(-1, r.finalSizeOf(oldest), "$filled added: and goes first")
            assertEquals(2, r.finalSizeOf(20_000))
        }
    }

    @Test fun negative_removingEverythingLeavesAnEmptyRecordThatStillWorks() {
        val r = RetiredFinalSizes()
        r.removeIf { true }
        for (i in 0 until 100L) r.add(i, i)
        r.removeIf { true }
        assertEquals(0, r.size)
        assertEquals(-1, r.finalSizeOf(99))
        r.add(5, 9)
        assertEquals(9, r.finalSizeOf(5))
    }
}
