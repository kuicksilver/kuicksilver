// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testkit

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/** The bad network of a seed: the same every time, and bad in each way it is meant to be. */
class SeededPathTest {
    /** What arrives of [N] datagrams to each of two addresses, in its order and with its time. */
    private fun arrivals(seed: Long): List<String> {
        val got = ArrayList<String>()
        virtualTest {
            val path = SeededPath(this, seed)
            for (i in 0 until N) for (to in listOf("a", "b")) path.convey(to) { got += "$to$i at $elapsed" }
            awaitUntil("all are there") { got.size == 2 * N - path.lost + path.doubled }
            assertTrue(path.lost in 1..N / 4 && path.doubled > 0 && path.overtaken > 0, "${path.lost} ${path.doubled} ${path.overtaken}")
        }
        return got
    }

    @Test fun aSeedRepeatsItsLossesItsTimesAndItsOrder() {
        assertEquals(arrivals(5), arrivals(5))
        assertNotEquals(arrivals(5), arrivals(6))
    }

    /** The two directions do not share their fate. */
    @Test fun eachAddressHasItsOwn() {
        val (a, b) = arrivals(5).partition { it[0] == 'a' }
        assertNotEquals(a.map { it.drop(1) }, b.map { it.drop(1) })
    }

    private companion object {
        const val N = 200
    }
}
