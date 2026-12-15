// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.recovery

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class GroupTableTest {
    private class Obj

    /**
     * [NO_GROUPS] is one table for every connection: it has no slots, so a user that forgot to make its own table fails at its
     * first pair instead of sharing one with every other connection; clearing it writes nothing.
     */
    @Test fun negative_theSharedEmptyTableRefusesEveryPair() {
        assertFailsWith<IllegalStateException> { NO_GROUPS.idOf(0, null) }
        assertFailsWith<IllegalStateException> { NO_GROUPS.idOf(3, Obj()) }
        assertFailsWith<IllegalStateException> { NO_GROUPS.find(0, null) }
        NO_GROUPS.clear()
        assertEquals(0, NO_GROUPS.size)
        assertEquals(0L, NO_GROUPS.probesForTest, "nothing probed, nothing written")
    }

    @Test fun pairsGetDenseIdsInFirstSeenOrderByKeyAndIdentity() {
        val t = GroupTable(initialIds = 1)
        val a = Obj()
        val b = Obj()
        assertEquals(0, t.idOf(7, a))
        assertTrue(t.lastWasNew)
        assertEquals(1, t.idOf(7, b), "another object of the same key")
        assertEquals(2, t.idOf(8, a), "the same object under another key")
        assertEquals(3, t.idOf(7, null))
        assertEquals(0, t.idOf(7, a))
        assertFalse(t.lastWasNew)
        assertEquals(3, t.idOf(7, null))
        assertEquals(4, t.size)
        assertEquals(8, t.key(2))
        assertEquals(b, t.obj(1))
        t.clear()
        assertEquals(0, t.size)
        assertEquals(0, t.idOf(8, a), "after a clear the ids start again")
        assertTrue(t.lastWasNew)
    }

    /** Objects with one hashCode and an equals that says equal (an application's controller may) still get their own ids: identity decides. */
    @Test fun collidingObjectsStayApart() {
        class Same : Any() {
            override fun hashCode(): Int = 42

            override fun equals(other: Any?): Boolean = true // never consulted: identity decides
        }
        val t = GroupTable()
        val objs = List(100) { Same() }
        for (i in objs.indices) assertEquals(i, t.idOf(1, objs[i]))
        for (i in objs.indices) assertEquals(i, t.idOf(1, objs[i]))
    }

    /** An object whose hashCode changes between two lookups (state in a data class) keeps its id: the table hashes identities. */
    @Test fun anObjectWhoseHashCodeChangesKeepsItsId() {
        class Moving : Any() {
            var calls = 0

            override fun hashCode(): Int = ++calls

            override fun equals(other: Any?): Boolean = other === this
        }
        val t = GroupTable()
        val m = Moving()
        val others = List(50) { Obj() }
        assertEquals(0, t.idOf(3, m))
        for (o in others) t.idOf(3, o)
        repeat(20) { assertEquals(0, t.idOf(3, m)) }
        assertEquals(51, t.size)
        assertEquals(0, m.calls, "never asked for its hashCode")
    }

    /** A hashCode that throws never reaches the table. */
    @Test fun negative_aThrowingHashCodeIsNeverCalled() {
        class Throwing : Any() {
            override fun hashCode(): Int = throw IllegalStateException("hashCode")

            override fun equals(other: Any?): Boolean = other === this
        }
        val t = GroupTable()
        val x = Throwing()
        assertEquals(0, t.idOf(1, x))
        assertEquals(0, t.idOf(1, x))
    }

    /** A peer's distinct paths and controllers cost a bounded number of probes each: the table stays at most half full. */
    @Test fun negative_probesStayLinearInThePairs() {
        val t = GroupTable()
        val n = 50_000
        for (i in 0 until n) t.idOf(i % 7, Obj())
        assertTrue(t.probesForTest <= 4L * n, "${t.probesForTest} probes for $n pairs")
        val before = t.probesForTest
        t.clear()
        for (i in 0 until n) t.idOf(i, null)
        assertTrue(t.probesForTest - before <= 4L * n, "${t.probesForTest - before} probes for $n keys")
    }

    @Test fun findGivesTheIdOfAPairWithoutGivingOne() {
        val t = GroupTable()
        val a = Obj()
        val b = Obj()
        assertEquals(-1, t.find(1, a))
        assertEquals(0, t.size)
        repeat(100) { t.idOf(it, if (it % 2 == 0) a else b) }
        assertEquals(0, t.find(0, a))
        assertEquals(51, t.find(51, b))
        assertEquals(-1, t.find(51, a), "same key, another object")
        assertEquals(-1, t.find(100, a))
        assertEquals(100, t.size)
        t.clear()
        assertEquals(-1, t.find(0, a))
    }
}
