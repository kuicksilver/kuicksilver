// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.native

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * [SharedMap] and [sharedSnapshot]: snapshots that several threads copy, iterate and replace at once. On Kotlin/Native a
 * snapshot whose views were not made before it was shared crashed the process when two threads copied it together
 * (SIGSEGV in `HashMap.putAll`); the threads here start behind one gate so that they meet in the same snapshot.
 */
class SharedMapTest {
    /** Runs [body] for each of [THREADS] workers on [Dispatchers.Default], all released together. */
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

    @Test fun putsAndRemovesOnEightThreadsAtOnceKeepEveryKey() {
        val m = SharedMap<Int, Int>()
        together { w ->
            repeat(CHURN) { i ->
                m.update { it + (w to i) }
                check(m.load()[w] == i) { "worker $w lost its entry" }
                m.update { it - w }
            }
            m.update { it + (w to -1) }
        }
        assertEquals((0 until THREADS).associateWith { -1 }, m.load(), "each worker's last entry, nothing else")
    }

    @Test fun snapshotsCopiedAndIteratedOnEightThreadsAtOnceStayWhole() {
        val m = SharedMap((0 until 16).associateWith { it })
        together { w ->
            repeat(CHURN) {
                val now = m.load()
                check(now.entries.sumOf { it.key - it.value } == 0) { "a whole snapshot" }
                check(now.keys.size == now.values.size) { "views of one map" }
                check(now.filter { it.key == w }.size == 1)
                m.update { s -> LinkedHashMap(s).also { it[w] = w } }
            }
        }
        assertEquals((0 until 16).associateWith { it }, m.load())
    }

    @Test fun compareAndSetPublishesOnlyOverTheSnapshotItWasGiven() {
        val m = SharedMap(mapOf("a" to 1))
        val first = m.load()
        assertTrue(m.compareAndSet(first, first + ("b" to 2)))
        assertFalse(m.compareAndSet(first, first + ("c" to 3)), "a stale snapshot")
        assertEquals(mapOf("a" to 1, "b" to 2), m.load())
        val before = m.load()
        assertSame(before, m.exchange(emptyMap()), "exchange returns what it replaced")
        assertTrue(m.load().isEmpty())
        var calls = 0
        m.update {
            calls++
            if (calls == 1) assertTrue(m.compareAndSet(it, it + ("x" to 0)), "another thread's change meanwhile")
            it + ("y" to calls)
        }
        assertEquals(mapOf("x" to 0, "y" to 2), m.load(), "the transform ran again over the newer snapshot")
    }

    @Test fun sharedSnapshotReturnsTheMapItself() {
        val fresh = linkedMapOf(1 to "one", 2 to "two")
        assertSame(fresh, fresh.sharedSnapshot())
        val empty = emptyMap<Int, String>()
        assertSame(empty, empty.sharedSnapshot())
    }

    /** Fresh maps, each made shareable before all threads copy it at once: without [sharedSnapshot] this crashed 5 of 5. */
    @Test fun freshMapsMadeShareableAreCopiedOnEightThreadsAtOnce() =
        repeat(ROUNDS) {
            val shared = Array(MAPS) { r -> LinkedHashMap<Int, Int>().apply { repeat(4) { put(r * 4 + it, it) } }.sharedSnapshot() }
            together {
                var sum = 0
                for (m in shared) sum += LinkedHashMap(m).size
                check(sum == MAPS * 4)
            }
        }

    /**
     * Sets need no such step: Kotlin/Native's HashSet iterates its map's keys without a view, so copies of a fresh set on all
     * threads at once read only what was published with it.
     */
    @Test fun freshSetsAreCopiedOnEightThreadsAtOnce() =
        repeat(ROUNDS) {
            val shared = Array(MAPS) { r -> LinkedHashSet<Int>().apply { repeat(4) { add(r * 4 + it) } } }
            together {
                var sum = 0
                for (s in shared) sum += (s + -1).size + (s - (s.first())).size
                check(sum == MAPS * 8)
            }
        }

    private companion object {
        const val THREADS = 8

        /** Changes per worker: a few seconds of copies racing on the slowest CI runner. */
        const val CHURN = 5_000

        /** Rounds of [MAPS] fresh maps (or sets) each copied by every worker. */
        const val ROUNDS = 10
        const val MAPS = 20_000
    }
}
