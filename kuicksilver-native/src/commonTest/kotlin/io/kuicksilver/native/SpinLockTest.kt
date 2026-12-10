// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.native

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** The library's one spin lock: sections exclude each other, and a section that throws releases it. */
class SpinLockTest {
    @Test fun aSectionReturnsItsValue() {
        val lock = SpinLock()
        assertEquals(7, lock.withLock { 7 })
        assertEquals("again", lock.withLock { "again" }, "released after the first section")
    }

    @Test fun aSectionThatThrowsReleasesTheLock() {
        val lock = SpinLock()
        assertFailsWith<IllegalStateException> { lock.withLock { error("inside") } }
        assertEquals(1, lock.withLock { 1 }, "a second section would spin for ever on a lock left held")
    }

    @Test fun aNonLocalReturnReleasesTheLock() {
        val lock = SpinLock()

        fun leave(): Int {
            lock.withLock { return 3 }
        }
        assertEquals(3, leave())
        assertEquals(4, lock.withLock { 4 })
    }

    /** A count kept in a plain field, changed only under the lock by several threads: no update is lost. */
    @Test fun sectionsExcludeEachOther() =
        runBlocking {
            val lock = SpinLock()
            var count = 0L
            val inside = IntArray(1)
            var overlaps = 0
            val workers =
                List(WORKERS) {
                    launch(Dispatchers.Default) {
                        repeat(ROUNDS) {
                            lock.withLock {
                                if (inside[0]++ != 0) overlaps++
                                count++
                                inside[0]--
                            }
                        }
                    }
                }
            workers.joinAll()
            assertEquals(0, overlaps, "two sections ran at once")
            assertEquals(WORKERS.toLong() * ROUNDS, lock.withLock { count })
        }

    private companion object {
        const val WORKERS = 4
        const val ROUNDS = 50_000
    }
}
