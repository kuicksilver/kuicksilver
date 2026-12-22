// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.webtransport

import io.kuicksilver.http3.Capsule
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** The flow-control capsules a session has yet to send ([WtCapsulesOut]): one of each type, the latest, in line. */
class WtCapsulesOutTest {
    private fun WtCapsulesOut.put(
        type: Long,
        value: Long,
    ) = put(WtFlow.capsule(type, value))

    private fun of(c: Capsule?): Pair<Long, Long?>? = c?.let { it.type to WtFlow.valueOf(it) }

    @Test fun negative_oneCapsulePerTypeWaitsHoweverManyArePut() =
        runBlocking {
            val q = WtCapsulesOut()
            for (v in 1L..10_000L) for (t in WtFlow.CAPSULES) q.put(t, v)
            assertEquals(WtFlow.CAPSULES.size, q.sizeForTest)
            val taken = List(WtFlow.CAPSULES.size) { of(q.take()) }
            assertEquals(WtFlow.CAPSULES.map { it to 10_000L }.toSet(), taken.toSet<Pair<Long, Long?>?>())
            assertEquals(0, q.sizeForTest)
        }

    /** A type whose value keeps moving never goes behind one that came later, and none waits for good. */
    @Test fun negative_aReplacedCapsuleKeepsItsPlace() =
        runBlocking {
            val q = WtCapsulesOut()
            q.put(WtFlow.DATA_BLOCKED, 1)
            q.put(WtFlow.MAX_DATA, 100)
            q.put(WtFlow.DATA_BLOCKED, 2)
            assertEquals(WtFlow.DATA_BLOCKED to 2L, of(q.take()))
            q.put(WtFlow.DATA_BLOCKED, 3) // taken before: at the end of the line again
            assertEquals(WtFlow.MAX_DATA to 100L, of(q.take()))
            assertEquals(WtFlow.DATA_BLOCKED to 3L, of(q.take()))
        }

    /** A taker cancelled while it waits took nothing: the capsule put next is there for the next taker. */
    @Test fun negative_aCancelledTakerLosesNothing() =
        runBlocking {
            val q = WtCapsulesOut()
            val waiting = async(start = CoroutineStart.UNDISPATCHED) { q.take() }
            q.put(WtFlow.MAX_DATA, 7) // the taker is woken, and cancelled before it runs
            waiting.cancelAndJoin()
            assertEquals(WtFlow.MAX_DATA to 7L, of(q.take()))
        }

    @Test fun negative_nothingWaitsOrGoesOnceClosed() =
        runBlocking {
            val q = WtCapsulesOut()
            val waiting = async(start = CoroutineStart.UNDISPATCHED) { q.take() }
            q.close()
            assertNull(waiting.await())
            q.put(WtFlow.MAX_DATA, 7)
            assertEquals(0, q.sizeForTest)
            assertNull(q.take())
        }
}
