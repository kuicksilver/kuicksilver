// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.kuicksilver.http3.Http3Settings
import io.kuicksilver.http3.http3Settings
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame
import kotlin.test.assertTrue

class QpackRuntimeTest {
    private val fields = listOf(":method" to "GET", "user-agent" to "kuicksilver-test/1.0 (dynamic table)")

    /**
     * The encoder stream's credit (RFC 9204 section 2.1.3) costs a hop onto the transport's loop: it is asked only when the
     * peer's table capacity allows an insert at all, so a static-only connection (the default) never asks.
     */
    @Test fun encoderCreditIsAskedOnlyWhenAnInsertIsPossible() =
        runTest {
            var asked = 0
            val q =
                QpackRuntime(Http3Settings.Default, { CompletableDeferred(Unit) }, {}) {
                    asked++
                    Long.MAX_VALUE
                }
            repeat(3) { q.encode(0, fields) }
            assertEquals(0, asked, "static only: no credit asked")
            q.onPeerSettings(4096, 16)
            q.encode(4, fields)
            assertEquals(1, asked)
        }

    private val dyn = http3Settings { qpack { enableDynamicTable() } }

    /** A runtime whose encoder-stream bytes land in [taken], each answered with the deferred [written] gives. */
    private fun runtime(
        taken: MutableList<ByteArray>,
        written: () -> Deferred<Unit>,
    ) = QpackRuntime(
        dyn,
        {
            taken += it
            written()
        },
        {},
    ) { Long.MAX_VALUE }

    /**
     * An encode hands its inserts' instructions over in the step that makes the inserts, and only then waits for them to
     * be written: cancelled in that wait, it has lost nothing, and the lock is free, so the next encode neither waits for
     * the first one's write nor finds the table ahead of the instructions handed over (RFC 9204 section 3.2.4).
     */
    @Test fun negative_anEncodeCancelledWhileItsInstructionsWaitHasHandedThemOver() =
        runTest {
            val taken = ArrayList<ByteArray>()
            var written: Deferred<Unit> = CompletableDeferred(Unit)
            val q = runtime(taken) { written }
            q.onPeerSettings(4096, 16)
            val before = taken.size
            written = CompletableDeferred() // never written while the test looks
            val first = launch(start = CoroutineStart.UNDISPATCHED) { q.encode(0, fields) }
            assertTrue(taken.size > before, "the instructions were handed over before the wait")
            assertTrue(first.isActive, "the caller waits for them to be written")
            val inserts = q.encoderInserts
            assertTrue(inserts > 0)
            first.cancel()
            first.join()
            assertEquals(inserts, q.encoderInserts, "the table keeps the inserts whose instructions were handed over")
            written = CompletableDeferred(Unit)
            q.encode(4, fields) // not held up by the cancelled caller
        }

    /** Instructions that could not be written fail the encode that made them with that reason, as its own write did. */
    @Test fun negative_anEncodeWhoseInstructionsWereNotWrittenFailsWithTheirReason() =
        runTest {
            val reason = IllegalStateException("the encoder stream is gone")
            val q = runtime(ArrayList()) { CompletableDeferred<Unit>().also { it.completeExceptionally(reason) } }
            q.onPeerSettings(4096, 16)
            val e = assertFailsWith<IllegalStateException> { q.encode(0, fields) }
            assertSame(
                reason,
                generateSequence<Throwable>(e) {
                    it.cause
                }.last { it.message == reason.message },
            ) // coroutines may hand over a copy, the reason its cause
        }
}
