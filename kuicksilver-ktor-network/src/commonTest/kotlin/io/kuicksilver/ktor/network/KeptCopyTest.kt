// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.toByteArray
import io.ktor.utils.io.writeStringUtf8
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CopyableThrowable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * [copyToKeepingCause] on its own: ktor-io's `copyTo` except that the failure it ends both channels with is kept. Run with
 * `-Pkuicksilver.test.jvmArgs=-Dkotlinx.coroutines.debug=off` for ktor-io's drop of a job's own cancellation (Android); in
 * the debug mode the copy of the cause that ktor-io hands on is refused by its type.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class KeptCopyTest {
    private fun assertKept(
        cause: Throwable?,
        what: String,
    ) {
        assertIs<CancellationException>(cause, "$what: the cause")
        assertFalse(cause is CopyableThrowable<*>, "$what: a cause re-created through createCopy(), null outside the debug mode: $cause")
    }

    private fun causes(t: Throwable?): List<Throwable> = generateSequence(t) { it.cause }.take(8).toList()

    /** A copy cancelled with its job while it waits for the source fails both channels with the kept cancellation. */
    @Test fun negative_aCopyCancelledWithItsJobFailsBothChannelsWithTheKeptCause() =
        runTest {
            val source = ByteChannel()
            val out = ByteChannel()
            source.writeStringUtf8("hello")
            source.flush()
            val job = Job()
            val copy = CoroutineScope(coroutineContext + job).async { source.copyToKeepingCause(out, 10) }
            val b = ByteArray(5)
            var at = 0
            while (at < 5) at += out.readAvailable(b, at, 5 - at)
            testScheduler.runCurrent() // the copy waits for the rest
            job.cancel()
            job.join()
            assertTrue(copy.isCancelled, "the copy's own failure is its job's cancellation")
            assertKept(out.closedCause, "the copy's output")
            assertKept(source.closedCause, "the copy's source")
        }

    /** A wait that brought nothing on an open channel leaves the thread to the one that gives the content, and ends nothing. */
    @Test fun aCopyThatIsWokenForNothingGoesOn() =
        runTest {
            val content = ByteChannel()
            var waits = 0
            val source =
                object : ByteReadChannel by content {
                    override suspend fun awaitContent(min: Int): Boolean {
                        check(++waits < 1_000) { "the copy kept the thread" }
                        return true
                    }
                }
            val out = ByteChannel()
            launch {
                content.writeStringUtf8("hello")
                content.flushAndClose()
            }
            assertEquals(5L, source.copyToKeepingCause(out))
            out.flushAndClose()
            assertEquals("hello", out.toByteArray().decodeToString())
        }

    /** The copy stops at its limit and at the source's clean end, [out] left open; a source's failure fails [out] as it is. */
    @Test fun aCopyStopsAtItsLimitAndHandsASourcesFailureOn() =
        runTest {
            val source = ByteChannel()
            val out = ByteChannel()
            source.writeStringUtf8("hello, world")
            source.flush()
            assertEquals(5L, source.copyToKeepingCause(out, 5), "up to the limit")
            assertFalse(out.isClosedForWrite, "the output stays open")
            source.flushAndClose()
            assertEquals(7L, source.copyToKeepingCause(out), "up to the source's end")
            val failing = ByteChannel()
            val failure = IOException("reset")
            val copy = CoroutineScope(coroutineContext + Job()).async { failing.copyToKeepingCause(out) }
            testScheduler.runCurrent()
            failing.cancel(failure)
            val thrown = runCatching { copy.await() }.exceptionOrNull()
            assertTrue(failure in causes(thrown), "the source's failure is the copy's: $thrown")
            assertTrue(failure in causes(out.closedCause), "the output fails with the source's failure: ${out.closedCause}")
        }
}
