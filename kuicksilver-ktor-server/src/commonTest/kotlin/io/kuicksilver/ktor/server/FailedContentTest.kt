// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeStringUtf8
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlinx.io.Source
import kotlinx.io.readString
import kotlinx.io.writeString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** [failureIsNoEnd] on its own, and the copy of a response's content through it ([copyContentFrom]). */
class FailedContentTest {
    /** A channel whose failure lands right after its cause was first read: the moment between the view's two reads. */
    @OptIn(InternalAPI::class)
    private class FailsAfterFirstCauseRead : ByteReadChannel {
        private var failed = false

        override val closedCause: Throwable?
            get() = (if (failed) IOException("cut") else null).also { failed = true }

        override val isClosedForRead: Boolean get() = failed // as ktor-io's ByteChannel: failed is "closed for read"
        override val readBuffer: Source = Buffer()

        override suspend fun awaitContent(min: Int): Boolean = false

        override fun cancel(cause: Throwable?) {}
    }

    /** A failure between the view's reads of the cause and of the state was taken for a clean end. */
    @Test fun negative_aFailureBetweenTheReadsIsNoEnd() {
        assertFalse(FailsAfterFirstCauseRead().failureIsNoEnd().isClosedForRead)
    }

    /**
     * A channel cancelled together with its reader's call, as a `writer {}` of the call's scope is: the first look at its
     * state finds both cancelled.
     */
    @OptIn(InternalAPI::class)
    private class CancelledWithTheReader : ByteReadChannel {
        var reader: Job? = null
        private var cause: Throwable? = null

        private fun land() {
            if (cause == null) {
                reader?.cancel()
                cause = CancellationException("the writer was cancelled with the call")
            }
        }

        override val closedCause: Throwable? get() {
            land()
            return cause
        }
        override val isClosedForRead: Boolean get() {
            land()
            return true
        }
        override val readBuffer: Source get() = throw cause!!

        override suspend fun awaitContent(min: Int): Boolean = throw cause!!

        override fun cancel(cause: Throwable?) {}
    }

    /** The call's own cancellation ends the copy as a cancellation, not as the IOException of a failed channel (an error). */
    @Test fun negative_aCancelledCallEndsTheCopyWithItsCancellation() =
        runTest {
            val content = CancelledWithTheReader()
            val ended = CompletableDeferred<Throwable>()
            launch {
                content.reader = coroutineContext.job
                try {
                    ByteChannel().copyContentFrom(content, null)
                } catch (e: Throwable) {
                    ended.complete(e)
                    throw e
                }
            }.join()
            val e = ended.await()
            assertTrue(e is CancellationException, "the copy ended with ${e.stackTraceToString()}")
        }

    /**
     * Content cancelled by somebody else (its producer's job) once it gave its whole declared length leaves the response
     * complete, whether that came before the look for bytes past the length or while the look waits.
     */
    @Test fun negative_contentCancelledAfterItsWholeLengthIsAWholeResponse() =
        runTest {
            for (whileItWaits in listOf(false, true)) {
                val content = ByteChannel()
                content.writeStringUtf8("hello")
                content.flush()
                val response = ByteChannel()
                val copy = async(start = CoroutineStart.UNDISPATCHED) { response.copyContentFrom(content, 5) }
                if (whileItWaits) testScheduler.runCurrent()
                assertFalse(copy.isCompleted)
                content.cancel(CancellationException("the producer was cancelled"))
                copy.await()
                assertNull(response.closedCause)
                response.flushAndClose()
                assertEquals("hello", response.readBuffer().readString())
            }
        }

    /** A channel cancelled by somebody else right after its cause was first read: the moment between the view's two reads. */
    @OptIn(InternalAPI::class)
    private class CancelledAfterACauseRead(
        /** The look at the cause that is the last to find none. */
        private val looks: Int,
        text: String,
    ) : ByteReadChannel {
        private val bytes = Buffer().apply { writeString(text) }
        private var seen = 0
        private val cause: Throwable? get() = if (seen > looks) CancellationException("the producer was cancelled") else null

        override val closedCause: Throwable?
            get() = cause.also { seen++ }
        override val isClosedForRead: Boolean get() = cause != null
        override val readBuffer: Source get() {
            cause?.let { throw it }
            return bytes
        }

        override suspend fun awaitContent(min: Int): Boolean {
            cause?.let { throw it }
            return !bytes.exhausted()
        }

        override fun cancel(cause: Throwable?) {}
    }

    /** The reader's own coroutine is not cancelled then: at any look, its read fails as at any failed channel. */
    @OptIn(InternalAPI::class)
    @Test
    fun negative_aCancellationBetweenTheReadsIsAFailedChannels() =
        runTest {
            assertFailsWith<IOException> { CancelledAfterACauseRead(0, "").failureIsNoEnd().readBuffer }
            for (looks in 0..12) {
                val copy = runCatching { ByteChannel().copyContentFrom(CancelledAfterACauseRead(looks, "hello"), 5) }
                val failure = copy.exceptionOrNull()
                assertTrue(failure == null || failure is IOException, "after $looks looks: ${failure?.stackTraceToString()}")
            }
        }
}
