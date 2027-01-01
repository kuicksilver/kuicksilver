// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.kuicksilver.io.keptCause
import kotlinx.coroutines.yield
import kotlinx.io.Buffer
import kotlinx.io.Source
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/** A request body that has [longer] or fewer bytes than the Content-Length it goes out with ([declared]). */
internal fun bodyLengthMismatch(
    longer: Boolean,
    declared: Long,
) = IllegalStateException("The request body has ${if (longer) "more" else "fewer"} bytes than its Content-Length $declared")

/**
 * One wait for content of a request body whose buffer is empty: false once the body is closed with nothing left to read
 * (cleanly or not: its closedCause tells), else true, and the caller looks at the buffer again. What the wait itself
 * returned says neither: a channel of the application's may return true with nothing there, closed in that wait or still
 * open, or false while it is open.
 */
@OptIn(InternalAPI::class)
internal suspend fun ByteReadChannel.awaitMore(): Boolean {
    awaitContent()
    if (!readBuffer.exhausted()) return true
    if (isClosedForRead) return false
    yield() // whoever gives the content may need this thread
    return true
}

/**
 * A request body held to the `content-length` it was sent with ([declared]), for a sender that takes a channel and ends
 * the message where the channel ends (HTTP/2): exactly [declared] bytes of [delegate] are handed on. A [delegate] that
 * ends before them, or has a byte after them, ends this channel failed with [bodyLengthMismatch], never cleanly, so the
 * sender resets the stream instead of ending it (RFC 9113 section 8.1.1: a request whose content-length does not equal
 * the sum of its DATA payloads is malformed) and no byte past the declared length goes out; a [delegate] with more is
 * cancelled, so a producer waiting for room in it ends too. HTTP/1.1 and HTTP/3 make the same check where they write
 * the body.
 *
 * Read by one coroutine, the sender; [cancel] may come from any thread.
 */
@OptIn(InternalAPI::class, ExperimentalAtomicApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)
internal class DeclaredLengthBody(
    private val delegate: ByteReadChannel,
    private val declared: Long,
) : ByteReadChannel {
    private val buffer = Buffer()

    /** The bytes of [delegate] handed on so far (the sender's). */
    private var taken = 0L

    /** The mismatch, or the first [cancel]'s cause: set once. */
    private val failure = AtomicReference<Throwable?>(null)

    private fun fail(e: Throwable): Throwable {
        failure.compareAndSet(null, e)
        return failure.load() ?: e
    }

    /** [delegate] ended cleanly before [declared] bytes: the failure it ends this channel with, else null. */
    private fun endedShort(): Throwable? =
        if (taken < declared && delegate.isClosedForRead && delegate.closedCause == null) {
            fail(bodyLengthMismatch(longer = false, declared))
        } else {
            null
        }

    // a sender that asks whether the body ended cleanly (to end the message on its last bytes) gets the mismatch here, not
    // only at its next read
    override val closedCause: Throwable? get() = failure.load() ?: delegate.closedCause ?: endedShort()
    override val isClosedForRead: Boolean get() = failure.load() != null || (buffer.exhausted() && delegate.isClosedForRead)
    override val readBuffer: Source get() {
        failure.load()?.let { throw it }
        return buffer
    }

    override suspend fun awaitContent(min: Int): Boolean {
        while (buffer.size < min) {
            failure.load()?.let { throw it }
            val from = delegate.readBuffer
            if (from.exhausted()) {
                // looked at again: a wait that brought nothing is neither a byte past the length nor the end
                if (delegate.awaitMore()) continue
                closedCause?.let { throw it }
                return false
            }
            if (taken == declared) {
                // a byte past the declared length: never handed on
                val e = fail(bodyLengthMismatch(longer = true, declared))
                delegate.cancel(e)
                throw e
            }
            taken += from.readAtMostTo(buffer, minOf(declared - taken, maxOf(STEP, min - buffer.size)))
        }
        return true
    }

    override fun cancel(cause: Throwable?) {
        fail(cause ?: kotlinx.io.IOException("the request body was cancelled"))
        delegate.cancel(keptCause(cause))
    }

    private companion object {
        const val STEP = 16L * 1024
    }
}
