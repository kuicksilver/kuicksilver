// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.kuicksilver.io.keptCause
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.io.Source
import kotlin.concurrent.Volatile

/**
 * The application's side of a body the pump writes into a [BodyChannel]. Only the message's end (FIN after its
 * DATA, the trailers decoded) closes that channel cleanly; a reset, a lost connection or a failed request cancels it with
 * the cause. That channel, as ktor-io's own, reports both as "closed for read" and lets `readAvailable` answer -1 for either, which an application
 * cannot tell from a complete body (0.2.0 release gate: a truncated download passed as complete). Here a body with a cause
 * is not at its end: `readBuffer` throws it, as does `awaitContent`, so `readAvailable` and every other ktor-io read fails
 * with the cause, the way `QuicStream.input` does. [closedCause] still tells why. A tunnel's bytes that came before its
 * connection was lost are read first, and the cause after them ([BodyChannel.lose]).
 *
 * [onCancel] runs when the application cancels the body: the stream is stopped there and then. The pump only notices a
 * cancelled channel at its next write, which a peer that pauses never brings, so the stream and its flow-control credit
 * stayed held until the peer sent more. It does not run for a reader that had all of the content ([isRead]) and only not
 * seen the end: nothing is left to stop.
 */
@OptIn(InternalAPI::class)
internal class BodyReadChannel(
    private val inner: ByteReadChannel,
    /**
     * The reader is about to be shown the body's failure (a server request is then over for the application). True when its
     * coroutine may have been cancelled for that: [awaitContent] then ends with the cancellation, not with the failure.
     * [readBuffer], which cannot tell whose coroutine reads, always throws the failure: a CancellationException would pass for the
     * reader's own where the reader was not cancelled, and an empty buffer for the end of the body.
     */
    private val onFailureSeen: () -> Boolean = { false },
    /** The reader has all of the content already ([BodyChannel.isReadWhole]). */
    private val isRead: () -> Boolean = { false },
    /** The whole message is here, read or not. */
    private val isHere: () -> Boolean = { false },
    private val onCancel: () -> Unit = {},
) : ByteReadChannel {
    @Volatile private var cancelledRead = false

    /** The whole message was here when the reader cancelled the body, which has a cause from then on and tells no more. */
    @Volatile internal var cancelledHere = false
        private set

    /** The reader had all of the content, also when it cancelled the body after that. */
    val readWhole: Boolean get() = cancelledRead || isRead()

    /** Tests: the body's pump waits for its reader. */
    internal val pumpWaitsForTest: Boolean get() = runCatching { !(inner as BodyChannel).hasRoom() }.getOrDefault(false)

    override val closedCause: Throwable? get() = inner.closedCause?.also { onFailureSeen() }

    // in this order: a failure that lands between the two reads is then seen as a failure, never as a clean end
    override val isClosedForRead: Boolean get() = inner.isClosedForRead && inner.closedCause == null

    override val readBuffer: Source get() {
        inner.closedCause?.let {
            onFailureSeen()
            throw it
        }
        return try {
            inner.readBuffer
        } catch (e: Throwable) {
            onFailureSeen() // failed since the look above
            throw e
        }
    }

    override suspend fun awaitContent(min: Int): Boolean =
        try {
            inner.awaitContent(min)
        } catch (e: Throwable) {
            if (inner.closedCause != null && onFailureSeen()) currentCoroutineContext().ensureActive()
            throw e
        }

    override fun cancel(cause: Throwable?) {
        val read = readWhole
        if (isHere()) cancelledHere = true
        cancelledRead = read // the body has a cause from here on, and tells no more
        if (read) (inner as? BodyChannel)?.readerDone = true // before the cause: the pump may be between two bytes of it
        inner.cancel(keptCause(cause)) // a call's or a job's own cancellation too (keptCause)
        if (!read) onCancel()
    }
}
