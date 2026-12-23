// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.kuicksilver.io.keptCause
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.io.IOException
import kotlinx.io.Source

/**
 * The channel a request's body is read from ([delegate]) for a sender of [call]: a CancellationException the body ended
 * with while neither the call nor the sender was cancelled (a `withTimeout` in its writer, a channel its producer
 * cancelled) is the body's failure and comes out as an [IOException] with it as the cause, as over HTTP/3. Handed on as it
 * is, it reads as the caller's own cancellation. Once the call is cancelled its cancellation goes on as it is.
 *
 * Read by one coroutine, the sender; [cancel] may come from any thread.
 */
@OptIn(InternalAPI::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)
internal class RequestBodySource(
    private val delegate: ByteReadChannel,
    private val call: Job?,
) : ByteReadChannel {
    private fun failure(e: Throwable): Throwable =
        if (e is CancellationException && call?.isActive != false) IOException("the request's body was cancelled: ${e.message}", e) else e

    override val closedCause: Throwable? get() = delegate.closedCause?.let(::failure)
    override val isClosedForRead: Boolean get() = delegate.isClosedForRead
    override val readBuffer: Source get() =
        try {
            delegate.readBuffer
        } catch (e: CancellationException) {
            throw failure(e)
        }

    override suspend fun awaitContent(min: Int): Boolean =
        try {
            delegate.awaitContent(min)
        } catch (e: CancellationException) {
            throw if (currentCoroutineContext().isActive) failure(e) else e
        }

    override fun cancel(cause: Throwable?) = delegate.cancel(keptCause(cause))
}
