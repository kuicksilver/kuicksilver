// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client.h1

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.kuicksilver.io.keptCause
import kotlinx.io.Source

/**
 * The application's side of an HTTP/1.1 response body, which the engine's parser writes into a ktor-io `ByteChannel`
 * ([inner]): only the body's framed end (its Content-Length, its last chunk, the close that delimits it) closes that
 * channel cleanly; a cut body, a lost connection or a cancelled call fails it with the cause. ktor-io reports both as
 * "closed for read", and `readAvailable` answers -1 for either when the failure came before the read (it throws only for
 * a reader that was waiting for content at that moment): a reader in another coroutine than its cancelled call that was
 * between two reads took the cut body for a complete one (RFC 9112 section 8, RFC 9110 section 6.1; CI 20, API 24). Here a
 * body with a cause is not at its end: `readBuffer` throws it, so every ktor-io read fails with it, as the HTTP/2 and
 * HTTP/3 bodies do (`H2BodyChannel`, `BodyReadChannel`). [closedCause] still tells why.
 */
@OptIn(InternalAPI::class)
internal class H1ResponseBody(
    private val inner: ByteReadChannel,
) : ByteReadChannel {
    override val closedCause: Throwable? get() = inner.closedCause

    // in this order: a failure that lands between the two reads is then seen as a failure, never as a clean end
    override val isClosedForRead: Boolean get() = inner.isClosedForRead && inner.closedCause == null

    override val readBuffer: Source get() {
        inner.closedCause?.let { throw it }
        return inner.readBuffer
    }

    override suspend fun awaitContent(min: Int): Boolean = inner.awaitContent(min)

    override fun cancel(cause: Throwable?) {
        inner.cancel(keptCause(cause)) // a call's or a job's own cancellation too (keptCause)
    }
}
