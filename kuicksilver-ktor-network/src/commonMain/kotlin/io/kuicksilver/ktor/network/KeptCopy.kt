// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.availableForRead
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.io.keptCause
import kotlinx.coroutines.yield

/**
 * ktor-io's `copyTo(out, limit)` whose failure is kept ([keptCause]): copies up to [limit] bytes of this channel into
 * [out], each piece flushed as it arrives, and returns how many it copied. It stops at [limit] or where this channel is
 * closed for read (a clean end, or a failure that came before a read: the caller tells the two apart by
 * [ByteReadChannel.closedCause], as with ktor's). [out] is not closed when the copy ends.
 *
 * When the copy fails (this channel failed while it waited, [out] failed, the caller's coroutine was cancelled), this
 * channel is cancelled and [out] fails with the failure, as ktor's copy does, but kept: ktor's copy hands both the cause as
 * it is, and a job's own cancellation (a `JobCancellationException`, the cancelled call's, connection's or server's) is
 * re-created through `createCopy()` by ktor-io, null outside the coroutines debug mode (Android, a JVM without
 * assertions). [out] then read as ended cleanly: a body cut by the cancellation inside a copy passed for a complete one
 * (RFC 9112 section 8; RFC 9110 section 6.1), and the caller's own later failure of [out] with the kept cause was a no-op on a
 * channel already closed. The failure itself is rethrown as it is. Nothing is flushed after a failure (ktor's copy
 * flushes [out] in a finally, which throws [out]'s cause in place of the failure once that cause is kept).
 */
@InternalKuicksilverApi
@OptIn(InternalAPI::class)
public suspend fun ByteReadChannel.copyToKeepingCause(
    out: ByteWriteChannel,
    limit: Long = Long.MAX_VALUE,
): Long {
    var remaining = limit
    try {
        while (remaining > 0 && !isClosedForRead) {
            if (readBuffer.exhausted()) {
                awaitContent()
                if (!isClosedForRead && readBuffer.exhausted()) {
                    yield() // an open channel whose wait brought nothing: whoever gives the content may need this thread
                    continue
                }
            }
            val n = minOf(remaining, availableForRead.toLong())
            readBuffer.readTo(out.writeBuffer, n)
            remaining -= n
            out.flush()
        }
    } catch (e: Throwable) {
        val kept = keptCause(e)
        cancel(kept)
        out.cancel(kept)
        throw e
    }
    return limit - remaining
}

/**
 * How many links of a failure's cause chain the engines look through for a cause they act on (a stop, a lost endpoint, a
 * setup that ran under its cap): enough for coroutines' recovered copies and the wrappers on the way, and a bound on a
 * chain that loops. The one value of both engines.
 */
@InternalKuicksilverApi
public const val MAX_CAUSE_DEPTH: Int = 16
