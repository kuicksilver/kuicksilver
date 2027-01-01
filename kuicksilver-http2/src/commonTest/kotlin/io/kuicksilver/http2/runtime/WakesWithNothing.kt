// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import kotlinx.io.Buffer
import kotlinx.io.Source

/**
 * A channel of an application's own, with [parts] to give, one for each wait. A null is a wait that comes back with nothing
 * although the channel is open, which ktor-io's reads take for no end.
 */
@OptIn(InternalAPI::class)
internal class WakesWithNothing(
    parts: List<ByteArray?>,
) : ByteReadChannel {
    private val left = ArrayDeque(parts)
    private val buffer = Buffer()

    override val closedCause: Throwable? get() = null
    override val isClosedForRead: Boolean get() = left.isEmpty() && buffer.exhausted()
    override val readBuffer: Source get() = buffer

    override suspend fun awaitContent(min: Int): Boolean {
        if (left.isEmpty()) return buffer.size >= min
        left.removeFirst()?.let { buffer.write(it) }
        return true
    }

    override fun cancel(cause: Throwable?) {
        left.clear()
    }
}
