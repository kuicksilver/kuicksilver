// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.core.remaining
import io.kuicksilver.annotations.InternalKuicksilverApi
import kotlinx.coroutines.yield

/**
 * [this], a piece buffer of [CHUNK] bytes at most, or a larger one in its place when [size] bytes do not fit: at least twice as
 * large, so pieces that grow step by step cost no more than a few. A message without content allocates none.
 */
internal fun ByteArray.fitting(size: Int): ByteArray {
    if (size <= this.size) return this
    return ByteArray(maxOf(size, 2 * this.size).coerceAtMost(CHUNK))
}

/**
 * The buffer for the next read of this channel, [held] or a larger one ([fitting]): waits for content and takes the size of
 * what is there, so that the read returns what it would into [CHUNK] bytes. At the channel's end the read tells it; a wait
 * that comes back with nothing on an open channel (an application's own may) is no end and goes on. The server engine reads
 * an HTTP/2 response of a declared length through it too.
 */
@InternalKuicksilverApi
@OptIn(InternalAPI::class)
public suspend fun ByteReadChannel.pieceBuffer(held: ByteArray): ByteArray {
    if (isClosedForRead) return held
    while (readBuffer.exhausted()) {
        awaitContent()
        if (isClosedForRead) return held
        if (readBuffer.exhausted()) yield() // whoever gives the content may need this thread
    }
    return held.fitting(readBuffer.remaining.coerceAtMost(CHUNK.toLong()).toInt())
}
