// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.fuzz

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ClosedReadChannelException
import io.ktor.utils.io.InternalAPI
import kotlinx.coroutines.yield
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlinx.io.Source

/**
 * What a server sends on one connection, [wire], handed to its one reader [piece] bytes at a time (all of it at once for
 * 0): the next piece only when the reader waits for more ([awaitContent] with fewer than it wants buffered), after a
 * [yield], so the other coroutines of the exchange run first, as bytes from a socket come while the engine is elsewhere.
 * The input ends after the last piece.
 *
 * Every byte handed over is in one buffer, so [taken] is exactly what the reader took. A ktor `ByteChannel` fed by a
 * writer coroutine is not: its `availableForRead` counts only its read buffer, and the bytes flushed behind a read buffer
 * that is not empty wait in a second buffer it does not count, so a writer that ran ahead made bytes still in the channel
 * look taken (a body of Content-Length 0 that seemed to take the next head).
 */
@OptIn(InternalAPI::class)
internal class PiecedInput(
    private val wire: ByteArray,
    private val piece: Int,
) : ByteReadChannel {
    private val buffer = Buffer()
    private var delivered = 0
    private var cancelCause: Throwable? = null

    /** The bytes of [wire] the reader has taken: those handed over less those it has not read yet. */
    val taken: Int get() = delivered - buffer.size.toInt()

    override val closedCause: Throwable? get() = cancelCause

    override val isClosedForRead: Boolean get() = cancelCause != null || (buffer.exhausted() && delivered == wire.size)

    override val readBuffer: Source get() {
        cancelCause?.let { throw ClosedReadChannelException(it) }
        return buffer
    }

    override suspend fun awaitContent(min: Int): Boolean {
        while (true) {
            cancelCause?.let { throw ClosedReadChannelException(it) }
            if (buffer.size >= min) return true
            if (delivered == wire.size) return false
            yield()
            val n = if (piece == 0) wire.size - delivered else minOf(piece, wire.size - delivered)
            buffer.write(wire, delivered, delivered + n)
            delivered += n
        }
    }

    /** Like a ktor channel: every read fails from now on, with [cause] (or an I/O error of its own) under it. */
    override fun cancel(cause: Throwable?) {
        if (cancelCause == null) cancelCause = cause ?: IOException("the input was cancelled")
    }
}
