// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server.h1

import io.ktor.server.engine.BaseApplicationResponse
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.InternalAPI
import io.kuicksilver.io.keptCause
import kotlinx.io.Buffer
import kotlinx.io.Sink

/**
 * The content channel of an HTTP/1.1 response that declared a Content-Length of [length]: what the application writes
 * goes to [inner] (the connection's channel for this response) only while it fits the declared length, and the content
 * ends cleanly only at exactly that length.
 *
 * RFC 9110 section 8.6: "a sender MUST NOT forward a message with a Content-Length header field value that is known to be
 * incorrect". On a connection that stays open the length is the only thing that tells where this response ends (RFC 9112
 * section 6.3), so a body that is shorter or longer than declared shifts every response after it: the client reads the
 * start of the next one as the rest of this body, or the extra bytes as the next response. HTTP/2 and HTTP/3 reset the
 * stream of such a response (`H2Response.send`, RFC 9113 section 8.1.1; RFC 9114 section 4.1.2); here the response is
 * failed the same way, which cuts the connection (a reset once its first byte went out, a close before; RFC 9112 section
 * 8: an incomplete message), and Ktor's exceptions for a channel of the wrong length name the fault
 * ([BaseApplicationResponse.BodyLengthIsTooLong], [BaseApplicationResponse.BodyLengthIsTooSmall]):
 *
 * - a flush that would pass [length] sends nothing of what it holds and fails the response;
 * - an end ([flushAndClose]) before [length] fails it instead of ending it.
 *
 * The flush that reaches [length] ends the response ([CountedOutput.flushLastBytes]): the client has all of it, whatever the
 * application does with this channel afterwards. More bytes, or a failure, then fail this channel only: nothing of them goes
 * out, and the response on the wire stays whole.
 *
 * Writes gather in a buffer of this channel and are counted as they are handed on; as every ktor-io channel, it has one
 * writer. Once it failed, or was cancelled, every later write and flush fails and a later end is quiet (Ktor's `use`
 * ends a channel it has just closed with a cause).
 */
@OptIn(InternalAPI::class)
internal class DeclaredLengthOutput(
    private val inner: ByteWriteChannel,
    private val length: Long,
) : ByteWriteChannel {
    init {
        require(length >= 0) { "a Content-Length is not negative: $length" }
    }

    private val pending = Buffer()

    /** The bytes handed to [inner]: at most [length]. */
    private var handed = 0L

    /** The last of the [length] bytes went out: [inner] has ended. */
    private var complete = false

    /** The application ended this channel. */
    @kotlin.concurrent.Volatile private var ended = false

    /** Why the content does not match its declared length, once it does not. */
    @kotlin.concurrent.Volatile private var mismatch: Throwable? = null

    override val autoFlush: Boolean get() = inner.autoFlush

    override val isClosedForWrite: Boolean get() = mismatch != null || ended || (!complete && inner.isClosedForWrite)

    override val closedCause: Throwable? get() = mismatch ?: inner.closedCause

    override val writeBuffer: Sink
        get() {
            mismatch?.let { throw it }
            return pending
        }

    override suspend fun flush() {
        handOn()
        if (complete) return
        if (handed < length) return inner.flush()
        inner.flushLastBytes()
        complete = true
    }

    override suspend fun flushAndClose() {
        // quiet after a failure or a cancellation, as ktor-io's own end: the response is already cut
        if (mismatch != null || inner.closedCause != null) {
            pending.clear()
            return
        }
        val total = handed + pending.size
        if (total < length) fail(BaseApplicationResponse.BodyLengthIsTooSmall(length, total))
        handOn()
        ended = true
        inner.flushAndClose()
    }

    override fun cancel(cause: Throwable?) {
        pending.clear()
        inner.cancel(keptCause(cause))
    }

    /** Moves what was written to [inner], unless that would pass the declared length. */
    private fun handOn() {
        mismatch?.let { throw it }
        if (pending.size == 0L) return
        if (handed + pending.size > length) fail(BaseApplicationResponse.BodyLengthIsTooLong(length))
        handed += pending.size
        inner.writeBuffer.write(pending, pending.size)
    }

    private fun fail(why: Throwable): Nothing {
        mismatch = why
        pending.clear()
        inner.cancel(why)
        throw why
    }
}

/** Flushes the last bytes of a response, which end it ([CountedOutput.flushLastBytes]). */
internal suspend fun ByteWriteChannel.flushLastBytes() {
    if (this is CountedOutput) return flushLastBytes()
    flush()
    flushAndClose()
}
