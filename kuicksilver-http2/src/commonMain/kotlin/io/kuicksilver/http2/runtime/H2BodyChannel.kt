// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalAtomicApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import kotlinx.coroutines.CancellationException
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlinx.io.Source
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/**
 * The content of one HTTP/2 stream as the application reads it. Bytes move from the stream to this channel only when the
 * application waits for content ([awaitContent]), as many as it waits for or [READ_AHEAD] at a time, and only then are
 * they credited to the peer (`H2ConnectionCore.consumed`): the peer's sending follows the application's reading (RFC 9113
 * section 5.2), and the memory a stream holds stays within its receive window plus that read-ahead.
 *
 * Only the peer's END_STREAM, after a message that passed its checks, is the end (`isClosedForRead`, -1 from
 * `readAvailable`); a reset, a lost connection or a malformed message fails every read with its cause instead, as
 * kuicksilver-quic's stream input does: ktor-io's own channels answer -1 for a channel closed with a cause, which an
 * application cannot tell from a complete body (CONTRIBUTING, "A failed channel is not an end").
 *
 * The buffer belongs to the reader (one coroutine at a time, as every ktor-io channel has): only [awaitContent] and the
 * reads of [readBuffer] change it. [cancel] comes from any thread, often while the reader is in the middle of a read
 * (Ktor's copier into the application's channel, while `execute {}` ends the call and the call job's completion handler
 * cancels again); it only fails the body, once, and tells the stream. The reader drops what is buffered at its next
 * [awaitContent]; a read already under way keeps the bytes it took.
 */
@OptIn(InternalAPI::class)
internal class H2BodyChannel(
    private val s: StreamRt,
) : ByteReadChannel {
    private val buffer = Buffer()

    @Volatile private var eof = false

    /** Set once: the first failure (the stream's, or a cancel) is the one every read throws. */
    private val failure = AtomicReference<Throwable?>(null)

    /**
     * The stream's failure a read met. It is the body's too from the moment the engine was told of it: a read that gave up
     * before (its deadline) leaves the next one to wait as it did ([H2Runtime.found]).
     */
    @Volatile private var met: Throwable? = null

    /** The reader had all of the content ([isRead]) when it cancelled the body. */
    @Volatile private var readerDone = false

    override val closedCause: Throwable? get() = failure.load() ?: met?.takeIf { s.failureTold }

    override val readBuffer: Source get() {
        closedCause?.let { throw it }
        return buffer
    }

    override val isClosedForRead: Boolean get() = closedCause == null && eof && buffer.exhausted()

    /**
     * The reader has all of the content, whether or not the peer's END_STREAM came: it read the body to its end or to its
     * content-length, or there is none (HEAD, 204, 304). It is not the end: more content, or a reset, still fails the body.
     */
    val isRead: Boolean get() = readerDone || (closedCause == null && buffer.exhausted() && s.conn.lock.withLock { s.contentTaken() })

    override suspend fun awaitContent(min: Int): Boolean {
        failIfClosed()
        while (true) {
            if (buffer.size >= min) return true
            if (eof) return false
            // what the application waits for, or a small read-ahead: the rest stays with the stream, not credited
            for (c in s.conn.pull(s, maxOf(min.toLong(), READ_AHEAD) - buffer.size)) buffer.write(c.bytes, c.from, c.to)
            failIfClosed() // a cancel that landed meanwhile: what was pulled is dropped with the rest
            if (buffer.size >= min) return true
            val (ended, more, streamFailure) =
                s.conn.lock.withLock {
                    // content dropped with the stream's release: no end in order, whatever the peer sent
                    val cut = if (s.cutByRelease) s.failure ?: IOException("the stream was released before its body was read") else null
                    Triple(s.remoteEnded && cut == null, !s.content.isEmpty(), cut ?: s.failure)
                }
            // a message that arrived to its END_STREAM stays complete, whatever happens to the connection or the stream after
            // (a server's RST_STREAM after a complete response, RFC 9113 section 8.1): its content is read to the end first
            if (ended) {
                if (more) continue
                eof = true
                return buffer.size >= min
            }
            if (streamFailure != null) {
                met = streamFailure
                s.conn.found(s, streamFailure)
                failure.compareAndSet(null, streamFailure)
                failIfClosed()
            }
            s.readable.receive()
        }
    }

    /** Throws the body's failure, dropping what is buffered (the reader's own thread: nothing else touches the buffer). */
    private fun failIfClosed() {
        val cause = closedCause ?: return
        if (!buffer.exhausted()) buffer.clear()
        throw cause
    }

    /**
     * The application gave up the body: every read fails with [cause] from now on. A client's stream is reset with CANCEL
     * unless the server had already sent all of it (RFC 9113 section 8.1) or the reader had all of the content and only not
     * seen the end ([isRead]: nothing is given up); a server's goes on, its handler may still answer
     * (`H2Runtime.cancelRead`). Idempotent and safe from any thread, against a
     * reader in the middle of a read and against content arriving: the first cancel (or the stream's own failure) wins,
     * the others do nothing, and the buffer is never touched here.
     */
    override fun cancel(cause: Throwable?) {
        // read to its end: nothing is abandoned. A racy look at the buffer's size, which only the reader changes: at worst a
        // body the reader is just finishing is cancelled, and its complete stream is not reset (cancelRead)
        if (closedCause != null || (eof && buffer.exhausted())) return
        val c = cause ?: IOException("the body was cancelled")
        val read = isRead
        if (read) readerDone = true // before the failure, after which the body tells no more
        if (!failure.compareAndSet(null, c)) return
        s.readable.trySend(Unit) // a reader waiting for content fails now, with c
        if (read) return
        s.conn.cancelRead(s, c as? CancellationException ?: CancellationException("the body was cancelled", c))
    }
}

/** How much content a body takes off its stream ahead of the application's reading: one DATA frame of the default size. */
internal const val READ_AHEAD = 16_384L
