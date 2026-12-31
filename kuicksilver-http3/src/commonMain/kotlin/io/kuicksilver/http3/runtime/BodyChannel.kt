// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.kuicksilver.native.SpinLock
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.ReceiveChannel
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlinx.io.Source
import kotlin.concurrent.Volatile

/**
 * The body of a message between its pump, which takes DATA from the stream, and the application, which reads it through
 * [BodyReadChannel]. What it holds is bounded: the pump puts a chunk ([put]) and goes on only while less than [LIMIT] bytes
 * wait here ([hasRoom]), so the rest stays in the transport's receive window, whose credit returns as the application
 * reads. That is at most [LIMIT] and a chunk (80 KiB) of a body nobody reads. A reader takes all that waits at once, so one
 * that read a part and paused may hold as much again ([taken]), and a read that waits for more bytes at once holds those.
 *
 * A reader that asks for more than [LIMIT] bytes at once ([awaitContent]) gets them: what waits here is moved to its own
 * buffer first, which makes room. The wake-ups are conflated signals that carry no data, so a reader or a pump cancelled
 * while it waits loses nothing.
 *
 * The end and its cause are an empty `ByteChannel`'s, so they read as ktor-io's do: a clean end ([finish]) keeps what was
 * not read, a cause ([cancel], the first one) drops it, and each failing call gets its own copy of it. A tunnel whose
 * connection was lost ([lose]) is the one body with a cause that still gives what it holds first.
 */
@OptIn(InternalAPI::class)
internal class BodyChannel : ByteReadChannel {
    private val end = ByteChannel()

    /** Guards [queue]; held for a few pointer moves, never over a copy or a suspension. */
    private val lock = SpinLock()

    /** What the pump put and the reader has not taken. */
    private val queue = Buffer()

    /** [queue]'s size, readable without the lock. */
    @Volatile private var queued = 0L

    /** The bytes put so far; under [lock], with the [queue] they went to. */
    private var arrived = 0L

    /** The reader's own: what it took from [queue]. */
    private val taken = Buffer()

    /** A chunk was put, or the body ended: the reader looks again. Null until the reader first waits ([signalOf]). */
    @Volatile private var filled: Channel<Unit>? = null

    /** What the pump waits for; null until it first does ([signalOf]): most bodies fit in, or have none. */
    @Volatile private var freed: Channel<Unit>? = null

    /** Pump: what waits here was taken, or the body was cancelled: [hasRoom] is worth asking again. */
    val roomSignal: ReceiveChannel<Unit> get() = freed ?: signalOf().also { freed = it }

    /**
     * The signal of a side that waits for the first time (each side makes its own only). It comes with one wake-up: the
     * other side changes the state first and looks for the signal after, so a change made before the signal was there is
     * seen by the look that the wake-up asks for, and any later one finds the signal.
     */
    private fun signalOf(): Channel<Unit> = Channel<Unit>(Channel.CONFLATED).also { it.trySend(Unit) }

    /**
     * [filled], made by the first to wait. One for all who wait: two coroutines of an application may wait at once, and a
     * signal that another replaced would never wake its waiter. The pump is one coroutine and needs no such care ([roomSignal]).
     */
    private fun fillSignal(): Channel<Unit> = filled ?: signalOf().let { made -> lock.withLock { filled ?: made.also { filled = it } } }

    /** [lose]'s cause: the reader gets it once it has read what waits here. */
    @Volatile private var lost: Throwable? = null

    /** The body ended: complete, or with a cause. */
    val isClosedForWrite: Boolean get() = end.isClosedForWrite || lost != null

    /**
     * The message came whole ([finish]) and nothing cut its body before: true from before its reader can see the end, and for
     * good. One read of one state: the end and its cause are set together.
     */
    val isComplete: Boolean get() = end.isClosedForWrite && end.closedCause == null

    /** The cause the body ended with, whether or not its reader has come to it yet: see [closedCause]. */
    val failure: Throwable? get() = end.closedCause ?: lost

    /** The cause as the reader sees it: null while bytes that came before it wait to be read ([lose]). */
    override val closedCause: Throwable? get() {
        endOnceRead()
        return end.closedCause
    }

    override val isClosedForRead: Boolean get() {
        endOnceRead()
        return end.isClosedForWrite && (end.closedCause != null || (queued == 0L && taken.exhausted()))
    }

    /**
     * The reader has all of the content: read to the end, or to the [length] it was announced with (0: it has none), whether or
     * not that end has come.
     */
    fun isReadWhole(length: Long?): Boolean {
        val came = end.isClosedForWrite || (length != null && lock.withLock { arrived >= length })
        return failure == null && came && queued == 0L && taken.exhausted()
    }

    /**
     * The reader had all of the content ([isReadWhole]) when it cancelled the body: the pump goes on to the message's end, which
     * a stop of the stream would cut off. Set before [cancel], for good.
     */
    @Volatile var readerDone = false

    /** Pump: adds the first [n] bytes of [bytes]; throws [BodyAbandoned] once the body was cancelled. */
    fun put(
        bytes: ByteArray,
        n: Int,
    ) {
        checkOpen()
        val chunk = Buffer()
        chunk.write(bytes, 0, n)
        lock.withLock {
            chunk.transferTo(queue)
            queued = queue.size
            arrived += n
        }
        if (end.isClosedForWrite) drop() // cancelled meanwhile: nobody takes the chunk
        filled?.trySend(Unit)
    }

    /** Pump: whether it may go on to the next chunk; throws [BodyAbandoned] once the body was cancelled. */
    fun hasRoom(): Boolean {
        checkOpen()
        return queued < LIMIT
    }

    /** Pump: the message is complete; what was put is still read. No effect after [cancel]. */
    fun finish() {
        end.close()
        filled?.trySend(Unit)
    }

    /**
     * Pump: the body ends with [cause], which follows what was put: that is still read. For a tunnel only: its capsules or
     * WebSocket frames mean something without the rest, unlike a message cut short. And only for a lost connection: a reset
     * may drop what was not read (RFC 9000 section 3.2). While no reader comes this holds the bytes [cancel] would have
     * dropped, but no coroutine and no flow-control credit. No effect after [cancel].
     */
    fun lose(cause: Throwable) {
        lost = cause
        filled?.trySend(Unit)
    }

    /** The reader came to the end of a [lose]d body: from here on its cause is the end. */
    private fun endOnceRead() {
        val cause = lost ?: return
        // queued is 0 only once its bytes are in taken (or dropped), and nothing is put after the cause
        if (queued == 0L && taken.exhausted()) end.cancel(cause)
    }

    private fun checkOpen() {
        if (isClosedForWrite && !readerDone) throw BodyAbandoned(failure)
    }

    private fun take() {
        if (queued == 0L) return
        lock.withLock {
            queue.transferTo(taken)
            queued = 0
        }
        freed?.trySend(Unit)
    }

    private fun drop() {
        lock.withLock {
            queue.clear()
            queued = 0
        }
    }

    override val readBuffer: Source get() {
        closedCause?.let { throw it }
        if (taken.exhausted()) take()
        return taken
    }

    override suspend fun awaitContent(min: Int): Boolean {
        while (true) {
            closedCause?.let { throw it }
            if (taken.size >= min) return true
            // read before the queue: the last chunk was put before the end
            val ended = isClosedForWrite
            take()
            if (taken.size >= min) return true
            if (ended) {
                lost?.let { end.cancel(it) } // fewer bytes than asked for came before the cause
                end.closedCause?.let { throw it }
                return false
            }
            fillSignal().receive() // cancellable: nothing is lost, the bytes stay in the queue
        }
    }

    /** Either side: the body ends with [cause] and what was not read is dropped. No effect on one that ended before. */
    override fun cancel(cause: Throwable?) {
        end.cancel(cause ?: IOException("the body was cancelled"))
        if (end.closedCause == null) return // complete before: what was put stays readable
        drop()
        filled?.trySend(Unit)
        freed?.trySend(Unit)
    }

    internal companion object {
        /** The bytes that may wait for the application before the pump stops (and one chunk more, [CHUNK]). */
        const val LIMIT: Long = 64L * 1024
    }
}

/**
 * The body a pump writes was cancelled: by the application, which wants no more of it, or with an exchange that ended
 * without it. Its own type, and [reason] not its cause: a cancellation given as the reason is not the pump's own, and
 * another connection's failure not this stream's.
 */
internal class BodyAbandoned(
    val reason: Throwable?,
) : IOException("the body was cancelled: ${reason?.message}")
