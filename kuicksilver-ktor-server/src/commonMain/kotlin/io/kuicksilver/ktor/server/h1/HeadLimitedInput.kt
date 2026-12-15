// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server.h1

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.availableForRead
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.Buffer
import kotlinx.io.Source
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.time.Duration

/**
 * The input of an HTTP/1.1 connection as its pipeline reads it, with a size limit on request heads. Ktor's
 * `parseRequest` bounds each line at 8 KiB but not the number of lines, so a head could be of any size. Between
 * [startHead] and [endHead] at most [maxHeadBytes] bytes, counted from the first byte of the head, can be read; a reader
 * that wants more sees the channel end and [exceeded] turns true. Outside a head (bodies, upgraded connections) reads
 * are not limited.
 *
 * Between [startBody] and [endBody] every wait for the socket's next bytes has a deadline: none for [bodyTimeout] fails
 * the read with [RequestBodyTimeout]. Each wait has its own, so a body that keeps moving, however slowly, is never cut.
 *
 * The bytes pass through a buffer of this channel, which takes from [source] only what a read asks for (at least
 * [CHUNK] bytes outside a head), so what is already buffered when the next head starts stays small.
 */
@OptIn(InternalAPI::class, ExperimentalAtomicApi::class)
internal class HeadLimitedInput(
    private val source: ByteReadChannel,
    private val maxHeadBytes: Int,
    /** Whether a bare LF ends a line of a head or a trailer section (the engine's `http1 { allowBareLf }`, RFC 9112 section 2.2). */
    val allowBareLf: Boolean = false,
    /** The longest request line (without its line end) of a head, at most [MAX_REQUEST_LINE_BYTES], which is the parser's. */
    val maxLineBytes: Int = MAX_REQUEST_LINE_BYTES,
    /** The most field lines of a head ([checkRequestHead]). */
    val maxFieldLines: Int = DEFAULT_MAX_FIELD_LINES,
    /** Test hook: runs inside [awaitContent] each time bytes moved into the buffer, before it looks again. */
    private val movedForTest: ((HeadLimitedInput) -> Unit)? = null,
    /** Test hook: runs once a wait for body bytes under the body deadline returned, still inside the deadline. */
    private val bodyContentForTest: (suspend () -> Unit)? = null,
) : ByteReadChannel {
    init {
        require(maxLineBytes in 1..MAX_REQUEST_LINE_BYTES) { "maxLineBytes must be 1..$MAX_REQUEST_LINE_BYTES, was $maxLineBytes" }
        require(maxFieldLines >= 0) { "maxFieldLines must not be negative, was $maxFieldLines" }
    }

    /** The connection's input this reads from (tests tell their connection's hooks apart by it). */
    internal val sourceForTest: ByteReadChannel get() = source

    private val buffer = Buffer()

    /** Set by [cancel], from any thread; the buffer is emptied by its reader alone ([dropIfCancelled]). */
    private val dropRequested = AtomicBoolean(false)

    /** Empties the buffer when a [cancel] asked for it: on the reader's own thread, never under a read. */
    private fun dropIfCancelled() {
        if (dropRequested.exchange(false)) buffer.clear()
    }

    /** Bytes the current head may still take from [source]; negative outside a head. */
    private var headBudget = -1L

    /** Whether the current head wanted more than [maxHeadBytes]. */
    var exceeded: Boolean = false
        private set

    /**
     * The field values of the current head that Ktor's parser would change ([checkRequestHead] sets them; see
     * [requestFields]).
     */
    var keptFieldValues: List<KeptFieldValue> = emptyList()

    /**
     * Whether the current head's request line starts with the method HEAD ([checkRequestHead] sets it as soon as the
     * method is there): the engine's own refusal of it then carries no content (RFC 9110 section 9.3.2).
     */
    var headMethod: Boolean = false

    /** A request head starts at the next unread byte. */
    fun startHead() {
        dropIfCancelled()
        headBudget = (maxHeadBytes - buffer.size).coerceAtLeast(0)
        exceeded = false
        keptFieldValues = emptyList()
        headMethod = false
    }

    /** The head was read: what follows (a body) is not limited. */
    fun endHead() {
        headBudget = -1
    }

    /** The deadline of a wait for body bytes; null outside a body (a head, an upgraded connection). */
    private var bodyTimeout: Duration? = null

    /** The deadline runs only once this completes (`100 Continue` sent, or the handler done); null: at once. */
    private var bodyGate: Job? = null

    /** Completed when the body deadline runs out, before the read fails (copies close their target with the failure). */
    private var bodyTimedOut: CompletableJob? = null

    /**
     * A request body starts: waits for its bytes now have [timeout], once [gate] (if any) has completed; [timedOut] is
     * completed when one runs out, before the read fails with [RequestBodyTimeout].
     */
    fun startBody(
        timeout: Duration,
        gate: Job?,
        timedOut: CompletableJob,
    ) {
        bodyTimeout = timeout
        bodyGate = gate
        bodyTimedOut = timedOut
        dropIfCancelled()
        bodyBytesArrived = buffer.size
    }

    /** Bytes of the current body that have arrived (were buffered at its start or taken from [source] since). */
    @kotlin.concurrent.Volatile
    var bodyBytesArrived: Long = 0
        private set

    /** The body was read (or failed). */
    fun endBody() {
        bodyTimeout = null
        bodyGate = null
        bodyTimedOut = null
    }

    /** [source]'s `awaitContent()`, under the body deadline inside a body. */
    private suspend fun awaitSource(): Boolean {
        val timeout = bodyTimeout ?: return source.awaitContent()
        val gate = bodyGate
        if (gate != null && !gate.isCompleted) {
            // the client may hold the body back until `100 Continue` (RFC 9110 section 10.1.1): no deadline before it
            val arrived =
                coroutineScope {
                    val data = async(start = CoroutineStart.UNDISPATCHED) { source.awaitContent() }
                    select {
                        data.onAwait { it }
                        gate.onJoin {
                            data.cancel()
                            null
                        }
                    }
                }
            if (arrived != null) return arrived
        }
        // set as the wait returns: body bytes that arrived as the deadline fires are read, though withTimeoutOrNull drops
        // what the wait returned when its timeout lands after it
        var arrived: Boolean? = null
        withTimeoutOrNull(timeout) {
            arrived = source.awaitContent()
            bodyContentForTest?.invoke()
        }
        return arrived ?: run {
            bodyTimedOut?.complete()
            throw RequestBodyTimeout(timeout)
        }
    }

    override val closedCause: Throwable? get() = source.closedCause

    /**
     * Whether a read finds a byte at once, buffered here or in [source], or the end of the input: no wait. Only while no
     * other coroutine reads this channel.
     */
    fun hasInput(): Boolean {
        dropIfCancelled()
        return !buffer.exhausted() || source.closedCause != null || source.isClosedForRead || !source.readBuffer.exhausted()
    }

    /**
     * Waits, taking nothing (it may drop a buffer a [cancel] marked), for the connection's input to end while no request is being read from it (a handler runs,
     * the pipeline waits for it): false once it ended cleanly (the client's half-close: a FIN, or close_notify over TLS),
     * its failure thrown once it failed (a reset; a TLS session that ended without close_notify, or with an alert). True,
     * without waiting for the end, once [WATCH_LIMIT] bytes wait unread here or in the source: a client pipelining its next
     * requests, read in order later; the watch stops there. Only while no other coroutine reads this channel; cancellable.
     *
     * A failure seen here is the source's for good: pipelined bytes that came before it (fewer than [WATCH_LIMIT]) are not
     * read any more, since the connection ends on it. That is accepted: after a reset no response reaches the client, so
     * its later requests could not be answered either.
     */
    suspend fun awaitEndUnread(): Boolean {
        dropIfCancelled()
        while (true) {
            val unread = buffer.size + source.availableForRead
            if (unread >= WATCH_LIMIT) return true
            // ktor-io's awaitContent throws a failed channel's cause; it answers false for an end with fewer bytes
            if (!source.awaitContent(source.availableForRead + 1)) {
                source.closedCause?.let { throw it }
                return false
            }
        }
    }

    override val isClosedForRead: Boolean
        get() = buffer.exhausted() && (exceeded || source.isClosedForRead)

    // the getters leave a cancel's drop to the next read ([awaitContent]): the read that took these bytes uses them first
    override val readBuffer: Source get() = buffer

    override suspend fun awaitContent(min: Int): Boolean {
        dropIfCancelled() // a read under way keeps what it took: only the next one finds the buffer emptied
        while (buffer.size < min) {
            val want =
                if (headBudget >= 0) {
                    if (headBudget == 0L) {
                        exceeded = true
                        return false
                    }
                    headBudget
                } else {
                    maxOf(min - buffer.size, CHUNK)
                }
            val from = source.readBuffer
            if (from.exhausted() && !awaitSource()) return false
            val moved = from.readAtMostTo(buffer, want)
            if (moved < 0) return false
            if (headBudget >= 0) headBudget -= moved
            if (bodyTimeout != null) bodyBytesArrived += moved
            movedForTest?.invoke(this)
        }
        return true
    }

    /**
     * Replaces the buffered byte at [index] with [value]: a request line the server reads as another version
     * ([checkRequestHead]) before the parser sees it.
     */
    fun replaceBufferedByte(
        index: Long,
        value: Byte,
    ) {
        val front = Buffer()
        buffer.readTo(front, index)
        buffer.skip(1)
        front.writeByte(value)
        buffer.transferTo(front)
        front.transferTo(buffer)
    }

    /**
     * Drops what is buffered. The socket's channel is not cancelled: copies cancel their source when they fail or are
     * stopped (a body the handler left unread), and the pipeline may then still read and drop the rest of the input
     * before it closes the connection, which it always does after such a failure.
     *
     * A cancel may come from any thread; today its callers are this input's own readers (the upgraded connection's copy,
     * a body reader once it was stopped). The mark keeps a read under way intact, as in ktor-client's copy of this class:
     * the reader empties the buffer at its next read ([dropIfCancelled]), never under a read, where a `Buffer.clear` from
     * another thread could drop the bytes the read had just taken or break the buffer's segments. Unlike the client's,
     * later reads do not fail: the pipeline may read on and drop the rest.
     */
    override fun cancel(cause: Throwable?) {
        dropRequested.store(true)
    }

    private companion object {
        /** Bytes taken from the socket's channel at a time outside a head. */
        const val CHUNK = 8_192L

        /** Unread bytes after which [awaitEndUnread] stops watching for the end (below ktor-io's 1 MiB channel size). */
        const val WATCH_LIMIT = 64 * 1024
    }
}
