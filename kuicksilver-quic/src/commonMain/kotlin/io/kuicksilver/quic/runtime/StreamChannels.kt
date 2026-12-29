// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.ClosedWriteChannelException
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.core.blockedReportOwed
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlinx.io.Sink
import kotlinx.io.Source
import kotlinx.io.unsafe.UnsafeBufferOperations
import kotlin.concurrent.Volatile
import kotlin.time.Duration.Companion.milliseconds

// The two ktor-io halves of a [StreamRuntime]: StreamInput pulls from the core when the application awaits content,
// StreamOutput hands bytes to the core on every flush. Every core access hops onto the loop.

/**
 * The receiving half. Only the peer's FIN, with every byte before it taken, is the end of the stream (`isClosedForRead`,
 * -1 from `readAvailable`); a RESET_STREAM, a lost connection or our own STOP_SENDING fails every read with its cause
 * instead. A lost connection does so only once the bytes the peer sent before it are read: what the core holds of the
 * stream (contiguous, up to a FIN it may include, a clean end then) is still delivered, as a peer that sends its last
 * bytes and closes at once (Firefox closing a WebTransport session) expects. ktor-io's own `ByteChannel` reports a cause as "closed" and lets `readAvailable` answer -1, which an
 * application cannot tell from a complete stream (the interop client wrote a truncated download, 0.2.0 release gate); so
 * a failed input is never "closed for read", and `readBuffer` and `awaitContent` throw the cause, as `readAvailable` and
 * every other ktor-io read goes through one of them. [closedCause] still tells why.
 */
@OptIn(ExperimentalKuicksilverApi::class, io.ktor.utils.io.InternalAPI::class)
internal class StreamInput(
    private val stream: StreamRuntime,
) : ByteReadChannel {
    private val buffer = Buffer()

    /** Bytes taken from the core so far: the stream offset [buffer] ends at. */
    private var takenTotal = 0L
    internal val takenForTest: Long get() = takenTotal

    /**
     * The stream offset the input takes nothing beyond unless its reader asks for those bytes (Long.MAX_VALUE: no limit).
     * Set and used by the reader's own calls, one after another.
     */
    private var readLimit = Long.MAX_VALUE

    /** How far beyond what the reader consumed the input may take bytes from the core; Long.MAX_VALUE: no limit. */
    var readAhead: Long
        get() = if (readLimit == Long.MAX_VALUE) Long.MAX_VALUE else readLimit - (takenTotal - buffer.size)
        set(v) {
            val position = takenTotal - buffer.size
            // saturating: a value that reaches past the largest offset means no limit
            readLimit = if (v >= Long.MAX_VALUE - position) Long.MAX_VALUE else position + v
        }

    /** The FIN was taken from the core: all the peer's data is in [buffer] or was read; a later cause changes nothing. */
    @Volatile private var eof = false

    @Volatile override var closedCause: Throwable? = null
        private set

    /** A reset after RESET_STREAM_AT: it fails the input once [buffer], the reliable bytes, is read. */
    @Volatile private var pendingCause: Throwable? = null

    /**
     * The connection is gone: nothing more arrives, but what the core holds of the stream is still read (up to its FIN,
     * then a clean end); once it held nothing more, this fails the input.
     */
    @Volatile private var lostCause: Throwable? = null

    override val readBuffer: Source get() {
        closedCause?.let { throw it }
        pendingCause?.let { if (buffer.exhausted()) throw failNow(it) }
        return buffer
    }
    override val isClosedForRead: Boolean get() = eof && buffer.exhausted()

    private fun failNow(cause: Throwable): Throwable {
        if (closedCause == null) closedCause = cause
        return closedCause!!
    }

    override suspend fun awaitContent(min: Int): Boolean {
        if (eof) return buffer.size >= min
        closedCause?.let { throw it }
        if (buffer.size >= min) return true
        pendingCause?.let { throw failNow(it) }
        return withContext(stream.loop.readHop) {
            while (true) {
                if (eof) return@withContext buffer.size >= min
                closedCause?.let { throw it }
                // a stream a rejected 0-RTT dropped: its ID may name a new stream of the core by now
                if (!stream.live()) throw closedCause ?: QuicException.StreamError.EarlyDataRejected(stream.id)
                pendingCause?.let { if (buffer.size >= min) return@withContext true else throw failNow(it) }
                var pulled = 0
                var touched = false
                var drained = false // the core answered that it holds nothing more for now
                // before the bytes: once in [buffer] they can be read, also when this reader is cancelled in the flush below,
                // before that flush drained the stream's event
                stream.noteEarly()
                // what is taken from the core leaves its flow-control window: never past [readLimit] (a stream offset), unless
                // the reader asks for those bytes itself
                val limit = maxOf(readLimit, takenTotal - buffer.size + min)
                while (buffer.size < maxOf(min.toLong(), PULL_TARGET) &&
                    pulled < PULL_TARGET &&
                    takenTotal < limit
                ) {
                    // the loop's scratch: filled and emptied here, with no suspension in between (EndpointLoop.scratch)
                    val tmp = stream.loop.scratch
                    val want = minOf(EndpointLoop.STREAM_CHUNK.toLong(), limit - takenTotal).toInt()
                    val n = stream.conn.core.takeStreamBytes(stream.id, tmp, 0, want)
                    if (n >
                        0
                    ) {
                        buffer.write(tmp, 0, n)
                        takenTotal += n
                        pulled += n
                        touched = true
                    } else {
                        if (n <
                            0
                        ) {
                            // the end of a reset stream is no end of its data: what was read is delivered, then the reset
                            val reset = stream.conn.core.streams.lastReadResetCode
                            if (reset != null) {
                                if (pendingCause == null) pendingCause = QuicException.StreamError.Reset(stream.id, reset, Initiator.Peer)
                            } else {
                                touched = !eof
                                eof = true
                            }
                        }
                        drained = true
                        break
                    }
                }
                // credit (MAX_STREAM_DATA / MAX_DATA) and MAX_STREAMS (a consumed stream) leave as the application consumes;
                // a connection that is gone sends nothing more
                if (touched && lostCause == null) stream.loop.flush(stream.conn.core)
                if (buffer.size >= min) return@withContext true
                pendingCause?.let { throw failNow(it) }
                if (eof) return@withContext false
                // [min] is more than one turn takes and the core may hold the rest: no signal comes for bytes that arrived
                // before, so the next turn asks for them, after the loop's other work
                if (!drained) {
                    yield()
                    continue
                }
                // the core held nothing more of a stream whose connection is gone: it is cut short there
                lostCause?.let { throw failNow(it) }
                try {
                    stream.readable.receive()
                } catch (
                    e: CancellationException,
                ) {
                    throw e
                } catch (_: Throwable) {
                    // the signal channel closed: with a cause, the next round throws it, and with a reset after RESET_STREAM_AT
                    // or a lost connection it reads what is left first (answering here made a waiting reader take the end of
                    // its input for a clean one: readAvailable answered 0); a finished stream has nothing more
                    if (closedCause == null && pendingCause == null && lostCause == null) return@withContext buffer.size >= min
                }
            }
            @Suppress("UNREACHABLE_CODE")
            false
        }
    }

    override fun cancel(cause: Throwable?) {
        if (closedCause !=
            null
        ) {
            return
        }
        val end = cause ?: IOException("stream input cancelled")
        stream.abort(input = end) { it.stopSending(stream.id, stream.conn.defaultCode()) }
    }

    /** Fails the input with [cause] once what it holds was read, unless the peer's FIN was already taken. */
    fun closeAfterBuffered(cause: Throwable) {
        if (pendingCause == null && !eof) pendingCause = cause
        stream.readable.close()
    }

    /**
     * The connection is gone with [cause]: the bytes the core holds are still read, up to the FIN if it came; then the
     * input fails with [cause]. A FIN already taken leaves the stream complete. [wake] tells a waiting reader.
     */
    fun lose(cause: Throwable) {
        if (lostCause == null && !eof) lostCause = cause
    }

    /**
     * Fails the input with [cause] unless the peer's FIN was already taken: a complete stream stays complete. The first cause
     * stays. [wake] tells a waiting reader: apart, so that an end of both halves sets both causes first ([StreamRuntime.end]).
     */
    fun fail(cause: Throwable) {
        if (closedCause == null && !eof) closedCause = cause
    }

    /** Wakes a waiting reader for good: the input ended. */
    fun wake() {
        stream.readable.close()
    }

    /** [fail], then [wake]: an end of this half alone. */
    fun closeWith(cause: Throwable) {
        fail(cause)
        wake()
    }

    internal companion object {
        /** What one turn on the loop takes from the core at most; a reader that asks for more gets it in several. */
        const val PULL_TARGET = 64 * 1024L
    }
}

@OptIn(ExperimentalKuicksilverApi::class, io.ktor.utils.io.InternalAPI::class, kotlinx.io.UnsafeIoApi::class)
internal class StreamOutput(
    private val stream: StreamRuntime,
) : ByteWriteChannel {
    private val buffer = Buffer()
    override val autoFlush: Boolean get() = true

    /** A flush has begun to hand [buffer] to the core and not ended it: also once it was cancelled or failed. Loop only. */
    internal var midWrite = false
        private set

    /** Bytes written to this output and not yet handed to the core (a flush that was cancelled leaves them). */
    internal val holdsUnsent: Boolean get() = !buffer.exhausted()

    @Volatile override var isClosedForWrite: Boolean = false
        private set

    @Volatile override var closedCause: Throwable? = null
        private set

    /** The FIN and all before it are the core's; for good, whatever ends the stream later. */
    @Volatile internal var finWritten = false
        private set
    override val writeBuffer: Sink get() {
        closedCause?.let { throw ClosedWriteChannelException(it) }
        // read again: the loop may have closed the stream (cause first, then the flag) between the two reads above, and the
        // exception must carry the connection's reason, not none
        if (isClosedForWrite) throw ClosedWriteChannelException(closedCause)
        return buffer
    }

    override suspend fun flush() {
        if (buffer.exhausted()) {
            closedCause?.let { throw ClosedWriteChannelException(it) }
            return
        }
        withContext(stream.loop.dispatcher) {
            drain()
            stream.loop.flush(stream.conn.core) // drain handed the data to the core; this sends it now
        }
    }

    /**
     * Hands every buffered byte to the core, on the loop. The loop is flushed only when the core's send buffer is full (to
     * make room by sending), so a caller can still add the FIN to the last frame before the packet is built.
     */
    private suspend fun drain() {
        var unsent = false
        // for [StreamRuntime.sendStall]: when the core stopped taking this write or its data last moved since, NEVER while it takes it
        var heldSince = TimeMark.NEVER
        var expired: StreamRuntime.SendStall? = null
        midWrite = true
        while (!buffer.exhausted()) {
            closedCause?.let { throw ClosedWriteChannelException(it) }
            // the head segment's bytes go to the core straight from the buffer, and only what the core accepted leaves it, so a
            // flush cancelled while waiting loses nothing. Not through a peek (a peek source, its buffer and shared segment copies
            // per flush) and a copy into the loop's scratch: the core copies into the stream's send ring anyway
            val w =
                UnsafeBufferOperations.readFromHead(buffer) { bytes, start, end ->
                    writeToCore(bytes, start, minOf(end - start, EndpointLoop.STREAM_CHUNK), false)
                }
            if (w > 0) {
                unsent = true
                expired = null
                heldSince = TimeMark.NEVER
            } else {
                expired?.let {
                    // only after another look at the core: room that came as the bound fired is progress, and so is the
                    // connection's while this stream waits for its turn on it: the bound runs from there then
                    val movedAt = stream.conn.core.streamSendMovedAt(stream.id)
                    if (movedAt <= heldSince) throw ClosedWriteChannelException(stream.sendStalled(it))
                    heldSince = movedAt
                }
                // only a flush that sends what was handed over since the last one, or the report that this writer is blocked,
                // which a quiet connection sends for nobody else: a flush that sends nothing would only spin.
                // The core registered this writer for what held it back (buffer room, the stream's or the connection's credit)
                // and wakes it with StreamWritable when that comes, or the output's close does
                if (unsent || stream.conn.core.blockedReportOwed) {
                    stream.loop.flush(stream.conn.core)
                    unsent = false
                }
                if (heldSince == TimeMark.NEVER) heldSince = stream.loop.now()
                try {
                    expired = awaitRoom(heldSince)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Throwable) {
                    // the core's 4 MiB send buffer is full: wait for ACKs; a lost connection surfaces as a closed channel with its reason
                    throw ClosedWriteChannelException(closedCause ?: e)
                }
            }
        }
        midWrite = false
    }

    /**
     * Waits until the core may take more of this stream; returns the stream's [StreamRuntime.sendStall] once its time has
     * passed since [heldSince], null otherwise (always without a bound). Being woken does not start the time again: the room
     * may be another stream's again by now, or come from a reset of ours, which says nothing of the peer. What the peer does
     * for this stream is what the core notes of it ([io.kuicksilver.quic.stream.StreamManager.sendMovedAt]).
     */
    private suspend fun awaitRoom(heldSince: TimeMark): StreamRuntime.SendStall? {
        val bound = stream.sendStall
        if (bound == null) {
            stream.ticker.receive()
            return null
        }
        // at least 1 ms: room that is there already when the time is up is taken, a timeout of 0 would not look
        val left = (bound.timeout - (stream.loop.now() - heldSince)).coerceAtLeast(1.milliseconds)
        withTimeoutOrNull(left) { stream.ticker.receive() } ?: return bound
        return bound.takeIf { stream.loop.now() - heldSince >= it.timeout }
    }

    /**
     * Sends what is buffered and the FIN together: the two share one STREAM frame when they fit one packet. Only what was
     * written through [writeBuffer] and not flushed is buffered: a write of Ktor's `write…` functions flushes itself
     * ([autoFlush]) and left in a packet of its own, so after such writes the FIN goes alone, in an empty STREAM frame.
     */
    override suspend fun flushAndClose() {
        closedCause?.let {
            throw ClosedWriteChannelException(it)
        } // the peer's STOP_SENDING or a reset: the writer learns it here, not from a silent return
        if (isClosedForWrite) return
        withContext(stream.loop.dispatcher) {
            drain()
            isClosedForWrite = true
            closedCause?.let { throw ClosedWriteChannelException(it) }
            writeToCore(stream.loop.scratch, 0, 0, fin = true)
            finWritten = true
            // the data and the FIN are the core's now: the send must not be lost to a cancellation. Yielding first lets the
            // closes already queued on the loop hand over theirs, so concurrent requests share packets instead of taking one
            // each (interop zerortt: one packet per request filled the initial window before the last 0-RTT requests left)
            withContext(NonCancellable) {
                yield()
                stream.loop.flush(stream.conn.core)
            }
        }
    }

    /**
     * The core refuses writes to a stream it reset or retired: a stream error, never an IllegalStateException. The core
     * answers the peer's STOP_SENDING at once and the runtime learns of it when it next takes the core's events, which a
     * flush waiting for its lock or in a socket's send puts off: a write in between is refused for that stop, so the output
     * ends with it and the peer's code (`ConnectionCore.pendingStopSending`), as the event would end it, not with a reset
     * of our own that nobody asked for.
     */
    private fun writeToCore(
        data: ByteArray,
        off: Int,
        len: Int,
        fin: Boolean,
    ): Int {
        // a stream a rejected 0-RTT dropped: its ID may name a new stream of the core by now
        if (!stream.live()) throw ClosedWriteChannelException(closedCause ?: QuicException.StreamError.EarlyDataRejected(stream.id))
        return try {
            stream.conn.core
                .streams
                .write(stream.id, data, off, len, fin)
                .also { stream.sentToCore += it }
        } catch (e: IllegalStateException) {
            throw ClosedWriteChannelException(closedCause ?: refusal().also { closeWith(it) })
        }
    }

    /** On the loop: why the core refused a write the runtime knows no reason for yet. */
    private fun refusal(): QuicException.StreamError {
        val stopped = stream.conn.core.pendingStopSending(stream.id)
        return if (stopped >= 0) {
            QuicException.StreamError.Stopped(stream.id, stopped, Initiator.Peer)
        } else {
            QuicException.StreamError.Reset(stream.id, stream.conn.defaultCode(), Initiator.Local)
        }
    }

    override fun cancel(cause: Throwable?) {
        if (isClosedForWrite) return
        val end = cause ?: IOException("stream output cancelled")
        stream.abort(output = end) { it.resetStream(stream.id, stream.conn.defaultCode()) }
    }

    /** Ends the output with [cause]; the first cause stays. [wake] tells a waiting writer, as with [StreamInput.fail]. */
    fun fail(cause: Throwable) {
        if (closedCause == null) closedCause = cause
        isClosedForWrite = true
    }

    fun wake() {
        stream.ticker.trySend(Unit) // a writer waiting for room learns of the end
        stream.creditTick() // and so does one waiting in awaitSendCredit (a stop, a reset, a rejected 0-RTT, the connection's end)
    }

    /** [fail], then [wake]: an end of this half alone. */
    fun closeWith(cause: Throwable) {
        fail(cause)
        wake()
    }
}
