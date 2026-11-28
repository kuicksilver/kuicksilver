// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.sockets.Socket
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteWriteChannel
import io.kuicksilver.annotations.InternalKuicksilverApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.time.Duration

/**
 * Closes the application's write side of a socket from the socket's close(), which may run while the application still
 * writes: the bytes already queued stay readable for the socket's writer, a write waiting for room returns (what it
 * handed over is queued and sent), and every later write fails with ClosedWriteChannelException.
 *
 * Not ktor-io's suspending flushAndClose: when the channel is full it waits for room in the channel's single write slot,
 * and a write of the application already waiting there is resumed with "Concurrent write attempts"
 * (ConcurrentIOException, an IllegalStateException) instead, which escapes the application's coroutine. The socket keeps
 * the [ByteChannel] it was given in attachForWriting for this: the ReaderJob's channel is ktor-io's close-hook wrapper,
 * whose only hook joins the writer. The caller joins the writer itself where its close depends on the drain having
 * ended (the Native TCP socket cancels its read loop only after it).
 *
 * Nor ktor-io's close() for an [autoFlush][ByteChannel.autoFlush] channel, such as the client engine's (every write
 * of the application ends with its flush, so between two writes nothing waits in the channel's write buffer): close() first
 * moves that write buffer to the reader (flushWriteBuffer), unsynchronized against a write running on another thread at
 * that moment. The two then change one kotlinx-io Buffer at once: the write's segment moves on to the socket's writer,
 * which sends and recycles it while the write still fills it, and the write buffer is left counting bytes it no longer
 * holds. close() then failed with a NullPointerException (Buffer.write) and lost or corrupted the stream (3 to 8 of
 * 20000 closes under a running write on the JVM), and a segment recycled under a write can come back from kotlinx-io's
 * pool to another channel of the process, whose next flush fails the same way: the signature of run 46118932855, where an
 * HTTP/1.1 read loop's close of its channel failed so under a response head's read. Such a channel is ended with
 * `cancel(null)`: ktor-io's clean end without the move, which touches neither buffer (readers see the queued bytes, then
 * the end). The write running then moves its own bytes with its own flush; the socket's writer sends them if it has not
 * ended yet, which a close concurrent with a write cannot order anyway. A channel without autoFlush may hold bytes its
 * writer wrote and did not flush, which a close after its last write must still send: it keeps close(). That close is the
 * caller's to order: a socket whose application writes a channel without autoFlush is closed only by that writer, or once
 * it has stopped ([stopWriterBeforeClose]; the HTTP/2 runtime closes its transport from its frame writer, the server
 * engine stops an HTTP/1.1 connection's response writer before its socket's close). An [abort][closeFromSocketAbort]
 * drops what is queued anyway and never moves.
 */
internal fun ByteChannel.closeFromSocketClose(guard: WriterGuard?) {
    // already ended (closed, or cancelled by a failed writer): nothing to move, and close() would still move
    if (isClosedForWrite) return
    if (autoFlush) {
        cancel(null)
        return
    }
    // the structural guard: a writer the engine named that has not ended may be inside a write right now, so the close
    // must not move; the channel is ended without the move instead, with the engine's cause for a cut stream
    val writer = guard?.writer?.invoke()
    if (writer != null && !writer.isCompleted) cancel(guard.cut) else close()
}

/**
 * The writer of a socket's application write channel, as its owner named it ([guardWriteChannel]): [writer] gives the
 * coroutine that writes the channel (null while there is none yet: nothing has been written), [cut] the cause the channel
 * ends with when the socket closes under that writer (null: a clean end).
 */
internal class WriterGuard(
    val writer: () -> Job?,
    val cut: Throwable?,
)

/**
 * Names the coroutine that writes this socket's application write channel (the one opened with `openWriteChannel()`):
 * the socket's close then ends that channel with ktor-io's close() (which sends what was written and not yet flushed)
 * only once [writer] has ended, and otherwise without the move, with [cut] as its cause ([closeFromSocketClose]).
 * ktor-io's close() moves the channel's write buffer unsynchronized against a write running at that moment, so a close
 * under a live writer could corrupt the buffer, and on the JVM and Android hand a pooled segment to another connection.
 * The engine's own order (the writer stopped first, [stopWriterBeforeClose]) makes the guard's fallback rare; the guard
 * makes a close that comes out of order safe all the same. A socket without a named writer keeps close() (an application
 * that writes and closes its own socket orders the two itself).
 */
@InternalKuicksilverApi
public fun Socket.guardWriteChannel(
    writer: () -> Job?,
    cut: Throwable? = null,
) {
    val guard = WriterGuard(writer, cut)
    if (this is TlsSocket) writerGuard = guard else guardTcpWriteChannel(guard)
}

/** [guardWriteChannel] for a plain TCP socket of the platform. */
internal expect fun Socket.guardTcpWriteChannel(guard: WriterGuard)

/**
 * Ends the application's write side of a socket from the socket's abort, which drops what is queued: `cancel(null)`, ktor's
 * clean end without the move of [closeFromSocketClose]'s close(), whatever the channel's autoFlush. An abort may come
 * while the application writes (the engine's send-stall and idle bounds abort under a writer that is still running), and
 * close() would move the channel's write buffer under that write (see [closeFromSocketClose]). What the writer had not
 * flushed is dropped with the rest.
 */
internal fun ByteChannel.closeFromSocketAbort() {
    if (isClosedForWrite) return
    cancel(null)
}

/**
 * Stops [writer], the coroutine that writes [output] (a socket's write channel without autoFlush), before the socket is
 * closed: the socket's close ends [output] with ktor-io's close(), which moves the channel's write buffer to the socket's
 * writer unsynchronized against a write running at that moment ([closeFromSocketClose]). [writer] is cancelled and
 * awaited for [bound] at most, also when the caller is cancelled (a hard stop is when this runs); a writer cancelled
 * ends at its next suspension, and what it ends the channel with (its own close, or a failure) is its own, written from
 * its own coroutine. A writer still running after [bound] (a write that does not return) is cut off: [output] is ended
 * with `cancel(cause)`, which touches neither buffer, so the socket's close then finds it ended and moves nothing.
 * [stop] is the writer's cancellation cause (null: the default). Returns whether the writer ended within the bound.
 */
@InternalKuicksilverApi
public suspend fun stopWriterBeforeClose(
    writer: Job,
    output: ByteWriteChannel,
    bound: Duration,
    cause: Throwable?,
    stop: kotlinx.coroutines.CancellationException? = null,
): Boolean {
    if (writer.isCompleted) return true
    writer.cancel(stop)
    withContext(NonCancellable) { withTimeoutOrNull(bound) { writer.join() } }
    // the writer's own state, not the wait's result: one that ended as the bound fired has ended
    val ended = writer.isCompleted
    if (!ended) output.cancel(cause)
    return ended
}
