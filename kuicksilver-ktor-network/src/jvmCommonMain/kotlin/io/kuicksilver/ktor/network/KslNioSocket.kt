// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network

import io.ktor.network.selector.InterestSuspensionsMap
import io.ktor.network.selector.SelectInterest
import io.ktor.network.selector.Selectable
import io.ktor.network.selector.SelectorManager
import io.ktor.network.selector.SelectorManagerSupport
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.ServerSocket
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.SocketAddress
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.ReaderJob
import io.ktor.utils.io.WriterJob
import io.ktor.utils.io.availableForRead
import io.ktor.utils.io.cancel
import io.ktor.utils.io.read
import io.ktor.utils.io.reader
import io.ktor.utils.io.write
import io.ktor.utils.io.writer
import io.kuicksilver.io.ChannelCalls
import io.kuicksilver.io.ConnectionEndedException
import io.kuicksilver.io.keptCancellation
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.ClosedSendChannelException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import java.net.Inet6Address
import java.net.StandardSocketOptions
import java.nio.ByteBuffer
import java.nio.channels.ClosedChannelException
import java.nio.channels.ClosedSelectorException
import java.nio.channels.SelectableChannel
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.CoroutineContext
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** Bytes per read of what [KslNioSocket] drops. */
private const val DROP_BUFFER = 8192

/**
 * A ktor-network JVM TCP socket whose read and write loops are Kuicksilver's own; ktor's socket connects, binds, holds the
 * descriptor and closes it.
 *
 * ktor-network 3.6.0's writer (`attachForWritingDirectImpl`, CIOWriter.kt) loops `while (buffer.hasRemaining()) { do { rc =
 * write(buffer) } while (buffer.hasRemaining() && rc > 0) }` inside `channel.read {}`: when the kernel's send buffer is full
 * `write` answers 0 and the outer loop retries at once, so the select after it is never reached. Every peer that reads slower
 * than we write kept a `Dispatchers.IO` thread at 100 % CPU, and the loop cannot be cancelled; some 64 such peers exhaust
 * `Dispatchers.IO` (0.2.1 review). This writer writes what the channel holds, and when `write` answers 0
 * suspends in [SelectorManager.select] on the socket's own selector until the socket is writable again: a slow or silent peer
 * costs a suspended coroutine, and cancelling the socket's job ends the wait. Ktor fixed its writer in 3.6.1 (KTOR-9959); this
 * one stays for what it adds: the bytes the kernel took ([bytesSent]), a reset on failure and the bounded close.
 *
 * Closing: the write channel is closed (without suspending: closeFromSocketClose), the writer drains it and shuts the output down (a FIN, as ktor's writer
 * does), and then the ktor socket is closed, which closes the descriptor once its reader has ended; when the writer had ended
 * already, at once. The drain is bounded by [closeTimeout] when one is set: past it the writer is cancelled. A writer that is cancelled (by that bound or
 * by the socket's job) or fails (a reset, or a failed channel) closes the descriptor itself, so a socket never stays open
 * behind a stalled write, and with a reset, so the peer sees the stream cut, not ended: a FIN goes out only for output the
 * application ended and the writer sent in full.
 * Whoever closes the descriptor, it is never closed under a read or a write of the other loop: the close then waits for the
 * loop to leave its call, which closes the descriptor on the way out ([ChannelCalls]).
 * Writing after [close] fails with an IOException, as with ktor's sockets. The local and remote addresses are taken at
 * construction and stay readable after [close].
 *
 * Reading ([attachForReading]) reads as ktor's reader did; an end of stream read after a send failed (on Linux, a receive
 * after a send that took the peer's reset returns the end) fails the channel with the send's failure ([SendFailures]), so a
 * cut stream never ends as complete, and a failure reaches a channel opened with [openDeliveringReadChannel] after the
 * bytes received before it.
 */
internal class KslNioSocket(
    private val delegate: Socket,
    private val selector: SelectorManager,
    closeTimeout: Duration?,
    /** Accepted by a listener of ours (the leak sentinel's `tcp.accepted`), not connected out (`tcp.socket`). */
    accepted: Boolean = false,
) : Socket by delegate {
    private val selectable: Selectable
    private val nio: SocketChannel

    /**
     * The local address, taken while the socket is open: ktor's socket asks the channel on every read, which throws
     * ClosedChannelException once the socket is closed, and a connected socket's addresses do not change.
     */
    override val localAddress: SocketAddress

    /** The remote address, taken while the socket is open (as [localAddress]). */
    override val remoteAddress: SocketAddress

    init {
        // the connected ktor socket is this one's from here on: a construction that fails closes it, nobody else would
        try {
            selectable = delegate as Selectable
            nio = selectable.channel as SocketChannel
            localAddress = delegate.localAddress
            remoteAddress = delegate.remoteAddress
        } catch (e: Throwable) {
            runCatching { delegate.close() }
            throw e
        }
        trackLeak(if (accepted) "tcp.accepted" else "tcp.socket")
    }

    /** `SO_SNDBUF` and `SO_RCVBUF` of the channel as the system reports them now (a test hook). */
    internal fun bufferSizesForTest(): Pair<Int, Int> =
        nio.getOption(java.net.StandardSocketOptions.SO_SNDBUF) to nio.getOption(java.net.StandardSocketOptions.SO_RCVBUF)

    private val closing = AtomicBoolean(false)

    /** The loops' reads and writes on [nio], and its closes, which run outside them. */
    internal val calls = ChannelCalls()

    /** Set by [abort] before it cancels the writer: the writer then ends without shutting the output down. */
    @Volatile private var aborted = false

    /** The application ended its output and the writer sent all of it: only then does the connection end with a FIN. */
    @Volatile private var outputEnded = false

    @Volatile private var writer: ReaderJob? = null

    /** The application's side of [writer], as given to [attachForWriting] (closeFromSocketClose). */
    @Volatile private var writeChannel: ByteChannel? = null

    /** The writer of [writeChannel] its owner named ([guardWriteChannel]). */
    @Volatile internal var writerGuard: WriterGuard? = null

    /**
     * How long [close] lets the writer drain what is queued before it drops the rest and closes the socket; null: as long as
     * the peer takes. Owned by whoever opened the socket ([setCloseTimeout]): a client's connection 3 s (closing after the
     * response is complete drops nothing it wants), a server's accepted one none of its own, since a fixed bound would cut a
     * slow reader's last response short; whoever accepted the socket bounds it (setCloseTimeout).
     */
    @Volatile internal var closeTimeout: Duration? = closeTimeout

    /** Times a write answered 0 and the writer waited for the socket to become writable (tests). */
    internal val writeWaits = AtomicLong()

    /**
     * Writes of this socket's writer inside `SocketChannel.write` right now, 0 or 1 (tests): whether the writer is in a write
     * of this socket, which sampling every thread's stack cannot tell from another socket's write in the process.
     */
    internal val writesInFlight = AtomicInteger()

    /** Bytes the kernel has taken from the writer ([bytesSent]): the progress of a drain. */
    internal val bytesWritten = AtomicLong()

    /** The ktor socket underneath, for what only it offers ([Selectable.channel], e.g. an abort with SO_LINGER 0). */
    internal val ktorSocket: Socket get() = delegate

    /** False once the descriptor is closed (tests). */
    internal val isOpen: Boolean get() = nio.isOpen

    /** Still registered with a selector: a close the JDK has not finished, its descriptor still held (tests). */
    internal val isRegisteredForTest: Boolean get() = nio.isRegistered

    /** Bytes of the peer's read and dropped since the application stopped reading ([READ_DROP_LIMIT]). */
    internal val inputDropped = MutableStateFlow(0L)

    /** The writer's send failures, for the read side ([SendFailures]). */
    internal val sendFailures = SendFailures()

    /**
     * Held, when set, by the read side once the peer's end of stream was read, before it asks [sendFailures] what that end
     * stands for (tests: a send that fails in between).
     */
    @Volatile internal var atReadEndForTest: (suspend () -> Unit)? = null

    /** How the read loop fails its channel ([openDeliveringReadChannel]). */
    internal val readDelivery: ReadDelivery = ReadDelivery()

    /**
     * Called by an attach once its loop is the socket's, before it looks at the close flag again (tests: a close that
     * lands inside the attach).
     */
    @Volatile internal var inAttachForTest: (() -> Unit)? = null

    private val readerRef = AtomicReference<WriterJob?>(null)

    /** The read loop, once attached. */
    private val reader: WriterJob? get() = readerRef.get()

    /** The read loop has ended, or was never attached (tests). */
    internal val readLoopEnded: Boolean get() = reader?.job?.isCompleted ?: true

    /** The write loop ([writer]) has ended (tests: an abort's order). */
    internal val writeLoopEnded: Boolean get() = writer?.job?.isCompleted ?: true

    /**
     * Kuicksilver's own read loop, as ktor's (`attachForReadingDirectImpl`, CIOReader.kt) reads: into the channel's write
     * buffer, a select for READ when a read answers 0, `shutdownInput` at the peer's end. What it adds is what an end and a
     * failure stand for, and what follows once the application stopped reading: the peer's further bytes are read and
     * dropped ([READ_DROP_LIMIT]), and the receiving direction is never shut down before the peer's end. An end of stream
     * read after a send failed is no end ([SendFailures]): on Linux a receive after a send that took the peer's reset
     * returns the end. A failure reaches a channel opened with [openDeliveringReadChannel] after the bytes received before
     * it ([ReadDelivery]). Ended by [close] or [abort], the channel fails with an IOException ("Socket closed", "The
     * connection was aborted"), or with a send's failure that came first; as on Kotlin/Native. Only the socket's job
     * cancelled under it cancels it with that cancellation.
     */
    override fun attachForReading(channel: ByteChannel): WriterJob {
        if (closing.get()) {
            val e = ConnectionEndedException.LocalClose("Socket closed")
            channel.cancel(e)
            throw e
        }
        // started unconfined, so the loop's own failure handling is in place before a close can cancel it; it reads on
        // [TcpThreads.loops]
        val job = delegate.writer(Dispatchers.Unconfined + CoroutineName("ksl-tcp-reader"), channel) { readLoop(this.channel) }
        if (!readerRef.compareAndSet(null, job)) {
            job.job.cancel()
            throw IllegalStateException("reading channel has already been set")
        }
        inAttachForTest?.invoke()
        // a close() between the check above and the assignment found no read loop to end: this one ends it
        if (closing.get()) {
            val e = ConnectionEndedException.LocalClose("Socket closed")
            job.job.cancel()
            channel.cancel(e)
            throw e
        }
        return job
    }

    private suspend fun readLoop(channel: ByteWriteChannel) {
        selectable.interestOp(SelectInterest.READ, false)
        var atEnd = false
        var sink: ByteBuffer? = null
        try {
            withContext(TcpThreads.loops) {
                while (true) {
                    var rc = 0
                    if (channel.isClosedForWrite) {
                        if (inputDropped.value >= READ_DROP_LIMIT) return@withContext // flow control holds the rest
                        val into = sink ?: ByteBuffer.allocate(DROP_BUFFER).also { sink = it }
                        into.clear()
                        rc = calls.call { nio.read(into) }
                    } else {
                        var failure: IOException? = null
                        channel.unlessStopped {
                            channel.write { buffer ->
                                try {
                                    rc = calls.call { nio.read(buffer) }
                                } catch (e: IOException) {
                                    failure = e // the connection's, also when the application stops reading meanwhile
                                    throw e
                                }
                            }
                        }
                        failure?.let { throw it }
                    }
                    if (rc > 0 && channel.isClosedForWrite) inputDropped.value += rc
                    if (rc < 0) {
                        atEnd = true
                        atReadEndForTest?.invoke()
                        sendFailures.settled()?.let { throw it }
                        return@withContext // the writer scope closes the channel: the peer's end
                    }
                    if (rc == 0) {
                        channel.unlessStopped { channel.flush() }
                        selectable.interestOp(SelectInterest.READ, true)
                        try {
                            selectorClosedAsIo(selector) { selector.select(selectable, SelectInterest.READ) }
                        } finally {
                            selectable.interestOp(SelectInterest.READ, false)
                        }
                    }
                }
            }
        } catch (e: CancellationException) {
            // after a send that failed, the read side fails with that failure; after an abort or a local close, with an
            // IOException that says so: never a CancellationException, which a reading coroutine would take for its own,
            // nor an end, which the peer did not send. A delivering channel keeps what was received before it
            val cause =
                sendFailures.recorded ?: when {
                    aborted -> ConnectionEndedException.LocalClose("The connection was aborted")
                    closing.get() -> ConnectionEndedException.LocalClose("Socket closed")
                    else -> null
                }
            // the read loop's own job cancelled (no close, abort or failed send): Ktor's writer {} would cancel the channel
            // with the JobCancellationException, which ktor-io drops on Android and a JVM without -ea, and flushAndClose
            // it: the reader took this side's cancellation for the peer's FIN. A cancellation that lands while the loop
            // returns, even right after the peer's end (rc < 0), still comes here: withContext throws it on its return. Only
            // one after withContext returned reaches the writer's own check after its block, and that clean end is the
            // peer's, read in full
            readDelivery.fail(channel, cause ?: keptCancellation(e))
            throw e
        } catch (e: Throwable) {
            // a reset, a closed descriptor (the writer failed): the send's failure when one came first, it is the cause
            val cause = sendFailures.recorded ?: if (aborted) ConnectionEndedException.LocalClose("The connection was aborted", e) else e
            readDelivery.fail(channel, cause)
            throw cause
        } finally {
            // never before the peer's end: bytes that arrive after it can make the kernel reset the connection (Apple's, Winsock),
            // with whatever this side still has to send
            if (atEnd) {
                try {
                    nio.shutdownInput()
                } catch (_: ClosedChannelException) {
                } catch (_: IOException) {
                }
            }
        }
    }

    override fun attachForWriting(channel: ByteChannel): ReaderJob {
        if (closing.get()) {
            val e = ConnectionEndedException.LocalClose("Socket closed")
            channel.cancel(e)
            throw e
        }
        check(writer == null) { "writing channel has already been set" }
        val job = delegate.reader(TcpThreads.loops + CoroutineName("ksl-tcp-writer"), channel) { writeLoop(this.channel) }
        writeChannel = channel
        writer = job
        // cancelled (the socket's job, or close()'s bound), maybe before it started: nothing will drain the rest, release the
        // descriptor; a failed writer closed it already (writeLoop), since `reader` completes its job normally after a failure
        job.job.invokeOnCompletion { cause -> if (cause != null) cutOff() }
        inAttachForTest?.invoke()
        // a close() between the check above and the assignment found no write loop to end (as in attachForReading): this
        // one ends it. Left running, the loop waited on the application's channel for good, and the socket's job, whose
        // child it is, never completed although the descriptor was closed
        if (closing.get()) {
            val e = ConnectionEndedException.LocalClose("Socket closed")
            job.job.cancel()
            channel.cancel(e)
            throw e
        }
        return job
    }

    /**
     * One turn of [writeLoop]: waits for bytes, writes what the kernel takes, and waits for room when it took none; false at the
     * channel's end. A method of its own, as Android 7's runtime can abort in a garbage collection under a loop with these
     * calls in a debug build (docs/spec/art7-deopt-loops.md); it did, in this one.
     */
    private suspend fun writeOnce(channel: ByteReadChannel): Boolean {
        if (channel.availableForRead == 0 && !channel.awaitContent()) return false
        var blocked = false
        var refused: Throwable? = null
        sendFailures.send({ it === refused }) {
            channel.read { buffer ->
                writesInFlight.incrementAndGet()
                val n =
                    try {
                        calls.call { nio.write(buffer) }
                    } catch (e: IOException) {
                        // the system's verdict on the connection (a reset, a timeout), not this socket's own close
                        if (e !is ClosedChannelException) refused = e
                        throw e
                    } finally {
                        writesInFlight.decrementAndGet()
                    }
                if (n == 0) blocked = true else bytesWritten.addAndGet(n.toLong())
            }
        }
        if (blocked) {
            writeWaits.incrementAndGet()
            selectable.interestOp(SelectInterest.WRITE, true)
            try {
                selectorClosedAsIo(selector) { selector.select(selectable, SelectInterest.WRITE) }
            } finally {
                selectable.interestOp(SelectInterest.WRITE, false) // writable again: no wake-ups until the next 0
            }
        }
        return true
    }

    private suspend fun writeLoop(channel: ByteReadChannel) {
        selectable.interestOp(SelectInterest.WRITE, false)
        try {
            do {
                val more = writeOnce(channel)
            } while (more)
            outputEnded = true
            // an aborted socket ends with the reset of its close: a FIN first would reach the peer as a clean end
            if (!aborted) {
                try {
                    nio.shutdownOutput()
                } catch (_: ClosedChannelException) {
                } catch (_: IOException) {
                }
            }
        } catch (e: Throwable) {
            // a reset, another I/O error, the application's channel failed (a handler that threw mid-response, or was
            // cancelled) or this writer was cancelled: `reader` closes the channel with it (the application's writes fail)
            // and completes the job normally unless it was cancelled itself, so the descriptor is closed here, with a reset
            // as abort() does: a FIN would end the stream as if complete, and a peer reading to the end of a close-delimited
            // body would take the cut one for the whole
            cutOff()
            throw e
        } finally {
            selectable.interestOp(SelectInterest.WRITE, false)
        }
    }

    /** Closes the descriptor after a writer that did not end the output: with a reset (`SO_LINGER` 0) unless it had ended. */
    private fun cutOff() {
        if (!outputEnded) runCatching { nio.setOption(StandardSocketOptions.SO_LINGER, 0) }
        closeDescriptor()
    }

    /**
     * Closes the descriptor from the writer's side and tells the selector, which resumes the read loop if it waits there for
     * the socket to become readable (it fails with ClosedChannelException). Closing a registered channel only cancels its
     * key, and a cancelled key is never selected again, so without this the reader waited for good: a TLS client whose
     * server reset the connection before its ClientHello went out (a refusal at accept), and whose write then failed on the
     * reset first, waited out its whole handshake timeout.
     */
    private fun closeDescriptor() =
        calls.close {
            runCatching { nio.close() }
            runCatching { selector.notifyClosed(selectable) }
            selector.releaseClosedChannels()
        }

    /** Closes the ktor socket, and the descriptor with it. A loop whose attach the close crossed may still be in a call. */
    private fun closeKtorSocket() =
        calls.close {
            delegate.close()
            selector.releaseClosedChannels()
        }

    override fun close() {
        if (!closing.compareAndSet(false, true)) return
        val w = writer
        if (w == null) {
            closeAfterReader()
            return
        }
        // the ktor socket closes once the writer has ended, at once when it already has (a drained, failed or cancelled writer)
        w.job.invokeOnCompletion { closeAfterReader() }
        delegate.launch(CoroutineName("ksl-tcp-close")) {
            // bounded, the flush too: a peer that stops reading would hold the drain, and with it the socket, as long as it likes
            val drain: suspend () -> Unit = {
                // not a suspending flushAndClose, which would take a waiting application write's slot (closeFromSocketClose)
                try {
                    // stored before [writer] (attachForWriting), so never null here; an abort drops what is queued and
                    // moves nothing under a write that may still run
                    writeChannel?.let { if (aborted) it.closeFromSocketAbort() else it.closeFromSocketClose(writerGuard) }
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Throwable) {
                    // closed or failed already: the writer ends on its own
                }
                w.job.join()
            }
            val bound = closeTimeout
            if (bound == null) {
                drain()
            } else if (withTimeoutOrNull(bound) { drain() } == null) {
                w.job.cancel()
            }
        }
    }

    /**
     * The read loop is cancelled, as ktor's socket cancels its reader at its close, and the ktor socket closes once it has
     * ended: its descriptor is not closed under a read (ktor's socket knows only the loops attached through it).
     */
    private fun closeAfterReader() {
        val r = reader
        if (r == null) {
            closeKtorSocket()
            return
        }
        r.job.cancel()
        r.job.invokeOnCompletion { closeKtorSocket() }
    }

    override fun dispose(): Unit = close()

    /**
     * [abort]: closes at once, dropping what is queued with a reset (`SO_LINGER` 0): the writer is cancelled, which closes
     * the descriptor (as soon as neither loop is inside a call on it), and the ktor socket then closes as after any writer.
     */
    internal fun abort() {
        aborted = true
        runCatching { nio.setOption(StandardSocketOptions.SO_LINGER, 0) }
        // before close(), which may have begun already: its drain then finds the channel ended, and moves nothing
        writeChannel?.let { runCatching { it.closeFromSocketAbort() } }
        afterAbortChannelEndForTest?.let { runCatching { it() } }
        close()
        writer?.job?.cancel()
    }

    /** Called by [abort] once the application's channel has ended, before its close (tests: no FIN first). */
    @Volatile internal var afterAbortChannelEndForTest: (() -> Unit)? = null
}

/**
 * A ktor-network JVM listening socket whose accepted sockets are [KslNioSocket]s. It accepts from the channel itself:
 * ktor-network 3.6.1's `accept` sets the accepted channel's options with nothing around it, where a failure is the
 * connection's own and the channel must not stay open. [refuseIpv6]: it was bound to 0.0.0.0 on a dual-stack channel, for want
 * of an AF_INET one, so a connection of an IPv6 client is closed here, before anything reads it.
 */
internal class KslNioServerSocket(
    private val delegate: ServerSocket,
    private val selector: SelectorManager,
    private val refuseIpv6: Boolean = false,
) : ServerSocket by delegate {
    private val selectable: Selectable
    private val nio: ServerSocketChannel

    /** The bound address, taken while the socket is open: ktor's server socket asks the channel, which throws once closed. */
    override val localAddress: SocketAddress

    init {
        // the bound ktor socket is this one's from here on: a construction that fails closes it, nobody else would
        try {
            selectable = delegate as Selectable
            nio = selectable.channel as ServerSocketChannel
            localAddress = delegate.localAddress
        } catch (e: Throwable) {
            runCatching { delegate.close() }
            throw e
        }
        trackLeak("tcp.listener")
    }

    /** False once the descriptor is closed (tests). */
    internal val isOpen: Boolean get() = nio.isOpen

    /** A selector still knows the channel, so its descriptor is open behind the closed channel. */
    internal val isRegisteredForTest: Boolean get() = nio.isRegistered

    /** The accepts on [nio], and its close, which runs outside them (as [KslNioSocket]'s). */
    internal val calls = ChannelCalls()

    /** Completed once the channel is closed, which an accept that was inside its call may do after [close] returned. */
    private val channelClosed = Job()

    /** An accept was asked for, so the channel may be registered with the selector. */
    @Volatile private var accepts = false

    /**
     * Suspends until the descriptor of this closed listener is closed: at once for a channel the selector never saw, else
     * once a selection deregistered it ([releaseClosedChannels] has the JDK's rule).
     */
    internal suspend fun released() {
        channelClosed.join()
        if (!accepts) return
        selectOnce(selector, ReleaseState())
        while (nio.isRegistered) delay(1.milliseconds) // no selection: a selector that is closing deregisters as it goes
    }

    /** Called with each channel accepted, before its options are set (tests: one whose setup fails). */
    @Volatile internal var acceptedForTest: ((SocketChannel) -> Unit)? = null

    /**
     * The next connection. One that cannot be set up, or that [refuseIpv6] refuses, is closed, and the accept goes on to the
     * next: only the listener's own failure fails it. A selector that closed while this listener is open ends it: the
     * listener is closed and the accept fails with [SelectorClosedException], as on a closed listener, since no accept
     * could ever wait again.
     */
    override suspend fun accept(): Socket {
        accepts = true
        while (true) {
            val channel = calls.call { nio.accept() }
            if (channel != null) {
                val socket =
                    try {
                        acceptedForTest?.invoke(channel)
                        // an IPv4 client comes through a dual-stack channel as its IPv4 address
                        if (refuseIpv6 && channel.socket().inetAddress is Inet6Address) {
                            channel.close()
                            continue
                        }
                        channel.configureBlocking(false)
                        channel.setOption(StandardSocketOptions.TCP_NODELAY, true)
                        NioAcceptedSocket(channel, selector)
                    } catch (_: IOException) {
                        runCatching { channel.close() }
                        continue
                    } catch (e: Throwable) {
                        runCatching { channel.close() }
                        throw e
                    }
                return KslNioSocket(socket, selector, closeTimeout = null, accepted = true) // the engine owns the bound
            }
            selectable.interestOp(SelectInterest.ACCEPT, true)
            try {
                selectorClosedAsIo(selector) { selector.select(selectable, SelectInterest.ACCEPT) }
            } catch (e: SelectorClosedException) {
                runCatching { close() }
                throw e
            } finally {
                selectable.interestOp(SelectInterest.ACCEPT, false)
            }
        }
    }

    override fun close(): Unit =
        calls.close {
            try {
                delegate.close()
            } finally {
                channelClosed.complete()
            }
        }

    override fun dispose(): Unit = close()
}

/**
 * The connected [channel] a [KslNioServerSocket] accepted, as [KslNioSocket] wants the socket under it: the selector's
 * [Selectable], the addresses, the job and the close (ktor-network's own is internal to it). [KslNioSocket] runs its own
 * loops, so this one attaches none.
 */
private class NioAcceptedSocket(
    override val channel: SocketChannel,
    private val selector: SelectorManager,
) : Socket,
    Selectable {
    override val localAddress: SocketAddress = ktorAddress(channel.localAddress)
    override val remoteAddress: SocketAddress = ktorAddress(channel.remoteAddress)
    override val socketContext: CompletableJob = Job()
    override val coroutineContext: CoroutineContext get() = socketContext
    override val suspensions: InterestSuspensionsMap = InterestSuspensionsMap()

    private val closed = AtomicBoolean(false)

    // the read and the write loop each switch their own interest, from their own threads
    private val ops = AtomicInteger(0)

    override val isClosed: Boolean get() = closed.get()

    override val interestedOps: Int get() = ops.get()

    override fun interestOp(
        interest: SelectInterest,
        state: Boolean,
    ) {
        ops.updateAndGet { if (state) it or interest.flag else it and interest.flag.inv() }
    }

    override fun attachForReading(channel: ByteChannel): WriterJob = error("read through KslNioSocket")

    override fun attachForWriting(channel: ByteChannel): ReaderJob = error("written through KslNioSocket")

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        try {
            channel.close()
        } catch (_: IOException) {
        } finally {
            ops.set(0)
            selector.notifyClosed(this) // resumes the waits registered on it with ClosedChannelException
            socketContext.complete()
        }
    }

    override fun dispose(): Unit = close()
}

/**
 * [address] of a connected channel as ktor's, without a name lookup; null (the channel is not connected any more) throws the
 * [ClosedChannelException] it stands for. A scoped IPv6 address keeps its scope, which the raw bytes do not hold.
 */
internal fun ktorAddress(address: java.net.SocketAddress?): SocketAddress {
    val inet = address as? java.net.InetSocketAddress ?: throw ClosedChannelException()
    val ip = inet.address ?: throw ClosedChannelException()
    val scoped = ip is java.net.Inet6Address && (ip.scopeId != 0 || ip.scopedInterface != null)
    return if (scoped) InetSocketAddress(ip.hostAddress.orEmpty(), inet.port) else InetSocketAddress(ip.address, inet.port)
}

/**
 * Makes this selector run one selection, so that the channels closed on it are really closed: their descriptors released,
 * and a socket closed with `SO_LINGER` 0 ([KslNioSocket.abort]) sending its reset.
 *
 * The JDK closes a non-blocking channel that is still registered with a selector only once a selection of that selector
 * deregisters its cancelled key (`SocketChannelImpl.implCloseNonBlockingMode`: `tryClose()` refuses while `isRegistered()`;
 * `SelectorImpl.processDeregisterQueue` then calls `kill()`, which closes the descriptor). ktor's `ActorSelectorManager`
 * selects only while some interest is pending: `notifyClosed` cancels the key and wakes a selection in progress, but a
 * selector with nothing pending waits on its queue and never selects again until the next interest. Its socket stayed
 * open behind the closed channel: an aborted connection sent no reset and no FIN (the peer waited for ever), and a closed
 * one kept its descriptor (its peer's writes were still taken). A listener closed on an idle selector after an accept
 * was given up refused connections at once when tried (ktor's server socket); who needs its descriptor gone waits for that
 * ([KslNioServerSocket.released]).
 *
 * The selection is asked for with an interest that is ready at once: WRITE on a new datagram channel (the sink of a pipe
 * where none can be opened, see [openWaker]). Requests are coalesced per selector: one round runs at a time, and a request
 * made while one runs gets one more round after it (a round deregisters only the keys cancelled before it starts), so
 * closing many sockets at once costs a few rounds, not one waker each. The waker's own key is deregistered by the next
 * selection in turn: at most one waker waits per idle selector. A round that cannot open any waker is counted
 * ([releaseFailures]); the closed channels then wait for the selector's next selection, as before.
 */
internal fun SelectorManager.releaseClosedChannels() {
    val state = synchronized(releaseStates) { releaseStates.getOrPut(this) { ReleaseState() } }
    state.requests.incrementAndGet()
    state.requested.set(true)
    if (!state.running.compareAndSet(false, true)) return // the round in flight, or the one after it, serves this one
    val selector = this
    @OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class)
    kotlinx.coroutines.GlobalScope.launch(TcpThreads.loops + CoroutineName("ksl-selector-release")) {
        while (true) {
            state.requested.set(false) // the requests before this point are served by the round below
            state.rounds.incrementAndGet()
            state.maxInFlight.accumulateAndGet(state.inFlight.incrementAndGet(), ::maxOf)
            try {
                selectOnce(selector, state)
            } finally {
                // whatever the round did (a cancellation included), the selector can have another one
                state.inFlight.decrementAndGet()
                state.running.set(false)
            }
            // a request after the reset above: one more round, unless its own caller started it
            if (!state.requested.get() || !state.running.compareAndSet(false, true)) break
        }
    }
}

/**
 * Per selector: a release round runs ([running]), and a request came since the running round started ([requested]); the
 * rest is counted for tests.
 */
internal class ReleaseState {
    val running = AtomicBoolean(false)
    val requested = AtomicBoolean(false)

    /** Requests made. */
    val requests = AtomicLong()

    /** Rounds started. */
    val rounds = AtomicLong()

    /** Rounds running now, and the most that ever ran at once (1 with the coalescing). */
    val inFlight =
        java.util.concurrent.atomic
            .AtomicInteger()
    val maxInFlight =
        java.util.concurrent.atomic
            .AtomicInteger()

    /** Wakers opened and closed. */
    val wakersOpened = AtomicLong()
    val wakersClosed = AtomicLong()
}

/** This selector's release state, null before its first request (tests). */
internal fun SelectorManager.releaseStateForTest(): ReleaseState? = synchronized(releaseStates) { releaseStates[this] }

/** The release state of each selector, dropped with the selector. */
private val releaseStates = java.util.WeakHashMap<SelectorManager, ReleaseState>()

/** Release rounds that could open no waker (no datagram channel and no pipe: descriptors exhausted). */
internal val releaseFailures = AtomicLong()

/**
 * A wait on a socket's ktor-network selector that ended because the selector is closed while the socket's owner still runs:
 * an I/O failure of the socket, as a closed socket's. Its cause is what ended the selector's selection loop when it died by
 * itself and that is known ([selectorDeathCause]), the wait's own end ([wait], then also suppressed) otherwise.
 */
internal class SelectorClosedException(
    death: Throwable?,
    wait: Throwable,
) : IOException(
        if (death == null) "the socket's selector is closed" else "the socket's selector is closed: its selection loop failed: $death",
        death ?: wait,
    ) {
    init {
        if (death != null && death !== wait) addSuppressed(wait)
    }
}

/**
 * Runs [block], a wait on [selector] (or a call that waits on it: accept, connect), with the selector's closure as the I/O
 * failure it is for the socket ([SelectorClosedException]). ktor-network 3.6.1's `ActorSelectorManager` ends such a wait in
 * four ways, none an IOException: a wait registered when the selector is closed is resumed with
 * `ClosedSelectorCancellationException`, a CancellationException that is not the waiter's own (its coroutine then ended as
 * cancelled, silently: a listener stopped accepting with nothing said); one still queued then with
 * `ClosedSendChannelException`; one that comes after the close with `java.nio.channels.ClosedSelectorException` (both
 * IllegalStateExceptions); and a wait registered when the selection loop died by itself (the loop catches any failure,
 * closes the selector and hands that failure to the waits registered then) with that failure, whatever it is. The first
 * three always mean a closed selector. Any other end that is no IOException counts as the fourth when the selector is
 * known closed: its death was recorded ([selectorDeathCause]) or a probe selection fails ([selectorIsClosed]); otherwise
 * it passes as it is. An IllegalArgumentException or a SecurityException (a connect's unresolved or unsupported address,
 * a refused permission) is about the call, not the selector: it is not probed. An IOException passes as it is, also a
 * death whose failure is itself an IOException: the waits registered then get that IOException (the accept loop backs
 * off once, with a warning, and its next accept meets the closed selector and closes the listener). The engine's accept
 * loop rethrew the ClosedSelectorException, and nothing handled it: the thread's uncaught exception handler killed the
 * Android process (CI 19, API 24). The waiter's own cancellation always stays a cancellation, whatever ended the wait, and
 * a virtual machine error passes.
 */
internal suspend inline fun <T> selectorClosedAsIo(
    selector: SelectorManager,
    block: () -> T,
): T =
    try {
        block()
    } catch (e: Throwable) {
        if (e is VirtualMachineError) throw e
        currentCoroutineContext().ensureActive() // the waiter's own cancellation, whatever ended the wait
        if (e is IOException) throw e
        throw selectorWaitFailure(selector, e)
    }

/** [selectorClosedAsIo]'s verdict on [e], a wait's end that is no IOException, while the waiter is active. */
internal suspend fun selectorWaitFailure(
    selector: SelectorManager,
    e: Throwable,
): Throwable =
    when {
        e is SelectorManagerSupport.ClosedSelectorCancellationException ||
            e is ClosedSelectorException ||
            e is ClosedSendChannelException -> SelectorClosedException(selectorDeathCause(selector), e)

        selectorDeathCause(selector) != null -> SelectorClosedException(selectorDeathCause(selector), e)

        // about the call (a connect's address, a permission), not the selector: no probe
        e is IllegalArgumentException || e is SecurityException -> e

        selectorIsClosed(selector) -> SelectorClosedException(selectorDeathCause(selector), e)

        else -> e
    }

/**
 * Whether [selector] is closed, by a probe: one selection of WRITE on a waker channel, ready at once. A closed selector
 * fails it without waiting (or resumes it with its close); an open one selects it within [SELECTOR_PROBE_TIMEOUT]. False
 * when no waker can be opened or the selection takes longer: not known closed. The caller's own cancellation is rethrown.
 */
internal suspend fun selectorIsClosed(selector: SelectorManager): Boolean {
    val waker = openWaker(selector) ?: return false
    val selectable = WakerSelectable(waker)
    try {
        waker.configureBlocking(false)
        selectable.interestOp(SelectInterest.WRITE, true)
        withTimeoutOrNull(SELECTOR_PROBE_TIMEOUT) { selectWaker(selector, selectable) }
        return false
    } catch (e: IOException) {
        return false // the waker's own failure: not the selector's
    } catch (e: Throwable) {
        if (e is VirtualMachineError) throw e
        currentCoroutineContext().ensureActive()
        return true
    } finally {
        runCatching { waker.close() }
        runCatching { selector.notifyClosed(selectable) }
    }
}

/** How long [selectorIsClosed] waits for its selection. */
private val SELECTOR_PROBE_TIMEOUT: Duration = 5.seconds

/**
 * A channel writable at once and never written: a datagram channel, or the sink of a pipe whose source is closed where no
 * datagram channel opens; null when neither does.
 *
 * Not a pipe first: the waker is closed while still registered, and closing a registered channel moves a dead descriptor
 * (`/dev/null` on Android) onto its own with `dup2` (`FileDispatcherImpl.preClose0`). On a Linux kernel before 4.1 (Android
 * 7 devices, among others) a `poll` running across that `dup2` can find the replaced file's reference count already zero
 * and take the descriptor for closed instead of retrying (fixed by "fs/file.c: __fget() and dup2() atomicity rules"): it
 * reports `POLLNVAL`. A pipe's sink then throws `Error("POLLNVAL detected")` from the selection
 * (`SinkChannelImpl.translateReadyOps`), which kills the selector and every connection on it; a datagram channel reports
 * the key not ready and the next selection goes on. Android's selector is the one exposed: it polls, where desktop Linux
 * JVMs use epoll, which does not report `POLLNVAL`.
 */
internal fun openWaker(selector: SelectorManager): SelectableChannel? =
    runCatching<SelectableChannel> { selector.provider.openDatagramChannel() }
        .recoverCatching {
            val pipe = selector.provider.openPipe()
            pipe.source().close() // never registered: closed at once
            pipe.sink()
        }.getOrNull()

/** One selection on [selector]: WRITE on a waker channel, ready at once; bounded, for a selector that closes meanwhile. */
private suspend fun selectOnce(
    selector: SelectorManager,
    state: ReleaseState,
) {
    val waker = openWaker(selector)
    if (waker == null) {
        releaseFailures.incrementAndGet()
        return
    }
    state.wakersOpened.incrementAndGet()
    val selectable = WakerSelectable(waker)
    try {
        waker.configureBlocking(false)
        selectable.interestOp(SelectInterest.WRITE, true)
        withTimeoutOrNull(RELEASE_SELECTION_TIMEOUT) { selectWaker(selector, selectable) }
    } catch (_: Throwable) {
        // the caller's own cancellation passes. Anything else, ClosedSelectorCancellationException among it, is the
        // selector's end: it deregisters everything
        currentCoroutineContext().ensureActive()
    } finally {
        runCatching { waker.close() }
        state.wakersClosed.incrementAndGet()
        runCatching { selector.notifyClosed(selectable) }
    }
}

/** How long a release round waits for its selection. */
private val RELEASE_SELECTION_TIMEOUT: Duration = 5.seconds

/**
 * Waits until [selector] selected [waker] for WRITE, or fails with the selector's end; the caller bounds it. A wait without an
 * answer is asked for again every [SELECTION_ASKED_AGAIN]: ktor-network 3.6.3's `ActorSelectorManager` can leave one
 * unanswered for good when it closes at that moment. Its queue takes a slot first and fills it after
 * (`LockFreeMPSCQueueCore.addLast`), and its loop, which fails what is still queued as it ends, takes a slot not yet
 * filled for the end of the queue. A server's hard stop closes the selector just as its listener is released, so such a
 * wait held the server's end for the whole bound. A closed selector refuses the next wait at once.
 */
private suspend fun selectWaker(
    selector: SelectorManager,
    waker: WakerSelectable,
) {
    do {
        val selected = askForSelection(selector, waker)
    } while (!selected)
}

/** One wait of [selectWaker]; false when it had no answer in time, its place among [waker]'s waits then free for the next. */
private suspend fun askForSelection(
    selector: SelectorManager,
    waker: WakerSelectable,
): Boolean {
    val selected = withTimeoutOrNull(SELECTION_ASKED_AGAIN) { selector.select(waker, SelectInterest.WRITE) } != null
    if (!selected) waker.suspensions.removeSuspension(SelectInterest.WRITE)
    return selected
}

/** How long one wait for a waker's selection goes without an answer before it is asked for again ([selectWaker]). */
private val SELECTION_ASKED_AGAIN: Duration = 100.milliseconds

/** The channel [releaseClosedChannels] waits on, as ktor's selector wants a [Selectable]. */
private class WakerSelectable(
    override val channel: java.nio.channels.SelectableChannel,
) : Selectable {
    override val suspensions: io.ktor.network.selector.InterestSuspensionsMap =
        io.ktor.network.selector
            .InterestSuspensionsMap()

    @Volatile private var ops = 0

    override val isClosed: Boolean get() = !channel.isOpen

    override val interestedOps: Int get() = ops

    override fun interestOp(
        interest: SelectInterest,
        state: Boolean,
    ) {
        ops = if (state) ops or interest.flag else ops and interest.flag.inv()
    }

    override fun close() {
        channel.close()
    }

    override fun dispose() {
        close()
    }
}
