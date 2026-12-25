// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network

import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.ClosedByteChannelException
import io.ktor.utils.io.InternalAPI
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.io.keptCause
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/**
 * Opens this socket's read channel so that a failure of the connection reaches the reader only after every byte received
 * before it: the bytes stay readable, and the read past them fails with the failure, never ends cleanly.
 *
 * ktor-io's `ByteChannel` drops what it holds when it is cancelled (`readBuffer` throws as soon as a cause is set), and
 * ktor's `openReadChannel` hands out such a channel: a response the peer sent completely before resetting the connection
 * (a 413 or 401 to an upload the server stopped reading, which its close over unread data answers with a reset, RFC 9112
 * section 9.6) was lost when the reader had not taken it yet. The engines read through this. On sockets of this module
 * (TCP on every platform, [TlsSocket]); on any other socket it is `openReadChannel`. Applications read a [TlsSocket]
 * through its public [TlsSocket.openReadChannel], which is this.
 */
@InternalKuicksilverApi
public fun Socket.openDeliveringReadChannel(): ByteReadChannel {
    val delivery = readDelivery() ?: return openReadChannel()
    val inner = ByteChannel(false)
    val view = DeliveringReadChannel(inner)
    // registered before the attach, so the read loop never fails the channel past it; one view a socket, and none left
    // behind by an attach that failed (a second read channel, a closed socket)
    check(delivery.register(view)) { "reading channel has already been set" }
    try {
        attachForReading(inner)
    } catch (e: Throwable) {
        delivery.unregister(view)
        throw e
    }
    return view
}

/** The [ReadDelivery] of a socket of this module, or null. */
internal fun Socket.readDelivery(): ReadDelivery? = if (this is TlsSocket) readDelivery else tcpReadDelivery()

/** The [ReadDelivery] of a platform TCP socket of this module, or null for any other socket. */
internal expect fun Socket.tcpReadDelivery(): ReadDelivery?

/**
 * How a socket's read loop fails its read channel: through the [DeliveringReadChannel] that [openDeliveringReadChannel]
 * put in front of it, after its buffered bytes; any other channel is cancelled, as ktor's sockets do. Called by the loop
 * that writes into the channel, on its own coroutine (the channel's writer is single).
 */
@OptIn(ExperimentalAtomicApi::class)
internal class ReadDelivery {
    private val registered = AtomicReference<DeliveringReadChannel?>(null)

    private val view: DeliveringReadChannel? get() = registered.load()

    /** Registers [view]; false when one is registered already (a socket has one read channel). */
    fun register(view: DeliveringReadChannel): Boolean = registered.compareAndSet(null, view)

    /** Takes back [view], whose channel was not attached. */
    fun unregister(view: DeliveringReadChannel) {
        registered.compareAndSet(view, null)
    }

    /** Whether [channel] is the inner channel of a [DeliveringReadChannel]: its failure goes through [fail] alone. */
    fun delivers(channel: Any): Boolean = view?.inner === channel

    /** Fails [channel] with [cause]: after its buffered bytes when it [delivers], else at once. Never suspends. */
    fun fail(
        channel: ByteWriteChannel,
        cause: Throwable,
    ) {
        val v = view
        if (v != null && v.inner === channel) v.failAfterBuffered(cause) else channel.cancel(keptCause(cause))
    }

    /**
     * [fail] from outside the loop that writes into [channel] (the socket's end stops that loop from another thread): what
     * the channel holds already stays readable when it [delivers], and the reads past it fail with [cause], as after [fail].
     * Any other channel is cancelled, as ktor's sockets do (a TlsSocket attaches no other: it refuses ktor's). Never
     * suspends.
     */
    fun failFromOutside(
        channel: ByteReadChannel,
        cause: Throwable,
    ) {
        val v = view
        if (v != null && v.inner === channel) v.failFromOutside(cause) else channel.cancel(keptCause(cause))
    }

    /**
     * Records that [channel]'s stream ended cleanly (the peer's close_notify), before its writer closes it: the first end
     * recorded wins, so an end of the socket after it ([failFromOutside]) leaves the clean end alone. Called by the loop
     * that writes into the channel.
     */
    fun endCleanly(channel: ByteWriteChannel) {
        val v = view
        if (v != null && v.inner === channel) v.endCleanly()
    }
}

/**
 * [inner] as the socket's read loop fills it, failing with a recorded failure only once what [inner] already holds was
 * read (as `TlsConnection`'s input does). A failure is never a clean end: `isClosedForRead` stays false and every read
 * past the delivered bytes throws it, as a cancelled channel's reads do (ClosedByteChannelException with the failure as
 * its cause).
 */
@OptIn(InternalAPI::class, ExperimentalAtomicApi::class)
internal class DeliveringReadChannel(
    internal val inner: ByteChannel,
) : ByteReadChannel {
    // the first end recorded stays the one reported: the socket's end (failFromOutside) and the writer's own end that
    // follows it (the writer then finds its channel closed) may come from two threads; a clean end ([CLEAN], the peer's
    // close_notify) recorded first is never turned into a failure
    private val recorded = AtomicReference<Throwable?>(null)

    private val failure: Throwable? get() = recorded.load().takeIf { it !== CLEAN }

    // set once a read threw the failure: every later read throws it too, also when the writer flushed a last chunk after
    // the end from outside (failFromOutside does not wait for the writer), so no byte appears after a failure was reported
    @Volatile private var failureReported = false

    private fun record(cause: Throwable) {
        recorded.compareAndSet(null, cause as? ClosedByteChannelException ?: ClosedByteChannelException(cause))
    }

    /** The clean end: recorded unless an end was already (see [recorded]). */
    fun endCleanly() {
        recorded.compareAndSet(null, CLEAN)
    }

    private fun reportFailure(f: Throwable): Nothing {
        failureReported = true
        throw f
    }

    /**
     * Records [cause] and closes [inner] cleanly without waiting (its writer's own coroutine calls this): its bytes stay
     * readable, then reads fail with [cause]. An [inner] the reader cancelled already keeps its own cause.
     */
    fun failAfterBuffered(cause: Throwable) {
        if (inner.closedCause != null) return // cancelled by the reader: its cause stays the one reported
        record(cause)
        inner.close()
    }

    /**
     * [failAfterBuffered] from another thread than [inner]'s writer: `close` would flush the writer's buffer under it, so
     * [inner] ends with a `cancel` without a cause instead, which ktor-io's `ByteChannel` takes as a clean close that leaves
     * what was flushed readable (`CloseToken(null)`: no cause, `isClosedForRead` once drained) and touches nothing of the
     * writer's. What the writer flushes after it is still delivered; its next write fails, and its own failure finds this
     * one recorded.
     */
    fun failFromOutside(cause: Throwable) {
        if (inner.closedCause != null) return // cancelled by the reader: its cause stays the one reported
        // closed by its writer already (a clean end, or a failure recorded before the close): that end stays
        if (inner.isClosedForWrite) return
        record(cause)
        inner.cancel(null)
    }

    // an inner the reader cancelled keeps the reader's own cause, whatever failure came after
    override val closedCause: Throwable? get() = inner.closedCause ?: failure

    // in this order: the failure is recorded before inner closes, so a failure between the two reads is never a clean end
    override val isClosedForRead: Boolean get() = inner.isClosedForRead && (failure == null || inner.closedCause != null)

    override val readBuffer: kotlinx.io.Source get() {
        val f = failure
        if (f != null && inner.closedCause == null && (failureReported || inner.isClosedForRead)) reportFailure(f)
        return inner.readBuffer
    }

    override suspend fun awaitContent(min: Int): Boolean {
        if (failureReported && inner.closedCause == null) failure?.let { throw it }
        val enough = inner.awaitContent(min)
        if (!enough) failure?.let { reportFailure(it) }
        return enough
    }

    override fun cancel(cause: Throwable?) {
        inner.cancel(keptCause(cause))
    }

    private companion object {
        /** [recorded]'s mark of a clean end. */
        val CLEAN = ClosedByteChannelException(null)
    }
}

/**
 * How many bytes a TCP socket reads and drops once the application stopped reading (it cancelled the read channel) while
 * the connection goes on. The connection must outlive that stop: a response may still be on its way out. So the peer's bytes
 * are taken, its end or its reset is still noticed, and a close finds no unread input, which the kernel would answer with a
 * reset. Past the limit the read loop ends and the rest is left to flow control: a peer that sends for ever costs neither a
 * coroutine nor the traffic, and a close then does leave input unread and can reset the connection. The socket's close ends
 * the dropping in any case: reading on after it, the staged close of RFC 9112 section 9.6, is the caller's (an HTTP server's).
 */
internal const val READ_DROP_LIMIT: Long = 256L * 1024

/**
 * Runs [block], which hands input to this channel. Its failure is dropped when the application has stopped reading: the
 * channel ended then, not the connection. A cancellation of the caller is thrown all the same.
 */
internal suspend inline fun ByteWriteChannel.unlessStopped(block: () -> Unit) {
    try {
        block()
    } catch (e: Exception) {
        if (!isClosedForWrite) throw e
        currentCoroutineContext().ensureActive()
    }
}
