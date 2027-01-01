// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.request.HttpRequestData
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.InternalAPI
import io.kuicksilver.io.keptCause
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import kotlinx.io.Buffer
import kotlinx.io.Sink
import kotlinx.io.Source
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/**
 * What the transport under an [Activity] knows of the progress and no [Activity.tick] tells: a request body that waits in
 * the connection for its turn behind other requests' while the peer reads them (HTTP/2 and HTTP/3, RFC 9218 section 10).
 */
internal interface TransportProgress {
    /** When the exchange's data last moved, on the transport's clock; a value below an earlier one says nothing new. */
    suspend fun movedAt(): Long

    /** Milliseconds from [at], a [movedAt], to now. */
    fun millisSince(at: Long): Long
}

/**
 * Progress of one exchange, in either direction, for the socket timeout. Ktor defines `socketTimeoutMillis` as the
 * "maximum time of inactivity between two data packets", and the CIO engine applies it to every socket read and write.
 * Here one timer ([within]) covers a phase that sends and receives at once (a request body going out while the
 * response head is awaited) and restarts at every [tick]: the body's progress and the response's bytes both count, so
 * an upload that keeps moving never times out, and one that stalls (the peer stops reading, the application stops
 * writing) times out [within]'s `millis` after its last progress.
 */
internal class Activity {
    private val ticks = MutableStateFlow(0L)

    /** Tests: the watchdogs waiting for a tick now. */
    internal val watchingForTest get() = ticks.subscriptionCount

    /** Test hook: runs in the watchdog once it saw a tick, still inside the inactivity timeout. */
    internal var tickSeenForTest: (suspend () -> Unit)? = null

    /** Data moved. */
    fun tick() {
        ticks.update { it + 1 }
    }

    /**
     * Runs [block]; when [millis] pass without a [tick], [onExpiry] runs, [block] is cancelled and [timeout] is thrown
     * instead. [onExpiry] is for a [block] that cancellation does not reach (one that switches to another `Job`, as the
     * vendored response reader does with the call's context): closing its connection ends its wait. Whichever ends
     * first wins: once [block] has returned or thrown, an expiry that fired at the same moment is dropped (the watchdog
     * can still run after its cancellation, which does not stop a timer that already fired, or on another thread).
     */
    @OptIn(ExperimentalAtomicApi::class)
    suspend fun <T> within(
        millis: Long,
        timeout: (CancellationException) -> Throwable,
        onExpiry: () -> Unit = {},
        // while true the timer stands still (an HTTP/3 connection whose stall detection declared a stall: its own
        // abandonAfter governs then); when it turns false the timer starts over, as if data had moved
        hold: StateFlow<Boolean>? = null,
        // asked when no tick came within [millis]: data that moved meanwhile moves the expiry to [millis] after it
        transport: TransportProgress? = null,
        block: suspend () -> T,
    ): T {
        var expired: Inactive? = null
        val settled = AtomicBoolean(false) // claimed by the first of the block's end and the expiry
        try {
            return coroutineScope {
                val scope = this
                val watchdog =
                    launch {
                        var seen = ticks.value
                        var movedAt = transport?.movedAt() ?: Long.MIN_VALUE
                        var left = millis
                        while (true) {
                            if (hold != null && hold.value) {
                                hold.first { !it }
                                seen = ticks.value
                                left = millis
                                continue
                            }
                            val start = seen
                            // a tick seen as the timeout fires is progress (withTimeoutOrNull drops what the wait returned
                            // when the timeout lands after it): the count is read again before the timeout counts
                            val moved =
                                withTimeoutOrNull(left) {
                                    if (hold == null) {
                                        ticks.first { it != start }
                                    } else {
                                        combine(ticks, hold) { t, h -> t != start || h }.first { it }
                                    }
                                    tickSeenForTest?.invoke()
                                }
                            if (moved != null || ticks.value != start) {
                                seen = ticks.value
                                left = millis
                                continue
                            }
                            if (hold?.value == true) continue // the hold came as the timer ran out: it stands still
                            if (transport != null) {
                                val at = transport.movedAt()
                                if (ticks.value != start || hold?.value == true) continue // while it was asked
                                if (at > movedAt) {
                                    movedAt = at
                                    left = millis - transport.millisSince(at)
                                    if (left > 0) continue
                                }
                            }
                            break
                        }
                        if (!settled.compareAndSet(false, true)) return@launch // the block ended first
                        val inactive = Inactive(millis)
                        expired = inactive
                        onExpiry()
                        scope.cancel(inactive)
                    }
                try {
                    block()
                } finally {
                    settled.compareAndSet(false, true)
                    watchdog.cancel()
                }
            }
        } catch (e: Throwable) {
            // cancelled, or failed because [onExpiry] closed what it was waiting on
            currentCoroutineContext().ensureActive() // the caller was cancelled: not a timeout
            expired?.let { throw timeout(it) }
            throw e
        }
    }

    private class Inactive(
        millis: Long,
    ) : CancellationException("no data moved for $millis ms")
}

/**
 * [block] under [millis] (the request's socket timeout, [socketTimeoutMillis]) as an inactivity timeout over [activity]
 * (see [Activity.within] for [onExpiry], [hold] and [transport]); no timeout when either is absent. [cause] gives the
 * timeout's cause, the expiry itself by default (an HTTP/3 request gives the stall its connection was in, if any).
 */
internal suspend fun <T> withSocketInactivityTimeout(
    request: HttpRequestData,
    millis: Long?,
    activity: Activity?,
    onExpiry: () -> Unit = {},
    cause: (CancellationException) -> Throwable = { it },
    // [Activity.within]'s hold: the HTTP/3 stall in force
    hold: StateFlow<Boolean>? = null,
    // [Activity.within]'s transport: the progress of the request's own stream
    transport: TransportProgress? = null,
    block: suspend () -> T,
): T {
    if (millis == null || activity == null) return block()
    return activity.within(millis, { request.socketTimeoutException(millis, cause(it)) }, onExpiry, hold, transport, block)
}

/** [delegate], with a [Activity.tick] at every flush: the bytes before it were taken by the transport. */
@OptIn(InternalAPI::class)
internal class ActivityOutput(
    private val delegate: ByteWriteChannel,
    private val activity: Activity,
) : ByteWriteChannel {
    override val isClosedForWrite: Boolean get() = delegate.isClosedForWrite
    override val closedCause: Throwable? get() = delegate.closedCause
    override val writeBuffer: Sink get() = delegate.writeBuffer

    override suspend fun flush() {
        delegate.flush()
        activity.tick()
    }

    override suspend fun flushAndClose() {
        delegate.flushAndClose()
        activity.tick()
    }

    override fun cancel(cause: Throwable?) {
        delegate.cancel(keptCause(cause))
    }
}

/**
 * [delegate], with a [Activity.tick] whenever data arrives. Reads go straight to [delegate]'s buffer (as
 * [SocketTimeoutChannel]), so wrapping a connection's input for one response head never reads past it.
 */
@OptIn(InternalAPI::class)
internal class ActivityInput(
    private val delegate: ByteReadChannel,
    private val activity: Activity,
) : ByteReadChannel {
    override val closedCause: Throwable? get() = delegate.closedCause
    override val isClosedForRead: Boolean get() = delegate.isClosedForRead
    override val readBuffer: Source get() = delegate.readBuffer

    override suspend fun awaitContent(min: Int): Boolean = delegate.awaitContent(min).also { activity.tick() }

    override fun cancel(cause: Throwable?) {
        delegate.cancel(keptCause(cause))
    }
}

/**
 * A request body as its sender consumes it, with a [Activity.tick] at each step: [delegate]'s bytes are handed on at
 * most [step] at a time, so the sender comes back for more (and ticks) after every [step] bytes it took, and stops
 * ticking when it stops taking (flow control, a peer that does not read) or [delegate] stops giving.
 */
@OptIn(InternalAPI::class, ExperimentalAtomicApi::class)
internal class ConsumedBody(
    private val delegate: ByteReadChannel,
    private val activity: Activity,
    private val step: Long = DEFAULT_STEP,
) : ByteReadChannel {
    private val buffer = Buffer()

    /** Set once by [cancel], from any thread; the buffer stays the sender's (see [cancel]). */
    private val cancelCause = kotlin.concurrent.atomics.AtomicReference<Throwable?>(null)
    private val cancelled: Throwable? get() = cancelCause.load()

    override val closedCause: Throwable? get() = cancelled ?: delegate.closedCause
    override val isClosedForRead: Boolean get() = cancelled != null || (buffer.exhausted() && delegate.isClosedForRead)
    override val readBuffer: Source get() {
        cancelled?.let { throw it }
        return buffer
    }

    override suspend fun awaitContent(min: Int): Boolean {
        activity.tick() // the sender took what it had
        while (buffer.size < min || cancelled != null) {
            cancelled?.let {
                buffer.clear() // on the sender's own thread
                throw it
            }
            val from = delegate.readBuffer
            if (from.exhausted()) {
                if (!delegate.awaitContent()) return buffer.size >= min
                if (delegate.readBuffer.exhausted()) yield() // nothing came: no progress, so no tick
                continue
            }
            from.readAtMostTo(buffer, maxOf(step, min - buffer.size))
            activity.tick()
        }
        return true
    }

    /**
     * Ends the body for its sender, from any thread: a cancel that emptied the buffer while the sender read it threw out
     * of `Buffer.clear` and corrupted the read (as H2BodyChannel's did). The buffer is dropped by the sender, at its next
     * [awaitContent]; a read under way keeps what it took. Idempotent: the first cause stays.
     */
    override fun cancel(cause: Throwable?) {
        cancelCause.compareAndSet(null, cause ?: kotlinx.io.IOException("the request body was cancelled"))
        delegate.cancel(keptCause(cause))
    }

    private companion object {
        const val DEFAULT_STEP = 16L * 1024
    }
}
