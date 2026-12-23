// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.io

import io.kuicksilver.annotations.InternalKuicksilverApi
import java.nio.channels.ClosedChannelException
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicInteger

/**
 * The system calls threads make on a non-blocking NIO channel (or on channels closed together), and its close, which never
 * meets one: a [close] that finds a [call] running is only recorded, and whoever leaves the last call closes the channel on
 * the way out. The calls do not block, so that is soon.
 *
 * NIO as JDK 8 has it, and Android 7 with it, sends a signal to a thread it finds inside a read, write, accept, receive or
 * send of the channel it closes; the runtime's own waits are not made to be interrupted by one. With no thread inside, no signal
 * is sent. Later JDKs signal nobody on a non-blocking channel; the rule is the same everywhere.
 */
@InternalKuicksilverApi
public class ChannelCalls {
    /** The calls running now, and [CLOSING] once a close was asked for. */
    private val state = AtomicInteger()

    /** The closes asked for and not yet run. */
    private val closes = ConcurrentLinkedQueue<() -> Unit>()

    /** Runs inside every call once its block returned, on the caller's thread (tests: holds the call). */
    @Volatile public var insideForTest: (() -> Unit)? = null

    /** Runs [block], one or several non-blocking calls on the channel; a [ClosedChannelException] once a close was asked for. */
    public inline fun <T> call(block: () -> T): T {
        enter()
        try {
            return block().also { insideForTest?.invoke() }
        } finally {
            leave()
        }
    }

    /**
     * Runs [action], which closes the channel: here when no [call] is running (its failure is then thrown), else when the last
     * one running ends, on that thread (an exception of it is then dropped: it is not the call's). No call starts any more.
     * Every close asked for runs, each once.
     */
    public fun close(action: () -> Unit) {
        closes.add(action)
        if (state.getAndUpdate { it or CLOSING } and CALLS == 0) runCloses()?.let { throw it }
    }

    @PublishedApi
    internal fun enter() {
        while (true) {
            val s = state.get()
            if (s and CLOSING != 0) throw ClosedChannelException()
            if (state.compareAndSet(s, s + 1)) return
        }
    }

    @PublishedApi
    internal fun leave() {
        if (state.decrementAndGet() == CLOSING) (runCloses() as? Error)?.let { throw it }
    }

    /** Runs what [closes] holds; the first failure, the later ones suppressed in it (none keeps the others from running). */
    private fun runCloses(): Throwable? {
        var failure: Throwable? = null
        while (true) {
            val close = closes.poll() ?: return failure
            try {
                close()
            } catch (e: Throwable) {
                val first = failure
                if (first == null) failure = e else first.addSuppressed(e)
            }
        }
    }

    private companion object {
        const val CLOSING = 1 shl 30
        const val CALLS = CLOSING - 1
    }
}
