// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.network.selector.InterestSuspensionsMap
import io.ktor.network.selector.SelectInterest
import io.ktor.network.selector.Selectable
import io.ktor.network.selector.SelectorManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.ClosedSendChannelException
import kotlinx.coroutines.launch
import java.nio.channels.Pipe
import java.nio.channels.SelectableChannel
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.CoroutineContext

internal actual fun platformSelector(
    context: CoroutineContext,
    onDeath: ((Throwable) -> Unit)?,
): SelectorManager = SelectorManager(context).also { keepSelecting(it, onDeath) }

/**
 * Keeps [selector] selecting for as long as it is open (see [engineSelector]).
 *
 * Registers the read end of a pipe nobody writes to on [selector] and waits for it to become readable, which it never does:
 * `ActorSelectorManager` then always has one interest pending and selects (with its 500 ms timeout) instead of waiting for
 * new interests, and every select first deregisters the keys of closed channels, which is when NIO really closes their
 * descriptors. The wait ends when the selector closes (it resumes every suspension with an error); the pipe is closed then.
 * The waiting coroutine is not a child of the selector's job: a scope that closes its selector only after its children
 * ended (the server's listener) must not wait for it.
 *
 * The wait also tells a death of the selection loop from a close. `ActorSelectorManager` (ktor-network 3.6.1) catches any
 * failure of its loop, closes the selector and resumes the waits registered then with that failure; a close resumes them
 * with `ClosedSelectorCancellationException`, a cancellation of the selector's scope with that cancellation. Anything
 * else (a `ClosedSelectorException` included) is the death's cause: it is recorded for the selector ([selectorDeathCause])
 * and goes to [onDeath]. Not seen: a death whose failure is itself a CancellationException (taken for the scope's), and
 * one met while this wait's interest is still queued (it ends with `ClosedSendChannelException`). The wait is resumed
 * unconfined, so the cause is recorded inside the loop's sweep; waits it resumed earlier in that sweep may run before it.
 * [onDeath] runs on ktor's selector thread, inside that sweep.
 */
internal fun keepSelecting(
    selector: SelectorManager,
    onDeath: ((Throwable) -> Unit)?,
) {
    val pipe = selector.provider.openPipe()
    pipe.source().configureBlocking(false)
    val keeper = PipeKeeper(pipe)
    keeper.interestOp(SelectInterest.READ, true)
    CoroutineScope(selector.coroutineContext.minusKey(Job) + Dispatchers.Unconfined).launch(start = CoroutineStart.UNDISPATCHED) {
        try {
            selector.select(keeper, SelectInterest.READ)
        } catch (e: Throwable) {
            // the selector closed (or this coroutine was cancelled with it): nothing to keep any more; or its loop died
            if (isSelectorDeath(e)) {
                recordSelectorDeath(selector, e)
                if (onDeath != null) {
                    try {
                        onDeath(e)
                    } catch (f: Throwable) {
                        if (f is VirtualMachineError) throw f
                    }
                }
            }
        } finally {
            keeper.close()
        }
    }
}

/** The [Selectable] of [pipe]'s read end; its [interestedOps] stay READ for the selector's lifetime. */
private class PipeKeeper(
    private val pipe: Pipe,
) : Selectable {
    private val closed = AtomicBoolean(false)

    @Volatile
    private var ops = 0

    override val suspensions: InterestSuspensionsMap = InterestSuspensionsMap()

    override val isClosed: Boolean get() = closed.get()

    override val interestedOps: Int get() = ops

    override val channel: SelectableChannel get() = pipe.source()

    override fun interestOp(
        interest: SelectInterest,
        state: Boolean,
    ) {
        ops = if (state) ops or interest.flag else ops and interest.flag.inv()
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        ops = 0
        runCatching { pipe.source().close() }
        runCatching { pipe.sink().close() }
    }

    override fun dispose() = close()
}

/**
 * Whether [e], ending the keeper's registered wait, is its selection loop's own failure: not a close
 * (`ClosedSelectorCancellationException`, a CancellationException; `ClosedSendChannelException` for a wait still queued)
 * and not a cancellation of the selector's scope. A `ClosedSelectorException` cannot end a registered wait by a close
 * (only a wait published after it), so here it is a death.
 */
private fun isSelectorDeath(e: Throwable): Boolean = e !is CancellationException && e !is ClosedSendChannelException

/** What ended the selection loop of each selector that died ([keepSelecting]), dropped with the selector. */
private val selectorDeaths = java.util.WeakHashMap<SelectorManager, Throwable>()

private fun recordSelectorDeath(
    selector: SelectorManager,
    cause: Throwable,
) {
    synchronized(selectorDeaths) { selectorDeaths.putIfAbsent(selector, cause) }
}

/** What ended [selector]'s selection loop when it died by itself, as its keeper saw it; null otherwise (or not yet seen). */
internal fun selectorDeathCause(selector: SelectorManager): Throwable? = synchronized(selectorDeaths) { selectorDeaths[selector] }
