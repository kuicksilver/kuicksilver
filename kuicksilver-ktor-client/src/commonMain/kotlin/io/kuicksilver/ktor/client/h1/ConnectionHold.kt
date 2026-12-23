// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.h1

import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/**
 * One exchange's hold on its connection. The response's reader gives the connection back to the pool the moment the
 * response is complete, often before the exchange has returned it, and from then on it is the pool's or the next request's:
 * the exchange's own end (its call cancelled, its timeout, a failure while the response is handed over) must not touch it.
 * Both sides ask here first, from any thread, and one of them gets it.
 */
@OptIn(ExperimentalAtomicApi::class)
internal class ConnectionHold(
    /** Reports the connection's release (`connectionReleased`), with whether the pool kept it. */
    private val onReleased: (kept: Boolean) -> Unit,
) {
    private val state = AtomicInt(HELD)
    private val reported = AtomicInt(0)

    /** Whether the connection was given back: it is no longer this exchange's. */
    val given: Boolean get() = state.load() == GIVEN

    /** True for the caller that may give the connection back: false once the exchange ends it ([end]). */
    fun give(): Boolean = state.compareAndSet(HELD, GIVEN)

    /** True when the exchange may end the connection (again, too): false once it was given back ([give]). */
    fun end(): Boolean = state.compareAndSet(HELD, ENDED) || state.load() == ENDED

    /** The connection was released: reported once per exchange, however many of its ends come together. */
    fun released(kept: Boolean) {
        if (reported.compareAndSet(0, 1)) onReleased(kept)
    }

    private companion object {
        const val HELD = 0
        const val GIVEN = 1
        const val ENDED = 2
    }
}
