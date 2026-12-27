// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.kuicksilver.annotations.InternalKuicksilverApi
import kotlinx.coroutines.CoroutineDispatcher
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import kotlin.time.TimeSource

/**
 * A test's dispatcher and clock for the runtimes, as one object: a component takes both from here or neither. A timer that
 * waits on one time and compares its deadline with another either spins or never fires, so nothing hands out the halves alone.
 *
 * It travels as an element of the coroutine context: `QuicEndpoint.bind` reads it where it is called and keeps it for the
 * endpoint's life; the Ktor engines take it from an internal field of their configuration. Production has none (null), and
 * runs on `Dispatchers.Default`, `Dispatchers.IO` and the system's clocks. It is no way to choose a dispatcher for an
 * application (`runtime { dispatcher }` is): an endpoint given both refuses.
 *
 * [dispatcher] implements `Delay` on the time of [time], also through its `limitedParallelism` views: `delay` and
 * `withTimeout` of what runs on it follow [time]. The virtual and the stepped one of kuicksilver-testkit do.
 */
@InternalKuicksilverApi
public open class RuntimeSeams(
    public val dispatcher: CoroutineDispatcher,
    public val time: TimeSource.WithComparableMarks,
) : AbstractCoroutineContextElement(RuntimeSeams) {
    /** The one origin of every component's readings, so those of two loops or two endpoints compare. */
    private val origin = time.markNow()

    /** Nanoseconds of [time] since this object was made. */
    public fun nanos(): Long = origin.elapsedNow().inWholeNanoseconds

    public companion object Key : CoroutineContext.Key<RuntimeSeams>
}
