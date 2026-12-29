// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import kotlinx.coroutines.CancellationException
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes

/**
 * Whether a call that ended with [cause] was cancelled by its caller, as opposed to one that ended in order (null) or failed:
 * a failure (`expectSuccess`, a timeout, an exception of the caller's scope) reaches the call's job as the cause of the
 * cancellations it passed through, a cancellation has nothing else at the end of that chain.
 */
internal fun cancelledByCaller(cause: Throwable?): Boolean {
    var c = cause ?: return false
    repeat(MAX_CAUSES) {
        if (c !is CancellationException) return false
        c = c.cause ?: return true
    }
    return true
}

/** The causes [cancelledByCaller] looks through: a chain may be a cycle. */
private const val MAX_CAUSES = 32

/**
 * How long the rest of a request whose call ended in order may stand still before its stream is reset: as long as a
 * connection is kept without requests, at most five minutes (the default of [PoolConfig.idleTimeout], and the server
 * engine's least bound on a write).
 */
internal fun PoolConfig.drainStall(): Duration = minOf(idleTimeout, 5.minutes)
