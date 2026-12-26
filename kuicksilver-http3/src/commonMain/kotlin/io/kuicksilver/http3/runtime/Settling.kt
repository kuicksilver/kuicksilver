// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteReadChannel
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.quic.reportHandlerFailure
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred

/*
 * How the session completes the Deferreds the application sees (`closed`, `trailers`, `bodyReceived`, `creditStall`): it may
 * have attached a completion handler, which runs inside the call that completes them, and what the handler throws comes out
 * of that call. Here it is reported and goes no further: the Deferred is complete, and what the session does next (the
 * connection's close, the other streams' end) does not depend on the application's handler.
 */

/** Completes [d] with [value]; true when this call did. Never throws. */
internal fun <T> H3Session.settle(
    d: CompletableDeferred<T>,
    value: T,
): Boolean = settling { d.complete(value) }

/** Completes [d] with the failure [e]; true when this call did. Never throws. */
internal fun H3Session.settleFailed(
    d: CompletableDeferred<*>,
    e: Throwable,
): Boolean = settling { d.completeExceptionally(e) }

/** Cancels [d] with [e]. Never throws. */
internal fun H3Session.settleCancelled(
    d: CompletableDeferred<*>,
    e: CancellationException,
) {
    settling {
        d.cancel(e)
        true
    }
}

/** Only the call that completes a Deferred runs its handlers, so one that throws did complete it. */
private inline fun H3Session.settling(complete: () -> Boolean): Boolean =
    try {
        complete()
    } catch (e: Throwable) {
        quic.reportHandlerFailure(e)
        true
    }

/**
 * [release]s the application's request [body], whose writer waits for a reader: the channel is the application's own, and
 * what its `cancel` throws is reported like a handler's failure, so it never takes the place of the request's outcome.
 */
internal inline fun H3Session.releaseBody(
    body: ByteReadChannel?,
    release: (ByteReadChannel) -> Unit,
) {
    try {
        if (body != null) release(body)
    } catch (e: Throwable) {
        quic.reportHandlerFailure(e)
    }
}
