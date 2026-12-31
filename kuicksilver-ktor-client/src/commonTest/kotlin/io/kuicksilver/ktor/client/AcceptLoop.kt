// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

/**
 * Runs [accept], the endpoint's accept of a server loop that a test cancels right before it closes the endpoint. A loop
 * that is on its way back to accept at that moment (it runs on another thread) finds the endpoint closing, not its own
 * cancellation, and fails with EndpointClosing: uncaught in a scope of its own, that ends a native test process. Here
 * a cancelled loop ends as cancelled; an endpoint that closes under a loop nobody cancelled still fails it.
 */
internal suspend fun <T> acceptUnlessCancelled(accept: suspend () -> T): T =
    try {
        accept()
    } catch (e: Throwable) {
        currentCoroutineContext().ensureActive()
        throw e
    }
