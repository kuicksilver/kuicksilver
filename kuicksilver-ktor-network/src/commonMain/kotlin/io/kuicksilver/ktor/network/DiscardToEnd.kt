// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.discard
import io.kuicksilver.annotations.InternalKuicksilverApi
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive

/**
 * Reads and drops [input] to its end: true when it ended in order (the peer's close of its side), false when it failed (a
 * reset, a TLS truncation), which ends it too. A cancellation is the caller's own only while the caller is cancelled: an
 * input that fails with somebody else's (its former reader's, its socket's) has failed like any other.
 */
@InternalKuicksilverApi
public suspend fun discardToEnd(input: ByteReadChannel): Boolean =
    try {
        input.discard()
        input.closedCause == null
    } catch (_: CancellationException) {
        currentCoroutineContext().ensureActive()
        false
    } catch (_: Throwable) {
        false
    }
