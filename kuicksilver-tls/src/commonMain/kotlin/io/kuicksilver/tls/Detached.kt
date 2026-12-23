// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext

/**
 * [block]'s result, waited for cancellably though [block] may hold its thread in a call nothing can interrupt (CryptoAPI's
 * `CertGetCertificateChain` or a JDK trust manager fetching an issuer or a revocation status from a host the peer named):
 * the caller's cancellation, a deadline's included, ends the wait at once. [block] is not a child of the caller, or the
 * caller would wait for it whatever happened: one that runs goes on to its end on its thread and its result is dropped, one
 * still waiting for a thread never runs. It must therefore free what it takes itself and return nothing that needs freeing.
 * It gets the caller's context elements but the job, and a thread of [dispatcher].
 */
@OptIn(DelicateCoroutinesApi::class)
internal suspend fun <T> detached(
    dispatcher: CoroutineDispatcher = verifierDispatcher,
    block: suspend () -> T,
): T {
    val call = GlobalScope.async(currentCoroutineContext().minusKey(Job) + dispatcher) { block() }
    try {
        return call.await()
    } catch (e: CancellationException) {
        call.cancel()
        throw e
    }
}

/**
 * The threads of platform verifiers, process-wide: a view of `Dispatchers.IO` that is not counted against its 64 threads, nor
 * against `Dispatchers.Default`'s, so verifiers that hang hold up other verifications at worst, and no other work.
 */
@OptIn(ExperimentalCoroutinesApi::class)
private val verifierDispatcher: CoroutineDispatcher = Dispatchers.IO.limitedParallelism(MAX_VERIFIERS)

private const val MAX_VERIFIERS = 64
