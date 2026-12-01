// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.io

import io.kuicksilver.annotations.InternalKuicksilverApi
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CopyableThrowable
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.TimeoutCancellationException

/**
 * [e] as a cause a ktor channel keeps on every runtime: what every layer hands a ktor `ByteChannel`'s `cancel` or
 * `close` when the cause is, or may be, a cancellation.
 *
 * ktor-io re-creates a [CopyableThrowable] cause through `createCopy()` wherever it hands the cause on (`closedCause`, a
 * read's or a write's failure, `CloseToken.wrapCause`), and a job's own cancellation, a `JobCancellationException`,
 * answers that with null outside the coroutines debug mode (Android, a JVM without assertions): a channel
 * cancelled with it reads as ended cleanly, a cancelled body as a complete one. A plain [CancellationException] that
 * carries [e] is not copyable, so ktor wraps it and never drops it. Any other cause is returned as it is: our own
 * CancellationException subclasses (not copyable, ktor wraps them), and a `withTimeout`'s TimeoutCancellationException,
 * whose copy is never null, so a reader still tells a timeout by its type. On Kotlin/Native a JobCancellationException is
 * not copyable (ktor already wraps it there): it is returned as it is.
 */
// kotlinx.coroutines' CancellationException, as the callers catch it: the common metadata takes it and
// kotlin.coroutines.cancellation.CancellationException for two types (TlsConnection's call failed to compile there)
@InternalKuicksilverApi
@OptIn(ExperimentalCoroutinesApi::class)
public fun keptCancellation(e: CancellationException): CancellationException =
    // checked on Any: the common metadata types TimeoutCancellationException and CopyableThrowable differently from
    // the JVM (where the timeout's exception is copyable), and would flag either check as constant
    when (e as Any) {
        is TimeoutCancellationException -> e
        is CopyableThrowable<*> -> CancellationException(e.message, e)
        else -> e
    }

/**
 * [cause] as a cause a ktor channel keeps on every runtime: a copyable cancellation (a job's own) as [keptCancellation],
 * anything else as it is. For a `catch (e: Throwable)` or a job's completion cause handed to a ktor channel.
 */
@InternalKuicksilverApi
public fun keptCause(cause: Throwable?): Throwable? = if (cause is CancellationException) keptCancellation(cause) else cause
