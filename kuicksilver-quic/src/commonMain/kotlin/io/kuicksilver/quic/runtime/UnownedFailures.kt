// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import io.kuicksilver.quic.KuicksilverLogger
import io.kuicksilver.quic.LogLevel
import io.kuicksilver.quic.emit
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.TimeSource

/**
 * What an endpoint's loop reports for its own connections ([EndpointLoop.uncaught], [EndpointLoop.handlerFailed]), for a
 * protocol on a connection of another implementation, which has no loop, counter or logger: the lines go to [logger], one a
 * minute for each kind.
 */
internal class UnownedFailures(
    logger: () -> KuicksilverLogger,
    clock: () -> Long,
) {
    private val logger by lazy(logger)
    private val taskLines = LineLimiter(EVERY, clock)
    private val handlerLines = LineLimiter(EVERY, clock)

    /** The last resort of the protocol's own coroutines. */
    val lastResort = CoroutineExceptionHandler { _, e -> line("a protocol's task on a connection failed and was dropped: ", e, taskLines) }

    /** A completion handler the application attached threw [e]. Any thread; never throws. */
    fun handlerFailed(e: Throwable) = line(HANDLER_THREW.removePrefix(": "), handlerCause(e), handlerLines)

    private fun line(
        what: String,
        e: Throwable,
        lines: LineLimiter,
    ) {
        val kept = lines.take()
        if (kept < 0) return
        logger.emit(LogLevel.Error, e) { "$what$e" + if (kept > 0) " ($kept more since the last such line)" else "" }
    }

    companion object {
        private val EVERY: Duration = 1.minutes

        private val start = TimeSource.Monotonic.markNow()

        /** For every such connection of the process: they name no endpoint to keep it. */
        val shared = UnownedFailures({ KuicksilverLogger.Default }) { start.elapsedNow().inWholeNanoseconds }
    }
}

/** How a line names an application's completion handler that threw, after what it says of the endpoint. */
internal const val HANDLER_THREW =
    ": a completion handler the application attached to a connection or a stream threw (the application's own failure): "

/** The handler's own exception, which the coroutines library wraps: a reader of the log looks for it, not for the wrapper. */
@OptIn(kotlinx.coroutines.InternalCoroutinesApi::class)
internal fun handlerCause(e: Throwable): Throwable = if (e is kotlinx.coroutines.CompletionHandlerException) e.cause ?: e else e
