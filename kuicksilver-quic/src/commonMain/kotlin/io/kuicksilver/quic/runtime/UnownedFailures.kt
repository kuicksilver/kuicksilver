// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import io.kuicksilver.quic.DatagramIo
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
    private val closeLines = LineLimiter(EVERY, clock)

    /** The last resort of the protocol's own coroutines. */
    val lastResort = CoroutineExceptionHandler { _, e -> line("a protocol's task on a connection failed and was dropped: ", e, taskLines) }

    /** A completion handler the application attached threw [e]. Any thread; never throws. */
    fun handlerFailed(e: Throwable) = line(OWN_CODE_FAILED.removePrefix(": "), handlerCause(e), handlerLines)

    /** The close of [socket], which the protocol opened, threw [e]. Any thread; never throws. */
    fun closeFailed(
        socket: DatagramIo,
        e: Throwable,
    ) {
        val kept = closeLines.take()
        if (kept >= 0) logger.emit(LogLevel.Warn, e) { closeFailure(socket, kept) }
    }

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

/** What a line says of [socket]'s failed close, and of the [kept] ones since the line before. */
internal fun closeFailure(
    socket: DatagramIo,
    kept: Long,
): String =
    "closing the socket on ${runCatching { socket.localAddress }.getOrNull() ?: "an unknown address"} failed" +
        if (kept > 0) " ($kept more since the last such line)" else ""

/** How a line names a failure of the application's own code, after what it says of the endpoint. */
internal const val OWN_CODE_FAILED =
    ": the application's own code failed (a completion handler attached to a connection or a stream, or a request body's cancel): "

/**
 * The handler's own exception, which the coroutines library wraps: a reader of the log looks for it, not for the wrapper. When
 * several handlers threw, the others' are suppressed in the wrapper, which is then given as it is.
 */
@OptIn(kotlinx.coroutines.InternalCoroutinesApi::class)
internal fun handlerCause(e: Throwable): Throwable =
    if (e is kotlinx.coroutines.CompletionHandlerException && e.suppressedExceptions.isEmpty()) e.cause ?: e else e
