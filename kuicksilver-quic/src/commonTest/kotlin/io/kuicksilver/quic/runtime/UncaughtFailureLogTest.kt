// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.KuicksilverLogger
import io.kuicksilver.quic.LogLevel
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** An exception that leaves a coroutine of the endpoint's loop is counted and named in the log, a burst of them in one line. */
@OptIn(ExperimentalKuicksilverApi::class)
class UncaughtFailureLogTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private class Line(
        val level: LogLevel,
        val message: String,
        val cause: Throwable?,
    )

    private class Lines(
        private val failing: Boolean,
    ) : KuicksilverLogger {
        private val lines = Channel<Line>(Channel.UNLIMITED)

        fun taken(): List<Line> = generateSequence { lines.tryReceive().getOrNull() }.toList()

        override fun isEnabled(level: LogLevel) = level >= LogLevel.Warn

        override fun log(
            level: LogLevel,
            message: String,
            cause: Throwable?,
        ) {
            lines.trySend(Line(level, message, cause))
            if (failing) throw IllegalStateException("log appender down (test)")
        }
    }

    private fun withLoop(
        failingLogger: Boolean = false,
        test: suspend (EndpointLoop, Lines) -> Unit,
    ) = runBlocking {
        val net = MemoryNetwork()
        val log = Lines(failingLogger)
        val loop =
            QuicEndpoint.bind(
                InetSocketAddress("10.0.0.1", 1111),
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        observability { logger = log }
                        runtime { crypto = NullCryptoProvider }
                        runtime { io = { net.open(it) } }
                    }.build(),
            ) as EndpointLoop
        try {
            withTimeout(30.seconds) { test(loop, log) }
        } finally {
            loop.close()
        }
    }

    /** The handler has run once the job is complete. */
    private suspend fun EndpointLoop.failTask(e: Throwable) = scope.launch { throw e }.join()

    @Test fun theFirstOneIsNamedAndABurstIsOneLineAMinute() =
        withLoop { loop, log ->
            var now = 0L
            loop.clockForTest = { now }
            val first = IllegalStateException("task one (test)")
            loop.failTask(first)
            val line = log.taken().single()
            assertEquals(LogLevel.Error, line.level)
            assertTrue("task one (test)" in line.message, line.message)
            assertSame(first, line.cause, "with its stack trace")
            repeat(9) { loop.failTask(IllegalStateException("task again (test)")) }
            now += EndpointLoop.UNCAUGHT_LINE_EVERY.inWholeNanoseconds - 1
            loop.failTask(IllegalStateException("task again (test)"))
            assertEquals(0, log.taken().size, "kept back within the minute")
            now++
            loop.failTask(IllegalStateException("task last (test)"))
            val next = log.taken().single().message
            assertTrue("task last (test)" in next && "10 more" in next, next)
            assertEquals(12L, loop.stats.uncaughtFailures, "every one is counted")
        }

    /** An application's failing handler is not named as a failure of the loop, which readers are asked to report. */
    @Test fun theLineSaysWhoseFailureItWas() =
        withLoop { loop, log ->
            loop.handlerFailed(IllegalStateException("handler (test)"))
            val line = log.taken().single()
            assertEquals(LogLevel.Error, line.level)
            assertTrue("the application's own code failed" in line.message && "handler (test)" in line.message, line.message)
            assertTrue("a task of the loop" !in line.message, line.message)
            assertEquals(1L, loop.stats.uncaughtFailures, "counted with the others")
        }

    /** Each kind has its own line a minute: a handler that fails often does not hide a failure of the loop, nor the reverse. */
    @Test fun oneKindDoesNotKeepBackTheOthersLine() =
        withLoop { loop, log ->
            loop.clockForTest = { 0L }
            repeat(3) { loop.handlerFailed(IllegalStateException("handler (test)")) }
            loop.failTask(IllegalStateException("task (test)"))
            loop.handlerFailed(IllegalStateException("handler (test)"))
            loop.failTask(IllegalStateException("task (test)"))
            val lines = log.taken().map { it.message }
            assertEquals(2, lines.size, "$lines")
            assertTrue("handler (test)" in lines[0] && "task (test)" in lines[1], "$lines")
            assertTrue("more since" !in lines[1], "what the other kind kept back is not counted here: $lines")
            assertEquals(6L, loop.stats.uncaughtFailures)
        }

    @Test fun aLoggerThatThrowsThereChangesNothing() =
        withLoop(failingLogger = true) { loop, log ->
            loop.failTask(IllegalStateException("task one (test)"))
            assertEquals(1, log.taken().size)
            assertEquals(1L, loop.stats.uncaughtFailures)
            assertEquals(1L, loop.stats.listenerFailures, "the logger's own failure")
        }

    @Test fun aCancelledTaskIsNoFailure() =
        withLoop { loop, log ->
            loop.failTask(CancellationException("cancelled (test)"))
            assertEquals(0, log.taken().size)
            assertEquals(0L, loop.stats.uncaughtFailures)
        }
}
