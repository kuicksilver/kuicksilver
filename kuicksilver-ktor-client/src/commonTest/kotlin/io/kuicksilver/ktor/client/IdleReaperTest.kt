// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, ExperimentalCoroutinesApi::class)

package io.kuicksilver.ktor.client

import io.ktor.network.selector.SelectorManager
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.ktor.client.h1.H1Connection
import io.kuicksilver.ktor.client.h1.H1Pool
import io.kuicksilver.ktor.client.h1.NoSocket
import io.kuicksilver.ktor.client.h1.SURPLUS_GRACE_MILLIS
import io.kuicksilver.ktor.client.h1.Wire
import io.kuicksilver.ktor.client.h3.H3Pool
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.KuicksilverLogger
import io.kuicksilver.quic.LogLevel
import io.kuicksilver.tls.RuntimeSeams
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The engine's reaper on virtual time: a pass over one pool that throws costs that pass only. */
class IdleReaperTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val lines = ArrayList<String>()

    private val logger =
        object : KuicksilverLogger {
            override fun isEnabled(level: LogLevel) = level >= LogLevel.Warn

            override fun log(
                level: LogLevel,
                message: String,
                cause: Throwable?,
            ) {
                lines += "$level $message"
            }
        }

    private fun TestScope.passesWhile(
        logger: KuicksilverLogger,
        failure: (pass: Int) -> Throwable?,
    ): Pair<Int, Int> {
        var first = 0
        var second = 0
        val job =
            launch {
                reapIdle(
                    listOf(
                        PoolSweep("first", logger) {
                            failure(++first)?.let { throw it }
                            1_000
                        },
                        PoolSweep("second", logger) {
                            second++
                            1_000
                        },
                    ),
                    idle = 30_000,
                    Channel(),
                )
            }
        runCurrent()
        repeat(5) {
            advanceTimeBy(1_000)
            runCurrent()
        }
        assertTrue(job.isActive, "the reaper goes on")
        job.cancel()
        runCurrent()
        assertTrue(job.isCompleted, "and ends with its engine")
        return first to second
    }

    @Test fun aPassThatThrowsEndsNeitherLaterPassesNorTheOtherPool() =
        runTest {
            assertEquals(6 to 6, passesWhile(logger) { pass -> IllegalStateException("eviction fails").takeIf { pass in 2..4 } })
            assertEquals(1, lines.size, "a row of failures is one line: $lines")
            assertTrue("first" in lines[0] && "eviction fails" in lines[0], lines[0])
            assertTrue("the others" in lines[0], "what the pass did all the same: ${lines[0]}")
        }

    /** A CancellationException that is not the reaper's own is a failure like any other; so is a logger that throws at it. */
    @Test fun aForeignCancellationAndAFailingLoggerDoNotEndIt() =
        runTest {
            val failing =
                object : KuicksilverLogger {
                    override fun isEnabled(level: LogLevel): Boolean = throw IllegalStateException("log fails")

                    override fun log(
                        level: LogLevel,
                        message: String,
                        cause: Throwable?,
                    ) = Unit
                }
            assertEquals(6 to 6, passesWhile(failing) { pass -> CancellationException("another job's").takeIf { pass == 1 } })
        }

    /** The engine's reaper over its own pools, on virtual time; [block] gets the HTTP/1.1 pool. */
    private fun reaping(block: suspend TestScope.(H1Pool) -> Unit) =
        runTest {
            val config =
                KuicksilverEngineConfig().apply {
                    seamsForTest = RuntimeSeams(StandardTestDispatcher(testScheduler), testScheduler.timeSource)
                }
            val selector = SelectorManager(Dispatchers.Default)
            val h1 = H1Pool(config, selector)
            val h3 = H3Pool(config)
            try {
                backgroundScope.launch { reapIdleConnections(h1, h3, config, logger) }
                runCurrent()
                block(h1)
            } finally {
                h1.closeAll()
                h3.closeSessions()
                selector.close()
            }
        }

    /** A connection in use; its close in order does [onClose]. */
    private suspend fun H1Pool.open(
        route: String = "r",
        onClose: () -> Unit = {},
    ): H1Connection {
        assertNull(pool.acquire(route))
        val wire = Wire()
        return H1Connection(NoSocket(wire), null, wire.fromServer, wire.toServer, route, orderly = onClose).also { pool.adopt(it) }
    }

    /** The pool's surplus calls the engine's reaper: trimmed a grace later, not at the next of its long sleeps' ends. */
    @Test fun aSurplusOfTheEnginesPoolIsTrimmedAfterItsGrace() =
        reaping { h1 ->
            advanceTimeBy(1_000)
            val all = List(10) { h1.open() }
            all.forEach { assertTrue(h1.pool.release(it)) }
            advanceTimeBy(SURPLUS_GRACE_MILLIS - 1)
            runCurrent()
            assertEquals(10, h1.pool.idleCount)
            advanceTimeBy(1)
            runCurrent()
            assertEquals(List(10) { it < 2 }, all.map { it.closed })
            assertEquals(8, h1.pool.liveCount)
        }

    /** A close that throws takes the pass's due time with it; the rest of the surplus still goes a grace later. */
    @Test fun negative_aCloseThatThrowsLeavesTheSurplusItsNextPass() =
        reaping { h1 ->
            val failing = List(9) { i -> h1.open("failing") { if (i == 0) throw IllegalStateException("close fails") } }
            val all = List(10) { h1.open() }
            failing.forEach { h1.pool.release(it) } // calls the reaper for a grace from now
            advanceTimeBy(1_000)
            all.forEach { h1.pool.release(it) }
            advanceTimeBy(SURPLUS_GRACE_MILLIS - 1_000)
            runCurrent()
            assertEquals(1, lines.size, "the close threw: $lines")
            assertEquals(8 + 10, h1.pool.idleCount, "the other route's surplus is in its grace")
            advanceTimeBy(SURPLUS_GRACE_MILLIS)
            runCurrent()
            assertEquals(List(10) { it < 2 }, all.map { it.closed })
            assertEquals(1, lines.size, "$lines")
        }

    @Test fun cancelledInsideAPassItEnds() =
        runTest {
            val job = launch { reapIdle(listOf(PoolSweep("first", logger) { awaitCancellation() }), idle = 30_000, Channel()) }
            runCurrent()
            job.cancel()
            runCurrent()
            assertTrue(job.isCompleted)
            assertEquals(emptyList(), lines)
        }
}
