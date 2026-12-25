// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, ExperimentalCoroutinesApi::class)

package io.kuicksilver.ktor.client

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.KuicksilverLogger
import io.kuicksilver.quic.LogLevel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The engine's reaper on virtual time: a pass over one pool that throws costs that pass only. */
class IdleReaperTest {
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

    @Test fun cancelledInsideAPassItEnds() =
        runTest {
            val job = launch { reapIdle(listOf(PoolSweep("first", logger) { awaitCancellation() }), idle = 30_000) }
            runCurrent()
            job.cancel()
            runCurrent()
            assertTrue(job.isCompleted)
            assertEquals(emptyList(), lines)
        }
}
