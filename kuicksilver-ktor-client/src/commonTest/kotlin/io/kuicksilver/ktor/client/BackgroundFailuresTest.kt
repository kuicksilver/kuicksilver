// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.KuicksilverLogger
import io.kuicksilver.quic.LogLevel
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The engine's last resort for its background work names the task that failed, not one of them for all. */
@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
class BackgroundFailuresTest {
    @Test fun theLineNamesTheTaskAndTheFailure() =
        runTest {
            val lines = ArrayList<String>()
            val logger =
                object : KuicksilverLogger {
                    override fun isEnabled(level: LogLevel) = true

                    override fun log(
                        level: LogLevel,
                        message: String,
                        cause: Throwable?,
                    ) {
                        lines += "$level $message"
                        throw IllegalStateException("log fails")
                    }
                }
            val scope =
                CoroutineScope(
                    StandardTestDispatcher(testScheduler) + SupervisorJob() + CoroutineName("background") + backgroundFailures(logger),
                )
            scope.launch(CoroutineName("follower")) { error("source broke") }
            scope.launch { error("entry broke") }
            runCurrent()
            assertEquals(2, lines.size, "$lines")
            assertTrue("follower" in lines[0] && "source broke" in lines[0], lines[0])
            assertTrue("background" in lines[1] && "entry broke" in lines[1], lines[1])
            assertFalse(lines.any { "migration" in it }, "$lines")
        }
}
