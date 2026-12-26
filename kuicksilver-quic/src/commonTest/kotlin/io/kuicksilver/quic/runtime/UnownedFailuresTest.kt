// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.KuicksilverLogger
import io.kuicksilver.quic.LogLevel
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.api.ApiPair
import io.kuicksilver.quic.lastResort
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotSame
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/** A protocol on a connection of another implementation has no endpoint to report to: its failures are logged all the same. */
@OptIn(ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class, InternalCoroutinesApi::class)
class UnownedFailuresTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val lines = mutableListOf<String>()
    private var now = 0L

    private val failures =
        UnownedFailures({
            object : KuicksilverLogger {
                override fun isEnabled(level: LogLevel) = true

                override fun log(
                    level: LogLevel,
                    message: String,
                    cause: Throwable?,
                ) {
                    lines += "$level $message"
                }
            }
        }) { now }

    @Test fun eachKindHasALineAMinute() {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined + failures.lastResort)
        repeat(3) { scope.launch { throw IllegalStateException("task (test)") } }
        val d = CompletableDeferred<Unit>()
        d.invokeOnCompletion { throw IllegalStateException("handler (test)") }
        repeat(2) { failures.handlerFailed(runCatching { if (it == 0) d.complete(Unit) else error("again (test)") }.exceptionOrNull()!!) }
        assertEquals(2, lines.size, "$lines")
        assertTrue(lines.all { it.startsWith("Error") }, "$lines")
        assertTrue("'s task on a connection" in lines[0] && "IllegalStateException: task (test)" in lines[0], "$lines")
        assertTrue("the application's own code failed" in lines[1] && "IllegalStateException: handler (test)" in lines[1], "$lines")
        now += 1.minutes.inWholeNanoseconds
        failures.handlerFailed(IllegalStateException("later (test)"))
        assertTrue("1 more" in lines[2], "$lines")
    }

    /** One handler that threw is told by its own exception; of several none is lost. */
    @Test fun noThrowingHandlerIsLostBehindAnother() {
        fun thrownBy(vararg handlers: String): Throwable {
            val d = CompletableDeferred<Unit>()
            for (h in handlers) d.invokeOnCompletion { throw IllegalStateException(h) }
            return handlerCause(runCatching { d.complete(Unit) }.exceptionOrNull()!!)
        }
        assertEquals("one", thrownBy("one").message)
        val told = thrownBy("one", "two", "three").stackTraceToString()
        for (h in listOf("one", "two", "three")) assertTrue("IllegalStateException: $h" in told, told)
    }

    @Test fun aForeignConnectionReportsThereAndOursToItsEndpoint(): Unit =
        runBlocking {
            ApiPair.open().use { p ->
                withTimeout(20.seconds) {
                    val (c, _) = p.connect()
                    val foreign = object : QuicConnection by c {}
                    assertSame(UnownedFailures.shared.lastResort, foreign.lastResort)
                    assertNotSame(UnownedFailures.shared.lastResort, c.lastResort)
                }
            }
        }
}
