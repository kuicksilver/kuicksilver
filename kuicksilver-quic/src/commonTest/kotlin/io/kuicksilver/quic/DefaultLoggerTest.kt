// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0

package io.kuicksilver.quic

import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** The default logger is the platform's (ADR-0026), at Warn; `platform(level)` lowers it, and every endpoint starts with it. */
class DefaultLoggerTest {
    @Test fun theDefaultLoggerTakesWarningsAndUp() {
        val d = KuicksilverLogger.Default
        assertFalse(d.isEnabled(LogLevel.Debug))
        assertFalse(d.isEnabled(LogLevel.Info))
        assertTrue(d.isEnabled(LogLevel.Warn))
        assertTrue(d.isEnabled(LogLevel.Error))
        assertSame(d, KuicksilverLogger.Default)
    }

    @Test fun platformTakesItsLevelAndAbove() {
        val l = KuicksilverLogger.platform(LogLevel.Info)
        assertFalse(l.isEnabled(LogLevel.Debug))
        assertTrue(l.isEnabled(LogLevel.Info))
        // a line below the level is dropped; one at it comes out whole, its % signs too (NSLog and Log take format strings)
        val line = "kuicksilver logger test: 100% of a line with a %s sign"
        val written =
            platformLogOf {
                l.log(LogLevel.Debug, "kuicksilver logger test: not wanted")
                l.log(LogLevel.Info, line, IllegalStateException("its cause"))
            }
        if (written == null) {
            println("platformTakesItsLevelAndAbove: the platform's log cannot be read here")
            return
        }
        val ours = written.lines().filter { "kuicksilver logger test" in it }
        assertEquals(1, ours.size, "one line, the one at the level: $written")
        assertContains(ours.single(), "kuicksilver: INFO $line")
        assertContains(ours.single(), "its cause")
    }

    @Test fun anEndpointLogsToTheDefaultLogger() {
        assertSame(KuicksilverLogger.Default, QuicEndpointConfig.Default.logger)
        assertSame(KuicksilverLogger.Default, quicEndpointConfig {}.logger)
    }
}
