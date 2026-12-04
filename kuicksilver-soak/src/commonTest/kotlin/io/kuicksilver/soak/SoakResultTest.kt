// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.soak

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/** The report of a long run: every series judged and written, read column by column without rebuilding maps. */
class SoakResultTest {
    @Test fun theReportNamesTheRunDateAndCommit() {
        fun header(config: SoakConfig) =
            SoakResult(config, emptyMap(), emptyList(), emptyMap(), emptyList(), 0.seconds, emptyMap()).summary().lines()
        assertEquals(
            "Run: 2026-11-06T10:00:00Z, commit abc123.",
            header(SoakConfig(1.days, date = "2026-11-06T10:00:00Z", commit = "abc123"))[2],
        )
        assertEquals("Run: date not recorded, commit not recorded.", header(SoakConfig(1.days))[2])
    }

    /**
     * A native context or key the servers kept while they ran is judged once they stopped and their identities closed: one
     * left then fails the run and is named in its own section, the rest of the run being clean.
     */
    @Test fun negative_aNativeObjectLeftAfterTheServersStoppedFailsTheRun() {
        val samples = List(5) { Sample(200 + it * 15.0, mapOf("proc.fds" to 100L)) } // after the 2-minute warm-up

        fun run(ctxAtEnd: Long) =
            SoakResult(
                SoakConfig(10.minutes),
                emptyMap(),
                samples,
                emptyMap(),
                emptyList(),
                0.seconds,
                mapOf(Scenario.entries.first() to ScenarioStats().also { it.iterations = 10 }),
                Soak.stoppedBack(mapOf("ksl.ctx" to 0L, "ksl.key" to 0L), mapOf("ksl.ctx" to ctxAtEnd, "ksl.key" to 0L)),
            )
        assertTrue(run(0).passed, run(0).summary())
        val leak = run(4)
        assertEquals(false, leak.passed)
        val text = leak.summary()
        assertTrue("## Native objects after the servers stopped and their identities closed" in text, text)
        assertTrue("| ksl.ctx | 0 | 4 | **LEAK** |" in text, text)
        assertTrue("| ksl.key | 0 | 0 | ok |" in text, text)
    }

    @Test fun aSevenDayRunIsJudgedAndWritten() {
        val metrics = List(50) { "m$it" }
        val n = 40_320 // 7 days at 15 s
        val samples =
            List(n) { i ->
                val row = metrics.withIndex().associate { (j, k) -> k to (1000L + j + (i * 7 + j) % 13) }
                Sample(i * 15.0, if (i < n / 2) row else row + ("late" to 7L)) // a metric that appears halfway: a new key table
            }
        val result = SoakResult(SoakConfig(7.days), emptyMap(), samples, emptyMap(), emptyList(), 0.seconds, emptyMap())
        val mark = TimeSource.Monotonic.markNow()
        val verdicts = result.verdicts
        val csv = result.csv().lines()
        println("$n samples x ${metrics.size + 1} metrics: verdicts and CSV in ${mark.elapsedNow()}")
        assertEquals(metrics + "late", verdicts.map { it.metric })
        assertTrue(verdicts.all { it.flat }, verdicts.filter { !it.flat }.toString())
        assertEquals(n - n / 5, verdicts.first { it.metric == "m0" }.samples)
        assertEquals(n / 2, verdicts.first { it.metric == "late" }.samples)
        assertEquals(n + 2, csv.size) // header, rows, the empty string after the last newline
        assertEquals("t_s," + metrics.joinToString(",") + ",late", csv[0])
        assertEquals("0," + metrics.indices.joinToString(",") { "${1000 + it + it % 13}" } + ",", csv[1])
        assertTrue(csv[n].endsWith(",7"), csv[n])
    }
}
