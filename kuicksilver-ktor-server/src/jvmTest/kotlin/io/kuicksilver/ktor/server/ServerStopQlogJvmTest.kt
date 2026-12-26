// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.qlog.DirectoryQlogSink
import java.nio.file.Files
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.readText
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * On the JVM a trace's file is written through a buffer, which a process that exits (Ktor's shutdown hook runs the stop on
 * SIGTERM) does not write out: the files have to be complete when the stop returns.
 */
class ServerStopQlogJvmTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun aStopThatRanOutHasWrittenTheTraces() {
        val dir = Files.createTempDirectory("kuicksilver-stop-qlog")
        try {
            ServerStopReleaseTest().stopped(ServerStopReleaseTest.SlowSink(DirectoryQlogSink(dir.toString()))) {
                it.stop(100, 100)
                val trace = dir.listDirectoryEntries().single().readText()
                assertTrue("connectivity:connection_closed" in trace, "the trace ends with: ${trace.takeLast(300)}")
                assertTrue(trace.endsWith("}\n"), "the last record is whole: ${trace.takeLast(300)}")
            }
        } finally {
            dir.toFile().deleteRecursively()
        }
    }
}
