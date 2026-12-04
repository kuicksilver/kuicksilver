// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.server.engine.connector
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.util.Collections
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.time.Duration.Companion.seconds

/**
 * A TCP connector whose ktor-network selector closes while the server runs. The accept loop met it as
 * `java.nio.channels.ClosedSelectorException` (an IllegalStateException: the accept came after the close) and rethrew it;
 * the server job is a root coroutine with no handler, so it reached the thread's uncaught exception handler and the
 * Android process died (CI 19, API 24, during ServerH1FramingTest); an accept already waiting got ktor's
 * ClosedSelectorCancellationException instead and the listener stopped accepting without a word. Now the listener closes,
 * says so in an error (it never accepts again), and the server still stops cleanly. JVM only: the probe is the default
 * uncaught exception handler.
 */
class AcceptSelectorClosedJvmTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private suspend fun run(
        holdASlot: Boolean,
        configure: KuicksilverApplicationEngine.Configuration.() -> Unit = {},
    ) {
        val uncaught = Collections.synchronizedList(mutableListOf<Throwable>())
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { _, e -> uncaught += e }
        val log = CapturedLog()
        val server =
            kuicksilverServer(log, {
                connector {
                    host = "127.0.0.1"
                    port = 0
                }
                configure()
            }) { routing { get("/") { call.respondText("ok") } } }
        server.startSuspend(false)
        var client: java.net.Socket? = null
        try {
            val port =
                server.engine
                    .resolvedConnectors()
                    .first()
                    .port
            if (holdASlot) {
                // with tcp { maxConnections = 1 } held, the loop waits for a slot, not in accept: the accept comes only
                // after the selector closed (that connection ends with it), and meets the closed selector at once
                client = withContext(Dispatchers.IO) { java.net.Socket("127.0.0.1", port) }
                withTimeout(10.seconds) { server.engine.openTcpSockets.first { it == 1 } }
            }
            server.engine.tcpSelectorsForTest
                .single()
                .close()
            // the connector's connections job completes once its accept loop ended and its connections are gone
            withTimeout(10.seconds) {
                server.engine.tcpConnectionsForProbe
                    .single()
                    .join()
            }
        } finally {
            runCatching { client?.close() }
            // a failure of the accept loop fails the server job, which reports it once it has ended: the stop waits for that
            server.stop(100, 2_000)
            Thread.setDefaultUncaughtExceptionHandler(previous)
        }
        assertEquals(emptyList(), uncaught.toList(), "uncaught exceptions")
        assertFalse(server.engine.stopWasForcedForTest, "the stop ran out its grace period")
        log.assertLogged("ERROR", "accepting ended", "selector")
    }

    @Test fun negative_anAcceptAfterTheSelectorClosedEndsTheListenerWithoutACrash() =
        serverTest { run(holdASlot = true) { tcp { maxConnections = 1 } } }

    @Test fun negative_aSelectorClosedRightAfterTheStartEndsTheListenerAndSaysSo() = serverTest { run(holdASlot = false) }

    /**
     * The stop's own closing of the selector: a forced stop (no grace) with a live connection and a waiting accept cancels
     * the server job, whose listener's job comes before its selector, so the accept ends as the cancellation it is: no
     * uncaught exception, and no error that the listener ended by itself.
     */
    @Test fun negative_aForcedStopWithALiveConnectionClosesTheSelectorQuietly() =
        serverTest {
            val uncaught = Collections.synchronizedList(mutableListOf<Throwable>())
            val previous = Thread.getDefaultUncaughtExceptionHandler()
            Thread.setDefaultUncaughtExceptionHandler { _, e -> uncaught += e }
            val log = CapturedLog()
            val server =
                kuicksilverServer(log, {
                    connector {
                        host = "127.0.0.1"
                        port = 0
                    }
                }) { routing { get("/") { call.respondText("ok") } } }
            server.startSuspend(false)
            var client: java.net.Socket? = null
            try {
                val port =
                    server.engine
                        .resolvedConnectors()
                        .first()
                        .port
                client = withContext(Dispatchers.IO) { java.net.Socket("127.0.0.1", port) }
                withTimeout(10.seconds) { server.engine.openTcpSockets.first { it == 1 } }
            } finally {
                server.stop(0, 2_000)
                runCatching { client?.close() }
                Thread.setDefaultUncaughtExceptionHandler(previous)
            }
            assertEquals(emptyList(), uncaught.toList(), "uncaught exceptions")
            assertEquals(emptyList(), log.lines.filter { "accepting" in it.message }, "the stop taken for a failure of the listener")
        }
}
