// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    io.kuicksilver.annotations.ExperimentalKuicksilverApi::class,
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
)

package io.kuicksilver.ktor.server

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.application.ApplicationStopPreparing
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.http3Request
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QlogSink
import io.kuicksilver.quic.QlogTrace
import io.kuicksilver.quic.qlog.AsyncQlogSink
import io.kuicksilver.tls.TlsRole
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/**
 * A stop that runs out its time with calls still in flight: once it has returned, the server's ports bind again and the
 * qlog traces of its connections are closed. The endpoints here are slow to close (their qlog sink holds the loop up while
 * a connection closes), so a stop that does not wait for them returns first, every time.
 */
class ServerStopReleaseTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * A sink that holds the endpoint's loop at the record of a connection's close, before the socket is released, until
     * [returned] completes or [limit] passed. [delegate] gets every record.
     */
    internal class SlowSink(
        private val delegate: QlogSink? = null,
        private val limit: Duration = 300.milliseconds,
    ) : QlogSink {
        /** The stop under test returned. */
        val returned = Job()

        /** A connection is closing, and the loop is held. */
        val closing = Job()

        val opened = MutableStateFlow(0)
        val closed = MutableStateFlow(0)

        override fun open(
            odcidHex: String,
            role: TlsRole,
        ): QlogTrace {
            opened.update { it + 1 }
            val trace = delegate?.open(odcidHex, role)
            return object : QlogTrace {
                override fun write(record: String) {
                    trace?.write(record)
                    if ("connectivity:connection_closed" !in record) return
                    closing.complete()
                    runBlocking { withTimeoutOrNull(limit) { returned.join() } }
                }

                override fun close() {
                    trace?.close()
                    closed.update { it + 1 }
                }
            }
        }
    }

    /**
     * A server on [port] with an endless call over HTTP/3 in flight, its sink [slow], and [stop], which is to have ended it.
     * The stop waits [releaseWait] for the endpoint, long enough for a slow host unless the test is about that bound.
     */
    internal fun stopped(
        slow: SlowSink = SlowSink(),
        sink: QlogSink = slow,
        loops: Int = 1,
        log: CapturedLog? = null,
        preparing: () -> Unit = {},
        releaseWait: Duration = 20.seconds,
        stop: suspend (Server) -> Unit,
    ) = h3ServerTest {
        val inHandler = CompletableDeferred<Unit>()
        val (server, port) =
            tlsServer(configure = {
                http3 { endpoint { this.loops = loops } }
                observability { qlog = sink }
            }, log = log) {
                monitor.subscribe(ApplicationStopPreparing) { preparing() }
                routing {
                    get("/endless") {
                        inHandler.complete(Unit)
                        awaitCancellation()
                    }
                }
            }
        server.engine.stopReleaseWait = releaseWait
        val client = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
        try {
            coroutineScope {
                val c = client.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                val call = launch(Dispatchers.Default) { runCatching { c.request(http3Request("GET", "server.test", "/endless")) } }
                inHandler.await()
                try {
                    stop(server)
                } finally {
                    slow.returned.complete()
                }
                call.join()
            }
            assertPortIsFree(port)
            assertEquals(1, slow.opened.value)
        } finally {
            client.closeAndJoin()
            server.stopSuspend(0, 5_000)
        }
    }

    /** A new server binds [port], TCP and UDP, at once. */
    private suspend fun assertPortIsFree(port: Int) {
        val (next, _) = tlsServer(configure = { http3 { required = true } }, connector = { this.port = port }) { }
        next.stopSuspend(0, 5_000)
    }

    /** What a stop has to have done when it returns. */
    private fun SlowSink.assertClosed() {
        assertEquals(opened.value, closed.value, "the traces closed when the stop returned")
    }

    @Test fun aStopThatRanOutHasReleasedThePort() =
        SlowSink().let { sink ->
            stopped(sink) {
                it.stopSuspend(100, 5_000)
                sink.assertClosed()
                assertTrue(it.engine.stopWasForcedForTest)
            }
        }

    @Test fun aStopThatRanOutHasReleasedThePortOfSeveralLoops() =
        SlowSink().let { sink ->
            stopped(sink, loops = 2) {
                it.stopSuspend(100, 5_000)
                sink.assertClosed()
            }
        }

    /** The defaults of `ApplicationEngine.stop()` are such a pair: the timeout leaves nothing beyond the grace period. */
    @Test fun aStopWhoseTimeoutIsItsGracePeriodHasReleasedThePort() =
        SlowSink().let { sink ->
            stopped(sink) {
                it.stopSuspend(100, 100)
                sink.assertClosed()
            }
        }

    @Test fun aStopWithoutAnyTimeHasReleasedThePort() =
        SlowSink().let { sink ->
            stopped(sink) {
                it.stopSuspend(0, 0)
                sink.assertClosed()
            }
        }

    /** The records an asynchronous sink still holds when the endpoints are closed have reached its delegate too. */
    @Test fun aStopWaitsForAnAsyncQlogSink() =
        SlowSink().let { slow ->
            stopped(slow, sink = AsyncQlogSink(slow)) {
                it.stopSuspend(100, 100)
                slow.assertClosed()
            }
        }

    @Test fun negative_aStopThatIsCancelledClosesTheServer() {
        val preparing = Job()
        val sink = SlowSink()
        stopped(sink, preparing = { preparing.complete() }) { server ->
            coroutineScope {
                val stop = launch { server.engine.stopSuspend(50_000, 50_000) }
                preparing.join()
                stop.cancel()
                stop.join()
                sink.assertClosed()
            }
        }
    }

    /** Whichever stop comes second, while the first one waits for the endpoints, waits for them as well. */
    @Test fun aSecondStopWaitsForTheFirst() {
        val sink = SlowSink()
        stopped(sink) { server ->
            coroutineScope {
                val first = launch(Dispatchers.Default) { server.stopSuspend(100, 5_000) }
                sink.closing.join()
                server.engine.stopSuspend(0, 0)
                sink.assertClosed()
                first.join()
            }
            server.stopSuspend(0, 0)
        }
    }

    /** The first server is long gone when it is stopped again: the port is another server's then, which nothing disturbs. */
    @Test fun aStopAgainWhileAnotherServerHasThePortIsQuiet() {
        val log = CapturedLog()
        val sink = SlowSink()
        stopped(sink, log = log) { server ->
            val port =
                server.engine
                    .resolvedConnectors()
                    .single()
                    .port
            server.stopSuspend(0, 0)
            val (next, _) = tlsServer(configure = { http3 { required = true } }, connector = { this.port = port }) { }
            try {
                server.stopSuspend(0, 0)
                assertTrue(log.lines.none { "not all closed" in it.message }, "${log.lines}")
            } finally {
                next.stopSuspend(0, 5_000)
            }
        }
    }

    @Test fun negative_aCloseThatHangsDoesNotHoldTheStop() {
        val sink = SlowSink(limit = 30.seconds)
        val log = CapturedLog()
        stopped(sink, log = log, releaseWait = STOP_RELEASE_WAIT) {
            val start = TimeSource.Monotonic.markNow()
            it.stopSuspend(100, 200)
            val took = start.elapsedNow()
            assertEquals(0, sink.closed.value, "the close still hangs")
            assertTrue(took < 10.seconds, "the stop took $took")
            assertEquals(1, log.lines.count { line -> "not all closed within 1s" in line.message }, "${log.lines}")
            // the close goes on, and the port is free once it is done
            sink.returned.complete()
            it.engine.stopSuspend(0, 20_000)
            sink.assertClosed()
        }
    }

    /** Code of the application that does not return at the start of the stop keeps the ports no longer than the stop. */
    @Test fun negative_aSubscriberThatBlocksKeepsNoPort() {
        val sink = SlowSink()
        stopped(sink, preparing = { runBlocking { withTimeoutOrNull(30.seconds) { sink.returned.join() } } }) {
            val start = TimeSource.Monotonic.markNow()
            it.engine.stopSuspend(100, 200)
            sink.assertClosed()
            val took = start.elapsedNow()
            assertTrue(took < 10.seconds, "the stop took $took")
        }
    }
}
