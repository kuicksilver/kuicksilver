// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(
    kotlinx.coroutines.ExperimentalCoroutinesApi::class,
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
)

package io.kuicksilver.http3.runtime

import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3Role
import io.kuicksilver.http3.Http3ServerHost
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.http3.Http3Settings
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.acceptWebTransport
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.webtransport.wtBidi
import io.kuicksilver.http3.webtransport.wtClientSettings
import io.kuicksilver.http3.webtransport.wtConnect
import io.kuicksilver.http3.webtransport.wtOn
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.awaitSendStopped
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.receiveAborted
import io.kuicksilver.tls.RuntimeSeams
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlinx.io.IOException
import kotlinx.io.readString
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * What an HTTP/3 server writes on a request stream waits for the client no longer than the engine's bound
 * ([Http3ServerHost.sendStallTimeout]): the stream is then reset with H3_REQUEST_CANCELLED (RFC 9114 section 4.1.1), the
 * write fails and the request is over. Both endpoints and both sessions run on one dispatcher in virtual time.
 */
class SendStallTest {
    private val scheduler = TestCoroutineScheduler()
    private val dispatcher = StandardTestDispatcher(scheduler)
    private val scope = CoroutineScope(SupervisorJob() + dispatcher)
    private lateinit var pair: QuicPair
    private lateinit var client: QuicConnection
    private lateinit var raw: RawPeer
    private lateinit var server: Http3Connection

    @BeforeTest fun setUp() {
        KslLoader.ensureLoaded()
        H3Session.dispatcherForTest = dispatcher
    }

    @AfterTest fun tearDown() {
        try {
            if (::pair.isInitialized) pair.close()
            scheduler.runCurrent()
        } finally {
            H3Session.dispatcherForTest = null
            scope.cancel()
        }
    }

    /** Runs [block] on the test's dispatcher to its end, without time passing. */
    private fun <T> now(block: suspend () -> T): T {
        val d = scope.async { block() }
        scheduler.runCurrent()
        assertTrue(d.isCompleted, "it waits for something that needs time")
        return d.getCompleted()
    }

    private fun pass(time: Duration) {
        scheduler.advanceTimeBy(time)
        scheduler.runCurrent()
    }

    /** A client whose request streams have [credit] bytes for the response, raised only as it reads. */
    private fun open(
        credit: Long = 1024,
        stall: Duration? = STALL,
        settings: Http3Settings = Http3Settings.Default,
        webTransport: Boolean = false,
    ) {
        now {
            // no idle timeout: the waits are longer than the default one. RESET_STREAM_AT on both sides, which WebTransport needs
            val quic =
                quicConfig {
                    maxIdleTimeout = null
                    expert { resetStreamAt = webTransport }
                }
            pair = QuicPair.open(quic, seams = RuntimeSeams(dispatcher, scheduler.timeSource))
            val limited =
                quic
                    .toBuilder()
                    .apply {
                        flowControl {
                            initialStreamWindow = credit
                            maxStreamWindow = credit
                        }
                    }.build()
            val (c, s) = pair.connect(limited)
            client = c
            server = Http3Connection.start(s, Http3Role.Server, settings, host = Http3ServerHost(stall))
            raw = RawPeer(c)
            raw.openControl(if (webTransport) wtClientSettings else emptyList())
        }
    }

    private fun request(fields: List<Pair<String, String>> = GET): Pair<QuicStream, Http3ServerRequest> =
        now {
            val st = client.openBidi()
            st.output.writeFully(raw.headers(st.id, fields))
            st to server.acceptRequest()
        }

    private fun assertReset(st: QuicStream) {
        val aborted = assertNotNull(st.receiveAborted)
        assertTrue(aborted.isCompleted, "the stream is not reset")
        val e = assertIs<QuicException.StreamError.Reset>(aborted.getCompleted())
        assertEquals(Http3ErrorCode.REQUEST_CANCELLED, e.code)
        assertEquals(Initiator.Peer, e.initiator)
        assertTrue(server.session.activeServerRequests.isEmpty(), "the request is still registered")
        assertFalse(client.closed.isCompleted, "the connection goes on")
    }

    /** [write] waits for the client until the bound, not before, and then fails. */
    private fun assertStalls(
        st: QuicStream,
        write: Deferred<Unit>,
    ) {
        scheduler.runCurrent()
        pass(STALL - 1.seconds)
        assertFalse(write.isCompleted, "the write ended before the bound")
        assertFalse(assertNotNull(st.receiveAborted).isCompleted, "reset before the bound")
        pass(2.seconds)
        assertTrue(write.isCompleted, "the write still waits")
        assertNotNull(write.getCompletionExceptionOrNull(), "the write reports a response that went out")
        assertReset(st)
    }

    @Test fun negative_contentTheClientTakesNothingOfEndsAtTheBound() {
        open()
        val (st, req) = request()
        assertStalls(
            st,
            scope.async {
                val w = req.respond(200)
                w.output.writeFully(ByteArray(100_000))
                w.finish()
            },
        )
        // the connection serves the client's next request
        val (_, next) = request()
        now { next.respond(200).finish() }
    }

    @Test fun negative_aResponseHeadTheClientTakesNothingOfEndsAtTheBound() {
        open()
        val (st, req) = request()
        assertStalls(st, scope.async { req.respond(200, Http3Headers.of("x-large" to "v".repeat(4000))).finish() })
    }

    @Test fun negative_anInterimResponseTheClientTakesNothingOfEndsAtTheBound() {
        open()
        val (st, req) = request()
        val interim = scope.async { req.sendInformational(103, Http3Headers.of("x-large" to "v".repeat(4000))) }
        scheduler.runCurrent()
        pass(STALL + 1.seconds)
        assertNotNull(interim.getCompletionExceptionOrNull(), "the interim response still waits, or passed for sent")
        // its frame was cut: no final response follows it on the stream
        val answer = scope.async { req.respond(200).finish() }
        scheduler.runCurrent()
        assertNotNull(answer.getCompletionExceptionOrNull())
        assertReset(st)
    }

    @Test fun negative_trailersTheClientTakesNothingOfEndAtTheBound() {
        open()
        val (st, req) = request()
        assertStalls(st, scope.async { req.respond(200).finish(Http3Headers.of("x-large" to "v".repeat(4000))) })
    }

    @Test fun negative_aTunnelTheClientTakesNothingOfEndsAtTheBound() {
        open(settings = http3Settings { enableConnectProtocol = true })
        val (st, req) = request(WEBSOCKET)
        val tunnel = now { req.acceptConnect() }
        assertStalls(
            st,
            scope.async<Unit> {
                while (true) {
                    tunnel.output.writeFully(ByteArray(100_000))
                    tunnel.output.flush()
                }
            },
        )
    }

    /** The 431 this layer makes itself, which no handler waits for: its stream ends at the bound like any other. */
    @Test fun negative_anAnswerOfThisLayerEndsAtTheBound() {
        open(credit = 1, settings = http3Settings { maxFieldSectionSize = 500 })
        val st =
            now {
                val st = client.openBidi()
                st.output.writeFully(raw.headers(st.id, GET + ("x-large" to "v".repeat(1000))))
                st
            }
        pass(STALL - 1.seconds)
        assertFalse(assertNotNull(st.receiveAborted).isCompleted, "reset before the bound")
        pass(2.seconds)
        assertReset(st)
    }

    /** Credit the client gives, however little, starts the time again: a slow reader gets its whole response. */
    @Test fun aClientThatReadsSlowlyKeepsItsResponse() {
        open()
        val (st, req) = request()
        val size = 8 * 1024
        val answer =
            scope.async {
                val w = req.respond(200)
                w.output.writeFully(ByteArray(size))
                w.finish()
            }
        scheduler.runCurrent()
        var got = 0
        val buf = ByteArray(700)
        var rounds = 0
        while (true) {
            // less than the bound between two updates of the credit, which the client sends as it has read half of it
            pass(STALL / 3)
            val n = now { st.input.readAvailable(buf, 0, buf.size) }
            if (n < 0) break
            got += n
            check(++rounds < 100) { "the response does not end" }
        }
        assertTrue(rounds > 9, "the whole response took several times the bound, not $rounds thirds of it")
        assertTrue(got > size, "$got bytes of a $size-byte response")
        assertEquals(null, answer.getCompletionExceptionOrNull())
        assertTrue(answer.isCompleted)
    }

    /** A response with nothing to send is no stall: a handler may think for as long as it likes. */
    @Test fun aResponseThatWritesNothingIsNotTimed() {
        open()
        val (st, req) = request()
        val w = now { req.respond(200) }
        pass(STALL * 3)
        now {
            w.output.writeFully("late".encodeToByteArray())
            w.finish()
        }
        assertFalse(assertNotNull(st.receiveAborted).isCompleted)
    }

    /**
     * The bound is for requests: a WebTransport session's stream waits for the client as long as its application lets it,
     * and goes on once the client takes something.
     */
    @Test fun aWebTransportStreamHasNoBound() {
        open(settings = wtOn, webTransport = true)
        val session =
            now {
                val st = client.openBidi()
                st.output.writeFully(raw.wtConnect(st))
                server.acceptRequest().acceptWebTransport()
            }
        val st = now { client.wtBidi(session.sessionId, fin = false) }
        val size = 100_000
        val write =
            scope.async {
                val out = session.acceptBidi().output
                out.writeFully(ByteArray(size))
                out.flushAndClose()
            }
        pass(STALL * 3)
        assertFalse(assertNotNull(st.receiveAborted).isCompleted, "the stream is reset")
        val read = scope.async { st.input.readAllBytes().size }
        pass(STALL)
        assertEquals(size, read.getCompleted())
        assertEquals(null, write.getCompletionExceptionOrNull())
    }

    /** Without the engine's bound (the raw API) the write waits for as long as the connection lives. */
    @Test fun withoutABoundTheWriteWaits() {
        open(stall = null)
        val (st, req) = request()
        val answer =
            scope.async {
                val w = req.respond(200)
                w.output.writeFully(ByteArray(100_000))
                w.finish()
            }
        scheduler.runCurrent()
        pass(STALL * 3)
        assertFalse(answer.isCompleted)
        assertFalse(assertNotNull(st.receiveAborted).isCompleted)
    }

    /** A handler cancelled as it waits ends the response at once, and the bound that was running has nothing left to do. */
    @Test fun negative_aCancelledWriteIsNotTimedAnyMore() {
        open()
        val (st, req) = request()
        val answer =
            scope.async {
                val w = req.respond(200)
                w.output.writeFully(ByteArray(100_000))
                w.finish()
            }
        scheduler.runCurrent()
        answer.cancel()
        scheduler.runCurrent()
        assertReset(st)
        pass(STALL * 2)
        assertFalse(client.closed.isCompleted)
    }

    /**
     * An application that cancels its output while the client takes nothing abandons the response at once, not when the
     * client takes the piece that waits, nor at the bound (RFC 9114 section 4.1.1).
     */
    @Test fun negative_anOutputCancelledWhileTheClientTakesNothingResetsAtOnce() {
        for (cause in listOf(IOException("the source failed"), CancellationException("given up"))) {
            open(stall = null)
            val (st, req) = request()
            val w =
                now {
                    val w = req.respond(200)
                    w.output.writeFully(ByteArray(100_000))
                    w.output.flush()
                    w
                }
            assertFalse(assertNotNull(st.receiveAborted).isCompleted)
            now { w.output.cancel(cause) }
            assertReset(st)
            val end = scope.async { w.finish() }
            scheduler.runCurrent()
            // the application's own failure, not the reset it led to
            val failure = assertNotNull(end.getCompletionExceptionOrNull(), "a cancelled response passed for a whole one")
            assertTrue(cause.message!! in failure.toString(), "$failure")
            pair.close()
        }
    }

    /** The same in a tunnel: both its directions end (RFC 9114 section 4.4). */
    @Test fun negative_aTunnelCancelledWhileTheClientTakesNothingResetsAtOnce() {
        open(stall = null, settings = http3Settings { enableConnectProtocol = true })
        val (st, req) = request(WEBSOCKET)
        val tunnel =
            now {
                val t = req.acceptConnect()
                t.output.writeFully(ByteArray(100_000))
                t.output.flush()
                t
            }
        now { tunnel.output.cancel(IOException("the session failed")) }
        assertReset(st)
        assertEquals(Http3ErrorCode.REQUEST_CANCELLED, now { st.awaitSendStopped() })
    }

    /**
     * A tunnel whose client stopped our half goes on in the other one until the application ends that too, also when it
     * reacts to its failed write by cancelling the output, once or again: whether that write waited for the client as the
     * stop came, or was made after it.
     */
    @Test fun aTunnelTheClientStoppedKeepsTheClientsHalfWhenItsOutputIsCancelled() {
        for (cause in listOf(IOException("the write failed"), CancellationException("given up"))) {
            for (waiting in listOf(true, false)) {
                open(stall = null, settings = http3Settings { enableConnectProtocol = true })
                val (st, req) = request(WEBSOCKET)
                val tunnel = now { req.acceptConnect() }
                val write: suspend () -> Unit = {
                    tunnel.output.writeFully(ByteArray(100_000))
                    tunnel.output.flush()
                }
                if (waiting) now(write)
                now { st.stopSending(Http3ErrorCode.NO_ERROR) }
                if (!waiting) now(write)
                now { assertFailsWith<IOException> { tunnel.output.writeFully(ByteArray(1)) } }
                val stopped = scope.async { st.awaitSendStopped() }
                repeat(2) { now { tunnel.output.cancel(cause) } }
                assertFalse(stopped.isCompleted, "the client's half was stopped ($cause, waiting: $waiting)")
                now {
                    st.output.writeFully(raw.data("upload".encodeToByteArray()))
                    st.output.flushAndClose()
                }
                assertEquals("upload", now { tunnel.input.readBuffer().readString() })
                assertTrue(server.session.activeServerRequests.isEmpty(), "both halves ended, the request is over")
                stopped.cancel()
                pair.close()
            }
        }
    }

    /** An output cancelled after its end ends nothing: the response already went out in order. */
    @Test fun aCancelAfterTheEndIsNoAbort() {
        open()
        val (st, req) = request()
        now {
            val w = req.respond(200)
            w.output.writeFully("whole".encodeToByteArray())
            w.finish()
            w.output.cancel(IOException("late"))
        }
        assertFalse(assertNotNull(st.receiveAborted).isCompleted)
        assertTrue(now { st.input.readBuffer().readString() }.endsWith("whole"))
    }

    private companion object {
        val WEBSOCKET =
            listOf(
                ":method" to "CONNECT",
                ":protocol" to "websocket",
                ":scheme" to "https",
                ":authority" to "server.test",
                ":path" to "/ws",
            )
        val STALL = 5.minutes
    }
}
