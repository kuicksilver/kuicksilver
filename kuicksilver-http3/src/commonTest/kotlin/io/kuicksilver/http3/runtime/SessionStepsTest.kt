// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Response
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.frame.ControlFrames
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.StreamType
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Steps that change the session's state in more than one move (a response claimed and its HEADERS written, the two
 * GOAWAYs, `closed` completed and the transport closed) are the session's own: the coroutine that asks for one, the
 * application's or an engine's, can be cancelled at any suspension inside, and a step cut there left the state half
 * changed for good. Each test cancels the caller in the middle of a step and checks that the step still ended.
 */

/** What a server waits between its two GOAWAYs, on a path whose round trip takes next to nothing. */
private val BETWEEN_GOAWAYS = 50.milliseconds

class SessionStepsTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private suspend fun nothingRegistered(s: H3Session) =
        withContext(s.dispatcher) { s.activeServerRequests.isEmpty() && s.activeRequestsForTest.value == 0 }

    /** The client's request ended with our reset H3_REQUEST_CANCELLED: as its failure, or as the failure of its body. */
    private suspend fun assertCancelledByServer(result: Result<Http3Response>) {
        val e =
            withTimeout(5.seconds) { result.fold({ r -> runCatching { r.body.readAllBytes() }.exceptionOrNull() }, { it }) }
        val code = generateSequence(e) { it.cause }.filterIsInstance<Http3Exception.Protocol>().firstOrNull()?.h3Code
        assertEquals(Http3ErrorCode.REQUEST_CANCELLED, code, "the client's exchange ended with $e")
    }

    /**
     * RFC 9114 section 4.1.1: "When a server abandons a response after partial processing, it SHOULD abort its response
     * stream with the error code H3_REQUEST_CANCELLED". A handler cancelled inside `respond` (the engine stops it when the
     * client abandons, its own timeout) abandons the response: [cancelAt] cancels it at a point of the step, and [held]
     * says, once the handler ended, whether a hold the test placed was gone through.
     */
    private fun respondCancelled(
        held: () -> Boolean = { true },
        cancelAt: (H3Session, cancel: () -> Unit) -> Unit,
    ) = h3Test {
        H3Pair.open().useScoped { p ->
            val session = p.server.session
            val call = async { runCatching { p.client.request(get("/")) } }
            val req = withTimeout(5.seconds) { p.server.acceptRequest() }
            val handler = launch(start = CoroutineStart.LAZY) { req.respond(200) }
            cancelAt(session) { handler.cancel() }
            handler.start()
            withTimeout(5.seconds) { handler.join() }
            assertTrue(handler.isCancelled, "respond was cancelled")
            assertTrue(held(), "the caller was held until its step was over")
            awaitCondition("the request leaving the session's books") { nothingRegistered(session) }
            assertCancelledByServer(withTimeout(5.seconds) { call.await() })
        }
    }

    @Test fun negative_respondCancelledAfterItsHeadersAbandonsTheResponse() =
        respondCancelled { session, cancel -> session.afterResponseHeadersForTest = { cancel() } }

    /**
     * Cancelled while the step ran, and the step over before the caller came to wait for it (its thread was slow to get
     * there): waiting on a finished step hands back its writer without looking at the caller's cancellation, and the
     * response is abandoned all the same.
     */
    @Test fun negative_respondCancelledBeforeItWaitsForItsFinishedStepAbandonsTheResponse() {
        var held = false
        respondCancelled({ held }) { session, cancel ->
            session.afterResponseHeadersForTest = { cancel() }
            session.stepLaunchedForTest = { step ->
                withContext(NonCancellable) { step.join() }
                // the wait after this hook is the one on a finished step: this caller got here cancelled
                held = true
            }
        }
    }

    /** Cancelled as the writer is handed back: the caller never gets it, so nobody else could end the response. */
    @Test fun negative_respondCancelledAsItReturnsAbandonsTheResponse() =
        respondCancelled { session, cancel -> session.responseWriterMadeForTest = { cancel() } }

    /**
     * A CancellationException that is not the handler's own cancellation (ktor-io closes channels with them) fails the
     * step once the response was claimed: it abandons the response like any other failure, and the caller gets it.
     */
    @Test fun negative_aForeignCancellationInsideRespondAbandonsTheResponse() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val session = p.server.session
                val call = async { runCatching { p.client.request(get("/")) } }
                val req = withTimeout(5.seconds) { p.server.acceptRequest() }
                session.afterResponseHeadersForTest = { throw CancellationException("not the handler's") }
                val failure = runCatching { req.respond(200) }.exceptionOrNull()
                assertTrue(failure is CancellationException, "respond failed with $failure")
                assertTrue(currentCoroutineContext().isActive, "the caller itself was not cancelled")
                awaitCondition("the request leaving the session's books") { nothingRegistered(session) }
                assertCancelledByServer(withTimeout(5.seconds) { call.await() })
            }
        }

    /** Cancelled before the step ran at all (the session's dispatcher was busy): the request is over all the same. */
    @Test fun negative_respondCancelledBeforeItRanAbandonsTheResponse() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val session = p.server.session
                val call = async { runCatching { p.client.request(get("/")) } }
                val req = withTimeout(5.seconds) { p.server.acceptRequest() }
                var handler: Job? = null
                withContext(session.dispatcher) {
                    // the dispatcher is this block's until it returns: respond gets as far as its hop onto it
                    handler = CoroutineScope(Dispatchers.Unconfined).launch { req.respond(200) }
                    handler.cancel()
                }
                withTimeout(5.seconds) { handler!!.join() }
                awaitCondition("the request leaving the session's books") { nothingRegistered(session) }
                assertCancelledByServer(withTimeout(5.seconds) { call.await() })
            }
        }

    /**
     * RFC 9114 section 8: a connection error closes the connection with its code. `fail` completes `closed` first; a
     * caller cancelled right after must not keep the CONNECTION_CLOSE from being sent, as no later `fail` would send it.
     */
    @Test fun negative_failCancelledBeforeTheTransportCloseStillClosesTheConnection() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val session = Http3Connection.server(s).session
                val caller = launch(start = CoroutineStart.LAZY) { session.fail(Http3ErrorCode.GENERAL_PROTOCOL_ERROR, "test") }
                session.beforeFailTransportCloseForTest = { caller.cancel() }
                caller.start()
                assertEquals(Http3ErrorCode.GENERAL_PROTOCOL_ERROR, withTimeoutOrNull(5.seconds) { peerSawClose(c) })
            }
        }

    /** The same for `close`, which the idle closes after GOAWAY run in coroutines of the session's scope. */
    @Test fun negative_closeCancelledBeforeTheTransportCloseStillClosesTheConnection() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val session = Http3Connection.server(s).session
                val caller = launch(start = CoroutineStart.LAZY) { session.close(Http3ErrorCode.NO_ERROR, "") }
                session.beforeCloseTransportCloseForTest = { caller.cancel() }
                caller.start()
                assertEquals(Http3ErrorCode.NO_ERROR, withTimeoutOrNull(5.seconds) { peerSawClose(c) })
            }
        }

    private suspend fun CoroutineScope.controlStreamOf(c: QuicConnection): QuicStream =
        withTimeout(5.seconds) {
            var found: QuicStream? = null
            while (found == null) {
                val st = c.acceptStream()
                if (st.readVarInt() == StreamType.CONTROL) found = st
            }
            found
        }

    /**
     * RFC 9114 section 5.2: a server's graceful shutdown is GOAWAY(2^62-4), then GOAWAY with the last id it took, then
     * the close once it is idle. A `goAway()` whose caller is cancelled as it begins or after the first (a stop with a deadline) still
     * goes through all of it, and a later call finds nothing left to do.
     */
    @Test fun negative_goAwayCancelledAfterItsFirstFrameStillFinishesTheShutdown() =
        virtualTest {
            for (afterTheFirst in listOf(false, true)) {
                QuicPair.open().useScoped { q ->
                    val (c, s) = q.connect()
                    val server = Http3Connection.server(s)
                    val session = server.session
                    val raw = RawPeer(c)
                    raw.openControl()
                    val control = async { controlStreamOf(c) }
                    val caller = launch(start = CoroutineStart.LAZY) { server.goAway() }
                    if (!afterTheFirst) session.goAwayContextForTest = { caller.cancel() } // as the sequence begins
                    caller.start()
                    val goAways = ArrayList<Long>()
                    withTimeout(BETWEEN_GOAWAYS + PROMPT) {
                        val st = control.await()
                        while (goAways.size < 2) {
                            val (t, p) = st.readControlFrame()
                            if (t != FrameType.GOAWAY) continue
                            goAways += ControlFrames.parseGoAway(p)
                            if (afterTheFirst && goAways.size == 1) {
                                assertTrue(caller.isActive, "the shutdown is between its two frames")
                                caller.cancel()
                            }
                        }
                    }
                    assertEquals(listOf((1L shl 62) - 4, 0L), goAways)
                    assertTrue(caller.isCancelled, "the caller was cancelled")
                    withTimeout(PROMPT) { server.goAway() } // nothing more to send: returns
                    val idleClose = withTimeoutOrNull(H3Session.GOAWAY_CLOSE_FALLBACK + PROMPT) { peerSawClose(c) }
                    assertEquals(Http3ErrorCode.NO_ERROR, idleClose, "the idle close")
                }
            }
        }

    /** A client's GOAWAY(0) is one frame: a caller cancelled as it is decided still sends it. */
    @Test fun negative_aClientsGoAwayCancelledAsItBeginsIsStillSent() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val caller = launch(start = CoroutineStart.LAZY) { p.client.goAway() }
                p.client.session.goAwayContextForTest = { caller.cancel() }
                caller.start()
                assertEquals(
                    0L,
                    withTimeoutOrNull(5.seconds) {
                        p.server.goAwayReceived
                            .filterNotNull()
                            .first()
                    },
                )
            }
        }
}
