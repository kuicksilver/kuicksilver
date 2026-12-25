// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.http3.fuzz

import io.ktor.utils.io.discard
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.runtime.H3Session
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * RFC 9114 section 5.2: "Once all accepted requests and pushes have been processed, the endpoint can permit the
 * connection to become idle, or it MAY initiate an immediate closure of the connection." A response whose stream the
 * client acknowledged whole is not processed yet when its field section refers to dynamic table inserts the client has
 * not received (RFC 9204 section 2.1.2, a blocked stream): the client cannot even read its head. The server's idle close
 * after GOAWAY waits for the client's decoder to have those inserts (Section Acknowledgment or Insert Count Increment, or
 * the stream's Stream Cancellation) before its fallback starts (found by `h3Connection`: the encoder stream's piece was
 * held past the fallback, and the request the server answered failed with the server's H3_NO_ERROR close).
 * Deterministic: one virtual-time dispatcher, and the test delivers every piece of the in-memory transport.
 */
class GoAwayBlockedResponseTest {
    private val scheduler = TestCoroutineScheduler()
    private val dispatcher = StandardTestDispatcher(scheduler)

    // a request's failure is its Outcome's: left uncaught, it fails the next `runTest` of the JVM, whichever that is
    private val scope = CoroutineScope(SupervisorJob() + dispatcher + CoroutineExceptionHandler { _, _ -> })
    private val net = MemNet(scope, bidiLimit = 4, uniLimit = 100)
    private lateinit var client: Http3Connection
    private lateinit var server: Http3Connection
    private val seen = ArrayList<Http3ServerRequest>()

    /** Held back: everything the server sends on its unidirectional streams (the encoder stream's inserts among it). */
    private var holdServerUni = false

    /** Held back: everything the client sends on its unidirectional streams (its decoder's instructions among it). */
    private var holdClientUni = false

    @BeforeTest fun setUp() {
        KslLoader.ensureLoaded()
        H3Session.dispatcherForTest = dispatcher
        val settings =
            http3Settings {
                h3Datagram = false
                qpack { maxTableCapacity = 4096 }
                qpack { blockedStreams = 16 }
                qpack { encoderMaxTableCapacity = 4096 }
            }
        scope.launch { server = Http3Connection.server(net.server, settings) }
        // the client waits for a blocked head longer than the server's bound, so the server's own close is what ends it
        scope.launch { client = Http3Connection.client(net.client, settings.toBuilder().apply { maxHeaderBlockTime = 60.seconds }.build()) }
        settle()
        scope.launch { while (true) seen += runCatching { server.acceptRequest() }.getOrNull() ?: break }
    }

    @AfterTest fun tearDown() {
        try {
            H3Session.beforeIdleCloseForTest = null
            net.client.closeNow(0, "")
            // the sessions end on this test's dispatcher, which only runs when the test drives it
            holdServerUni = false
            holdClientUni = false
            settle()
        } finally {
            H3Session.dispatcherForTest = null
            scope.cancel()
        }
    }

    private fun held(p: MemNet.Piece) = !p.to.bidi && if (p.to.conn.isClient) holdServerUni else holdClientUni

    /** The client never closes the idle connection itself after the GOAWAY (it "MAY", RFC 9114 section 5.2): the server must. */
    private fun clientLeavesTheCloseToTheServer() {
        H3Session.beforeIdleCloseForTest = { if (!it.isServer) awaitCancellation() }
    }

    private fun deliverAllowed() {
        while (true) {
            val p = net.deliverable().firstOrNull { !held(it) } ?: return
            net.deliver(p)
        }
    }

    private fun settle(
        rounds: Int = 20,
        stepMs: Long = 10,
    ) {
        repeat(rounds) {
            deliverAllowed()
            scheduler.advanceTimeBy(stepMs)
            scheduler.runCurrent()
        }
    }

    private class Outcome {
        var status: Int? = null
        var failure: Throwable? = null
        var job: Job? = null
    }

    private fun request(path: String): Outcome {
        val o = Outcome()
        o.job =
            scope.launch {
                try {
                    val resp = client.request(http3Request("GET", "server.test", path))
                    resp.body.discard()
                    o.status = resp.status
                } catch (e: Throwable) {
                    o.failure = e
                    throw e
                }
            }
        return o
    }

    /** The server's GOAWAY round (both frames) is over and the client has it; [n] requests reached the application. */
    private fun goAwayWith(n: Int) {
        settle()
        assertEquals(n, seen.size)
        scope.launch { server.goAway() }
        settle()
        assertTrue(client.goAwayReceived.value != null, "the client has the final GOAWAY")
    }

    /** The answer's field section refers to an insert made for it: held back, the client's decoder is blocked on it. */
    private fun answer(r: Http3ServerRequest) = scope.launch { r.respond(200, Http3Headers.of("x-fresh" to (r.path ?: "-"))).finish() }

    private fun assertNotClosedWithNoError(o: Outcome) {
        val e = o.failure
        assertFalse(
            e is Http3Exception.Protocol && e.h3Code == Http3ErrorCode.NO_ERROR,
            "a request the server answered failed with its graceful close: $e",
        )
    }

    @Test fun negative_graceful_close_waits_for_the_inserts_an_answered_response_needs() {
        val o = request("/a")
        goAwayWith(1)
        holdServerUni = true
        answer(seen[0])
        // the response stream arrives whole and is acknowledged; its inserts do not, for longer than the close fallback
        settle(rounds = 60, stepMs = 100)
        assertEquals(null, o.status, "the client cannot decode the head without the inserts")
        assertFalse(server.closed.isCompleted, "the server closed while its answer could not be read: ${o.failure}")
        assertNotClosedWithNoError(o)
        holdServerUni = false
        settle(rounds = 100, stepMs = 100)
        assertEquals(200, o.status, "the answered request: ${o.failure}")
        // the client closes the idle connection after the GOAWAY, or the server's fallback does
        assertTrue(server.closed.isCompleted && client.closed.isCompleted)
        val end = client.closed.getCompleted()
        assertIs<Http3Exception.Protocol>(end)
        assertEquals(Http3ErrorCode.NO_ERROR, end.h3Code)
    }

    /** Two answers, the second's inserts held while the first was read: the close waits for the second. */
    @Test fun negative_one_blocked_response_among_read_ones_keeps_the_close_away() {
        val a = request("/a")
        val b = request("/b")
        goAwayWith(2)
        answer(seen[0])
        settle()
        assertEquals(200, a.status)
        holdServerUni = true
        answer(seen[1])
        settle(rounds = 60, stepMs = 100)
        assertFalse(server.closed.isCompleted, "the server closed while the second answer could not be read: ${b.failure}")
        assertNotClosedWithNoError(b)
        holdServerUni = false
        settle(rounds = 100, stepMs = 100)
        assertEquals(200, b.status, "the second request: ${b.failure}")
        assertTrue(server.closed.isCompleted)
    }

    /**
     * The client gives up on a request whose head it cannot decode: its Stream Cancellation (RFC 9204 section 4.4.2)
     * releases the server's wait, and the server closes the connection with H3_NO_ERROR after the close fallback (3 s), not
     * only once the bound on that wait (10 s) is over. The client's own close of the idle connection is held back.
     */
    @Test fun negative_a_cancelled_blocked_request_does_not_hold_the_close() {
        clientLeavesTheCloseToTheServer()
        val o = request("/a")
        goAwayWith(1)
        holdServerUni = true
        answer(seen[0])
        settle()
        o.job!!.cancel()
        settle(rounds = 50, stepMs = 100) // 5 s: past the 3 s fallback, well within the 10 s bound
        assertServerClosedByItself("the close waited for a request the client abandoned")
    }

    /**
     * A request that reaches the server after its first GOAWAY, below the final id, races the round: answered with its
     * inserts held, it holds the close as well.
     */
    @Test fun negative_request_racing_the_goaway_round_is_waited_for_too() {
        val first = request("/a")
        settle()
        scope.launch { server.goAway() } // GOAWAY(2^62-4) leaves, the final one follows after about two round trips
        scheduler.runCurrent()
        val second = request("/b")
        scheduler.runCurrent() // its HEADERS leave before the GOAWAY arrives
        settle()
        assertEquals(2, seen.size, "the second request came within the round")
        answer(seen[0])
        settle()
        assertEquals(200, first.status)
        holdServerUni = true
        answer(seen[1])
        settle(rounds = 60, stepMs = 100)
        assertFalse(server.closed.isCompleted, "the server closed while the racing request's answer could not be read")
        assertNotClosedWithNoError(second)
        holdServerUni = false
        settle(rounds = 100, stepMs = 100)
        assertEquals(200, second.status, "the racing request: ${second.failure}")
    }

    private fun assertClosedWithNoError(c: Http3Connection) {
        assertTrue(c.closed.isCompleted)
        val end = c.closed.getCompleted()
        val code = (end as? Http3Exception.Protocol)?.h3Code ?: (end as? QuicException.ConnectionLost.ApplicationClosed)?.code
        assertEquals(Http3ErrorCode.NO_ERROR, code, "$end")
    }

    /** The server ended the connection itself, with H3_NO_ERROR. */
    private fun assertServerClosedByItself(otherwise: String) {
        assertTrue(server.closed.isCompleted, otherwise)
        assertClosedWithNoError(server)
        val end = server.closed.getCompleted()
        assertTrue(end is Http3Exception.Protocol && end.initiator == Initiator.Local, "the server's own close: $end")
    }

    /**
     * A client whose decoder never acknowledges the inserts (here: they never arrive) holds the close for at most the
     * bound (`headerDeadlineAfterGoAway`, 10 s), then the close fallback (3 s) runs as for any idle connection.
     */
    @Test fun negative_inserts_never_acknowledged_hold_the_close_only_for_the_bound() {
        val o = request("/a")
        goAwayWith(1)
        holdServerUni = true
        answer(seen[0])
        settle(rounds = 95, stepMs = 100) // 9.5 s: within the bound
        assertFalse(server.closed.isCompleted, "the server closed before the bound: ${o.failure}")
        settle(rounds = 30, stepMs = 100) // 12.5 s: past the bound, the fallback still running
        assertFalse(server.closed.isCompleted, "the fallback starts only once the bound is over")
        settle(rounds = 20, stepMs = 100) // 14.5 s: bound plus fallback over
        assertClosedWithNoError(server)
        val end = server.closed.getCompleted()
        assertTrue(end is Http3Exception.Protocol && end.initiator == Initiator.Local, "the server's own close: $end")
    }

    /**
     * A response the server reset after its head (which used a fresh insert) went out is not one the client reads: the
     * close does not wait for the client's decoder to acknowledge that insert (only responses sent in full do). The gate is
     * for peers that send neither a Stream Cancellation (RFC 9204 section 4.4.2) nor their own close after the GOAWAY, either
     * of which would end the wait first: both are held back here.
     */
    @Test fun negative_a_reset_response_does_not_wait_for_its_inserts() {
        clientLeavesTheCloseToTheServer()
        val o = request("/a")
        goAwayWith(1)
        holdServerUni = true
        holdClientUni = true
        val r = seen[0]
        scope.launch {
            r.respond(200, Http3Headers.of("x-fresh" to "reset"))
            r.reset(Http3ErrorCode.INTERNAL_ERROR)
        }
        settle(rounds = 50, stepMs = 100) // 5 s: past the 3 s fallback, well within the 10 s bound
        assertTrue(o.job!!.isCompleted, "the reset request ended")
        assertServerClosedByItself("the close waited for the inserts of a reset response: ${o.failure}")
    }

    /** What [respond]'s (or an encode's) caller got: the failure, or null once it was done. */
    private class Answer {
        var done = false
        var failure: Throwable? = null
    }

    private fun answerCaught(
        r: Http3ServerRequest,
        value: String,
    ): Answer {
        val a = Answer()
        scope.launch {
            try {
                r.respond(200, Http3Headers.of("x-fresh" to value)).finish()
            } catch (e: Throwable) {
                a.failure = e
            } finally {
                a.done = true
            }
        }
        return a
    }

    /**
     * The failure an application may see once the connection is gone: the connection's reason, the one [Http3Connection.closed]
     * reports (here the client's H3_NO_ERROR close).
     */
    private fun assertConnectionsReason(
        a: Answer,
        what: String,
    ) {
        assertTrue(a.done, "$what: returned")
        val e = a.failure
        assertTrue(
            e is Http3Exception.Protocol && e.h3Code == Http3ErrorCode.NO_ERROR && e.initiator == Initiator.Peer,
            "$what failed with the connection's reason (the client's H3_NO_ERROR close), not $e",
        )
    }

    /**
     * The client's connection ends after the server's GOAWAY (a client closes it once it has no exchange left, RFC 9114
     * section 5.2: here one that gave up its requests) while the server's application still answers them, with fields that
     * the encoder inserts into the dynamic table.
     * The server's transport is gone, and the session has not taken note yet ([H3Session.closed] not complete): the
     * encoder stream's write fails with the loss and ends its writer. Each answer then fails with the connection's
     * reason, the one that comes after the writer ended too, never with an exception the API does not name (found by
     * `h3Connection`: an IllegalStateException reached the server application).
     */
    @Test fun negative_answers_after_the_client_closed_fail_with_the_connections_reason() {
        request("/a")
        request("/b")
        goAwayWith(2)
        val noted = CompletableDeferred<Unit>()
        server.session.beforeTransportClosedForTest = { noted.await() }
        try {
            net.client.closeNow(Http3ErrorCode.NO_ERROR, "")
            scheduler.runCurrent()
            assertFalse(server.closed.isCompleted, "the session has not taken note of the loss yet")
            val first = answerCaught(seen[0], "first")
            scheduler.runCurrent()
            val second = answerCaught(seen[1], "second")
            scheduler.runCurrent()
            assertConnectionsReason(first, "the answer whose inserts the writer could not write")
            assertConnectionsReason(second, "the answer after the encoder stream's writer ended")
        } finally {
            noted.complete(Unit) // the session ends in tearDown either way
        }
        settle()
        val end = server.closed.getCompleted()
        assertTrue(end is Http3Exception.Protocol && end.h3Code == Http3ErrorCode.NO_ERROR && end.initiator == Initiator.Peer, "$end")
    }

    /** The server's encoder makes an insert for [value] and waits for its instructions to be written. */
    private fun encodeCaught(value: String): Answer {
        val a = Answer()
        scope.launch {
            try {
                server.session.qpack.encode(0, listOf("x-direct" to value))
            } catch (e: Throwable) {
                a.failure = e
            } finally {
                a.done = true
            }
        }
        return a
    }

    /**
     * The same moment one level down: the encode whose instructions the writer failed to write, and one queued after the
     * writer ended, each fail with the connection's reason itself (what [Http3Connection.closed] will report), not with
     * the transport's exception that the write met or with none of the API's.
     */
    @Test fun negative_encodes_after_the_transport_ended_fail_with_the_connections_reason() {
        request("/a")
        goAwayWith(1)
        val noted = CompletableDeferred<Unit>()
        server.session.beforeTransportClosedForTest = { noted.await() }
        try {
            net.client.closeNow(Http3ErrorCode.NO_ERROR, "")
            scheduler.runCurrent()
            assertFalse(server.closed.isCompleted, "the session has not taken note of the loss yet")
            val first = encodeCaught("the first insert after the loss")
            scheduler.runCurrent()
            assertConnectionsReason(first, "the encode whose instructions the writer could not write")
            val second = encodeCaught("an insert after the writer ended")
            scheduler.runCurrent()
            assertConnectionsReason(second, "the encode after the encoder stream's writer ended")
        } finally {
            noted.complete(Unit)
        }
        settle()
        assertTrue(server.closed.isCompleted)
    }

    /**
     * Two encodes wait behind the encoder stream's writer (held before its write) when the transport ends: the write fails
     * with the loss, and the encode still queued is failed by the writer's end (encoderWriterEnded) while the session has
     * not taken note. Both fail with the connection's reason.
     */
    @Test fun negative_encodes_queued_behind_the_writer_fail_with_the_connections_reason() {
        request("/a")
        goAwayWith(1)
        val writer = CompletableDeferred<Unit>()
        server.session.beforeEncoderInstructionsForTest = { writer.await() }
        val noted = CompletableDeferred<Unit>()
        server.session.beforeTransportClosedForTest = { noted.await() }
        try {
            val first = encodeCaught("the insert the writer holds")
            val second = encodeCaught("the insert queued behind it")
            scheduler.runCurrent()
            assertFalse(first.done || second.done, "both wait for the held writer")
            net.client.closeNow(Http3ErrorCode.NO_ERROR, "")
            scheduler.runCurrent()
            assertFalse(server.closed.isCompleted, "the session has not taken note of the loss yet")
            writer.complete(Unit)
            scheduler.runCurrent()
            assertConnectionsReason(first, "the encode whose instructions the writer could not write")
            assertConnectionsReason(second, "the encode still queued when the writer ended")
        } finally {
            writer.complete(Unit)
            noted.complete(Unit)
        }
        settle()
        assertTrue(server.closed.isCompleted)
    }

    /**
     * The same on the client: two requests whose headers the client's encoder inserts wait behind its held writer when the
     * server's connection ends. Each request fails with the connection's reason (the server's H3_NO_ERROR close), never
     * with an exception the API does not name. Their inserts are queued before the loss: a request that starts after it
     * fails earlier, when it opens its stream.
     */
    @Test fun negative_client_requests_queued_behind_the_writer_fail_with_the_connections_reason() {
        val writer = CompletableDeferred<Unit>()
        client.session.beforeEncoderInstructionsForTest = { writer.await() }
        val noted = CompletableDeferred<Unit>()
        client.session.beforeTransportClosedForTest = { noted.await() }
        val outcomes = List(2) { Outcome() }
        try {
            for ((i, o) in outcomes.withIndex()) {
                o.job =
                    scope.launch {
                        try {
                            val fields = Http3Headers.of("x-fresh" to "client value $i")
                            val req = http3Request("GET", "server.test", "/c$i") { headers = fields }
                            o.status = client.request(req).status
                        } catch (e: Throwable) {
                            o.failure = e
                        }
                    }
            }
            scheduler.runCurrent()
            assertTrue(client.session.encoderQueuedForTest > 0, "the client's inserts wait for the writer")
            net.server.closeNow(Http3ErrorCode.NO_ERROR, "")
            scheduler.runCurrent()
            assertFalse(client.closed.isCompleted, "the session has not taken note of the loss yet")
            writer.complete(Unit)
            scheduler.runCurrent()
            for ((i, o) in outcomes.withIndex()) {
                assertTrue(o.job!!.isCompleted, "request $i ended")
                val e = o.failure
                assertTrue(
                    e is Http3Exception.Protocol && e.h3Code == Http3ErrorCode.NO_ERROR && e.initiator == Initiator.Peer,
                    "request $i failed with the connection's reason (the server's H3_NO_ERROR close), not $e",
                )
            }
        } finally {
            writer.complete(Unit)
            noted.complete(Unit)
        }
        settle()
        assertTrue(client.closed.isCompleted)
    }
}
