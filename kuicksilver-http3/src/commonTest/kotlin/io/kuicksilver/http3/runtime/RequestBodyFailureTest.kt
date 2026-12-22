// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.frame.FrameHeaders
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.SettingsId
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.useScoped
import io.kuicksilver.http3.webtransport.resetCode
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.awaitSendStopped
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The application's side of a request fails while the request is being sent: its body's source, or its trailers
 * callback. The request cannot be completed, so it is cancelled (RFC 9114 section 4.1.1: "Implementations SHOULD cancel
 * requests by abruptly terminating any directions of a stream that are still open"), and its caller is told why. A
 * response the caller already holds is left to it: it may be complete (section 4.1 lets a server answer before the
 * request ended).
 */
class RequestBodyFailureTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** The H3 code of the reset [r]'s body ends with at the server. */
    private suspend fun resetSeenBy(r: Http3ServerRequest): Long? {
        val e = withTimeout(5.seconds) { runCatching { r.body.readAllBytes() }.exceptionOrNull() }
        return generateSequence(e) { it.cause }.filterIsInstance<Http3Exception.Protocol>().firstOrNull()?.h3Code
    }

    private fun Throwable?.names(message: String): Boolean = generateSequence(this) { it.cause }.any { it.message == message }

    /**
     * Before any response: `request` fails with the source's failure, at once, and both directions of the stream are
     * abandoned. It used to reset only its sending half and go on waiting for a response head, so the caller got whatever
     * the server made of the reset (a reset of its own, reported as the peer's error), or nothing until its own timeout.
     */
    @Test fun negative_aBodySourceThatFailsBeforeTheResponseFailsTheRequestWithItsReason() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val seen = CompletableDeferred<Pair<Long?, Long?>>()
                val accepted = CompletableDeferred<Unit>()
                launch {
                    val r = p.server.acceptRequest() as ServerRequestImpl
                    accepted.complete(Unit)
                    val reset = resetSeenBy(r)
                    // and the client stopped our response (never sent): its half is abandoned too
                    val stopped = withTimeout(5.seconds) { r.stream.awaitSendStopped() }
                    seen.complete(reset to stopped)
                }
                val body = ByteChannel()
                val call = async { runCatching { p.client.request(http3Request("POST", "server.test", "/") { this.body = body }) } }
                body.writeFully(ByteArray(100))
                body.flush()
                // the source fails once the server holds the request: a reset that beat its HEADERS would leave nothing
                // to accept (the server drops a stream reset before it was a request)
                withTimeout(5.seconds) { accepted.await() }
                body.cancel(IOException("the source failed"))
                val failure = withTimeout(5.seconds) { call.await() }.exceptionOrNull()
                assertTrue(failure.names("the source failed"), "request failed with $failure")
                assertEquals(Http3ErrorCode.REQUEST_CANCELLED to Http3ErrorCode.REQUEST_CANCELLED, withTimeout(5.seconds) { seen.await() })
            }
        }

    /**
     * A body cancelled with a CancellationException (its writer's job was cancelled, the caller of `request` was not):
     * the request fails with an IOException that names it, never with a CancellationException the caller would take for
     * its own, and never by waiting for a response that will not come.
     */
    @Test fun negative_aBodyCancelledWithItsWritersJobFailsTheRequestAsAnIoFailure() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val seen = CompletableDeferred<Long?>()
                val accepted = CompletableDeferred<Unit>()
                launch {
                    val r = p.server.acceptRequest()
                    accepted.complete(Unit)
                    seen.complete(resetSeenBy(r))
                }
                val body = ByteChannel()
                val call = async { runCatching { p.client.request(http3Request("POST", "server.test", "/") { this.body = body }) } }
                body.writeFully(ByteArray(100))
                body.flush()
                withTimeout(5.seconds) { accepted.await() } // as above: the server holds the request first
                body.cancel(CancellationException("the writer's job was cancelled"))
                val failure = withTimeout(5.seconds) { call.await() }.exceptionOrNull()
                assertTrue(failure is IOException, "request failed with $failure") // an IOException is no CancellationException
                assertTrue(failure.names("the writer's job was cancelled"), "the cause is kept: $failure")
                assertEquals(Http3ErrorCode.REQUEST_CANCELLED, withTimeout(5.seconds) { seen.await() })
            }
        }

    /** The same for a trailers callback that throws once the body ended: its exception no longer disappears. */
    @Test fun negative_aTrailersCallbackThatThrowsBeforeTheResponseFailsTheRequestWithItsReason() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val seen = CompletableDeferred<Long?>()
                val accepted = CompletableDeferred<Unit>()
                launch {
                    val r = p.server.acceptRequest()
                    accepted.complete(Unit)
                    seen.complete(resetSeenBy(r))
                }
                val body = ByteChannel()
                val call =
                    async {
                        runCatching {
                            p.client.request(
                                http3Request("POST", "server.test", "/") {
                                    this.body = body
                                    trailers = { throw IllegalStateException("no trailers today") }
                                },
                            )
                        }
                    }
                body.writeFully(ByteArray(100))
                body.flush()
                withTimeout(5.seconds) { accepted.await() } // as above: the server holds the request first
                body.flushAndClose()
                val failure = withTimeout(5.seconds) { call.await() }.exceptionOrNull()
                assertTrue(failure.names("no trailers today"), "request failed with $failure")
                assertEquals(Http3ErrorCode.REQUEST_CANCELLED, withTimeout(5.seconds) { seen.await() })
            }
        }

    /**
     * After the response head was returned: the sending half is reset, and the response is not taken from the caller;
     * what the server still sends of it is read to its end.
     */
    @Test fun negative_aBodySourceThatFailsAfterTheResponseHeadLeavesTheResponse() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val seen = CompletableDeferred<Long?>()
                val goOn = CompletableDeferred<Unit>()
                launch {
                    val r = p.server.acceptRequest()
                    val w = r.respond(200)
                    w.output.writeFully("early ".encodeToByteArray())
                    w.output.flush()
                    seen.complete(resetSeenBy(r))
                    goOn.await()
                    w.output.writeFully("response".encodeToByteArray())
                    w.finish()
                }
                val body = ByteChannel()
                val resp = withTimeout(5.seconds) { p.client.request(http3Request("POST", "server.test", "/") { this.body = body }) }
                assertEquals(200, resp.status)
                body.cancel(IOException("the source failed"))
                assertEquals(Http3ErrorCode.REQUEST_CANCELLED, withTimeout(5.seconds) { seen.await() })
                goOn.complete(Unit)
                assertContentEquals("early response".encodeToByteArray(), withTimeout(5.seconds) { resp.body.readAllBytes() })
                assertEquals(null, withTimeout(5.seconds) { resp.trailers.await() })
            }
        }

    /**
     * The interim-response callback throws: the request fails with its exception, and the stream, on which the response
     * may still be on its way, is abandoned both ways (section 4.1.1), so nothing of it stays in the connection's window.
     */
    @Test fun negative_aFailedInterimCallbackAbandonsTheStreamBothWays() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val stopped = CompletableDeferred<Long?>()
                launch {
                    val r = p.server.acceptRequest() as ServerRequestImpl
                    r.sendInformational(103, Http3Headers.of("link" to "</a.css>"))
                    stopped.complete(withTimeoutOrNull(5.seconds) { r.stream.awaitSendStopped() })
                }
                val request =
                    http3Request("GET", "server.test", "/") { onInformational = { _, _ -> throw IllegalStateException("not this link") } }
                val failure = withTimeout(5.seconds) { runCatching { p.client.request(request) } }.exceptionOrNull()
                assertTrue(failure.names("not this link"), "request failed with $failure")
                assertEquals(Http3ErrorCode.REQUEST_CANCELLED, withTimeout(10.seconds) { stopped.await() })
            }
        }

    /** The same for an Extended CONNECT, whose own direction has no end yet: it is reset too. */
    @Test fun negative_aFailedInterimCallbackOfAConnectResetsItsDirectionToo() =
        h3Test {
            H3Pair.open(serverSettings = http3Settings { enableConnectProtocol = true }).useScoped { p ->
                val seen = CompletableDeferred<Pair<Long?, Long?>>()
                launch {
                    val r = p.server.acceptRequest() as ServerRequestImpl
                    r.sendInformational(103, Http3Headers.Empty)
                    val stopped = withTimeoutOrNull(5.seconds) { r.stream.awaitSendStopped() }
                    seen.complete(stopped to withTimeoutOrNull(5.seconds) { resetSeenBy(r) })
                }
                val connect =
                    http3Request("CONNECT", "server.test", "/chat") { onInformational = { _, _ -> throw IllegalStateException("no") } }
                val failure = withTimeout(5.seconds) { runCatching { p.client.connect(connect, "websocket") } }.exceptionOrNull()
                assertTrue(failure.names("no"), "connect failed with $failure")
                assertEquals(Http3ErrorCode.REQUEST_CANCELLED to Http3ErrorCode.REQUEST_CANCELLED, withTimeout(15.seconds) { seen.await() })
            }
        }

    /**
     * The server ends only its own direction of an Extended CONNECT before any response: ours, which has no end of its own
     * yet, is reset (section 4.1.1), so no half of the stream stays open.
     */
    @Test fun negative_aConnectWhoseServerResetItsSideResetsItsOwnToo() = afterTheServersReset(emptyList()) {}

    /** The same while the response HEADERS wait for a dynamic-table entry (RFC 9204 section 2.1.2). */
    @Test fun negative_aConnectResetWhileItsResponseIsBlockedResetsItsOwnSideToo() =
        // one entry of our table of 4096 bytes is needed (section 4.5.1.1: 1 mod 256, plus 1), and none was sent
        afterTheServersReset(FrameHeaders.frame(FrameType.HEADERS, byteArrayOf(2, 0, 0x80.toByte())).toList()) { client ->
            awaitCondition("the response blocked on the table") {
                withContext(client.dispatcher) { client.qpack.blockedStreamsForTest } == 1
            }
        }

    /** A hand-driven server answers a CONNECT with [answer], then, [once] the client is there, resets its direction only. */
    private fun afterTheServersReset(
        answer: List<Byte>,
        once: suspend (H3Session) -> Unit,
    ) = h3Test {
        QuicPair.open().useScoped { q ->
            val (c, s) = q.connect()
            val client = Http3Connection.client(c, http3Settings { qpack { enableDynamicTable() } })
            RawPeer(s).openControl(listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L))
            val call = async { runCatching { client.connect(http3Request("CONNECT", "server.test", "/chat"), "websocket") } }
            val st = withTimeout(5.seconds) { s.acceptBidi() }
            if (answer.isNotEmpty()) {
                st.output.writeFully(answer.toByteArray())
                st.output.flush()
            }
            once(client.session)
            st.reset(Http3ErrorCode.INTERNAL_ERROR) // no STOP_SENDING: the client's direction is still the client's
            val failure = withTimeout(5.seconds) { call.await() }.exceptionOrNull()
            assertEquals(Http3ErrorCode.INTERNAL_ERROR, assertIs<Http3Exception.Protocol>(failure).h3Code)
            assertEquals(Http3ErrorCode.REQUEST_CANCELLED, resetCode(st))
        }
    }

    /**
     * A failure the callback brings from another exchange is not this request's: told as it came, a caller would read
     * that this request was not processed and send it again.
     */
    @Test fun negative_anInterimCallbacksFailureIsNotTheRequestsOwnTransportFailure() =
        h3Test {
            H3Pair.open().useScoped { p ->
                launch { p.server.acceptRequest().sendInformational(103, Http3Headers.Empty) }
                val request =
                    http3Request("POST", "server.test", "/") {
                        onInformational = { _, _ -> throw Http3Exception.RequestNotProcessed(true) }
                    }
                val failure = withTimeout(5.seconds) { runCatching { p.client.request(request) } }.exceptionOrNull()
                assertEquals(false, failure is Http3Exception, "request failed with $failure")
                assertTrue(
                    generateSequence(failure) { it.cause }.any { it is Http3Exception.RequestNotProcessed },
                    "the cause is kept: $failure",
                )
            }
        }

    /**
     * The body comes from another connection (a relay hands on what it receives) and fails with that connection's end:
     * the source failed, not this stream, so the request is abandoned both ways and its caller told, as an I/O failure
     * that does not read as this connection's own loss.
     */
    @Test fun negative_aBodyThatFailsWithAnotherConnectionsEndFailsTheRequest() =
        h3Test {
            H3Pair.open().useScoped { p ->
                for (foreign in listOf(QuicException.ConnectionLost.StatelessReset(), Http3Exception.RequestNotProcessed(true))) {
                    val seen = CompletableDeferred<Long?>()
                    val accepted = CompletableDeferred<Unit>()
                    launch {
                        val r = p.server.acceptRequest()
                        accepted.complete(Unit)
                        seen.complete(withTimeoutOrNull(5.seconds) { resetSeenBy(r) })
                    }
                    val body = ByteChannel()
                    val call = async { runCatching { p.client.request(http3Request("POST", "server.test", "/") { this.body = body }) } }
                    body.writeFully(ByteArray(100))
                    body.flush()
                    withTimeout(5.seconds) { accepted.await() }
                    body.cancel(foreign)
                    val failure = withTimeoutOrNull(5.seconds) { call.await() }?.exceptionOrNull()
                    call.cancel()
                    assertTrue(
                        failure is IOException && failure !is QuicException && failure !is Http3Exception,
                        "$foreign: request failed with $failure",
                    )
                    assertEquals(Http3ErrorCode.REQUEST_CANCELLED, withTimeout(10.seconds) { seen.await() }, "$foreign")
                }
            }
        }

    /** The same once the caller holds the response: the sending half is reset, the response is left to it. */
    @Test fun negative_aBodyThatFailsWithAnotherConnectionsEndAfterTheHeadResetsItsHalf() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val seen = CompletableDeferred<Long?>()
                launch {
                    val r = p.server.acceptRequest()
                    val w = r.respond(200)
                    seen.complete(withTimeoutOrNull(5.seconds) { resetSeenBy(r) })
                    w.output.writeFully("whole".encodeToByteArray())
                    w.finish()
                }
                val body = ByteChannel()
                val resp = withTimeout(5.seconds) { p.client.request(http3Request("POST", "server.test", "/") { this.body = body }) }
                body.cancel(QuicException.ConnectionLost.StatelessReset())
                assertEquals(Http3ErrorCode.REQUEST_CANCELLED, withTimeout(10.seconds) { seen.await() })
                assertContentEquals("whole".encodeToByteArray(), withTimeout(5.seconds) { resp.body.readAllBytes() })
            }
        }

    /** A response whose content fails with another connection's end is reset as any other failed response is. */
    @Test fun negative_aResponseThatFailsWithAnotherConnectionsEndIsReset() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val answered = CompletableDeferred<Unit>()
                launch {
                    val w = p.server.acceptRequest().respond(200)
                    w.output.writeFully("some".encodeToByteArray())
                    w.output.flush()
                    answered.await() // the response head is in: the reset fails the body, not the request
                    w.output.cancel(QuicException.ConnectionLost.StatelessReset())
                }
                val resp = withTimeout(5.seconds) { p.client.request(get("/")) }
                answered.complete(Unit)
                val e = withTimeoutOrNull(5.seconds) { runCatching { resp.body.readAllBytes() }.exceptionOrNull() }
                val code =
                    generateSequence(e) { it.cause }
                        .filterIsInstance<Http3Exception.Protocol>()
                        .firstOrNull()
                        ?.h3Code
                assertEquals(Http3ErrorCode.REQUEST_CANCELLED, code, "the response's end: $e")
            }
        }

    /** The same for what a server sends in a tunnel, where a client's stop alone would leave the other direction open. */
    @Test fun negative_aTunnelWhoseOutputFailsWithAnotherConnectionsEndIsReset() =
        h3Test {
            H3Pair.open(serverSettings = http3Settings { enableConnectProtocol = true }).useScoped { p ->
                val server = async { p.server.acceptRequest().acceptConnect() }
                val request = http3Request("CONNECT", "server.test", "/chat")
                val tunnel = withTimeout(5.seconds) { p.client.connect(request, "echo") }
                withTimeout(5.seconds) { server.await() }.output.cancel(QuicException.ConnectionLost.StatelessReset())
                val e = withTimeoutOrNull(5.seconds) { runCatching { tunnel.input.readAllBytes() }.exceptionOrNull() }
                val code =
                    generateSequence(e) { it.cause }
                        .filterIsInstance<Http3Exception.Protocol>()
                        .firstOrNull()
                        ?.h3Code
                assertEquals(Http3ErrorCode.REQUEST_CANCELLED, code, "the tunnel's end: $e")
            }
        }

    /**
     * The server's side of the same rule: a response whose FIN could not be sent (here the client stopped it as `finish`
     * was about to hand the FIN over) is over, not complete. Marked complete, a client's stop or reset of it counted as
     * free (RFC 9114 section 10.5 has abandoned requests counted) and its abandonment never reached the handler.
     */
    @Test fun negative_aResponseWhoseFinFailedIsNotCompleteForTheServer() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val session = p.server.session
                val atFin = CompletableDeferred<Unit>()
                val stopped = CompletableDeferred<Unit>()
                session.beforeResponseFinForTest = {
                    atFin.complete(Unit)
                    stopped.await()
                }
                val outcome = CompletableDeferred<Pair<Throwable?, Boolean>>()
                launch {
                    val r = p.server.acceptRequest() as ServerRequestImpl
                    val w = r.respond(200)
                    val failure = runCatching { w.finish() }.exceptionOrNull()
                    outcome.complete(failure to r.respondedInFull)
                }
                val resp = withTimeout(5.seconds) { p.client.request(get("/")) }
                withTimeout(5.seconds) { atFin.await() }
                resp.cancel()
                // the stop has reached the server's stream: its FIN is refused
                awaitCondition("the client's STOP_SENDING at the server") {
                    kotlinx.coroutines.withContext(session.dispatcher) {
                        session.activeServerRequests.values
                            .firstOrNull()
                            ?.stream
                            ?.output
                            ?.closedCause != null
                    }
                }
                stopped.complete(Unit)
                val (failure, complete) = withTimeout(5.seconds) { outcome.await() }
                assertTrue(failure != null, "finish failed: the FIN did not go out")
                assertEquals(false, complete, "respondedInFull")
                awaitCondition("the request leaving the session's books") {
                    kotlinx.coroutines.withContext(session.dispatcher) { session.activeServerRequests.isEmpty() }
                }
            }
        }
}
