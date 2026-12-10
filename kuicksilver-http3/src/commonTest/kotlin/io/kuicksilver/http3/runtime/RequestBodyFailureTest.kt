// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.awaitSendStopped
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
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
