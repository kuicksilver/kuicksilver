// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class)

package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.WebTransportSession
import io.kuicksilver.http3.acceptWebTransport
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.useScoped
import io.kuicksilver.http3.webTransport
import io.kuicksilver.http3.webtransport.wtOn
import io.kuicksilver.http3.webtransport.wtReq
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * Completion handlers the application attached to what a connection, a message or a WebTransport session completes run
 * inside the session: one that throws is counted by the endpoint, and everything the session does next still happens.
 */
class ApplicationHandlerTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** RFC 9114 section 8: a connection error is told to the peer, and the connection ends, whatever a handler of `closed` does. */
    @Test fun negative_aThrowingHandlerOfClosedDoesNotKeepTheConnectionErrorFromThePeer() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                server.closed.invokeOnCompletion { error("the application's handler") }
                val raw = RawPeer(c)
                raw.openControl()
                raw.control.output.writeFully(raw.frame(FrameType.DATA, ByteArray(1))) // never allowed on the control stream
                peerMayHaveClosed { raw.control.output.flush() }
                val lost = withTimeout(10.seconds) { c.closed.await() }
                assertEquals(Http3ErrorCode.FRAME_UNEXPECTED, assertIs<QuicException.ConnectionLost.ApplicationClosed>(lost).code)
                awaitCondition("the handler's failure is counted") { q.server.stats.uncaughtFailures == 1L }
            }
        }

    /** The peer's close: the session's own end (its coroutines, its requests) follows, whatever the handler does. */
    @Test fun aThrowingHandlerOfClosedDoesNotHoldTheSessionsEnd() =
        h3Test {
            H3Pair.open().useScoped { p ->
                p.server.closed.invokeOnCompletion { error("the application's handler") }
                p.client.close()
                withTimeout(10.seconds) {
                    p.server.session.job
                        .join()
                }
                awaitCondition("the handler's failure is counted") { p.quic.server.stats.uncaughtFailures == 1L }
            }
        }

    /** Each message is held open until its handlers are attached: on a completed Deferred they would run in the caller. */
    @Test fun throwingHandlersOfAMessageLeaveTheConnectionServing() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val onRequest = List(2) { CompletableDeferred<Unit>() }
                val onResponse = List(2) { CompletableDeferred<Unit>() }
                launch {
                    for (i in 0..1) {
                        val r = p.server.acceptRequest()
                        r.trailers.invokeOnCompletion { error("the application's handler") }
                        onRequest[i].complete(Unit)
                        assertEquals("ping", r.body.readAllBytes().decodeToString())
                        val w = r.respond(200)
                        w.output.writeStringUtf8("pong")
                        w.output.flush()
                        onResponse[i].await()
                        w.finish(Http3Headers.of("x-checksum" to "s1"))
                    }
                }
                for (i in 0..1) {
                    val upload = ByteChannel()
                    launch {
                        upload.writeStringUtf8("ping")
                        upload.flush()
                        onRequest[i].await()
                        upload.flushAndClose()
                    }
                    val resp = p.client.request(http3Request("POST", "server.test", "/") { body = upload })
                    resp.trailers.invokeOnCompletion { error("the application's handler") }
                    val received = assertNotNull(resp.bodyReceived)
                    received.invokeOnCompletion { error("the application's handler") }
                    onResponse[i].complete(Unit)
                    assertEquals("pong", resp.body.readAllBytes().decodeToString())
                    assertEquals("s1", withTimeout(10.seconds) { resp.trailers.await() }?.get("x-checksum"))
                    withTimeout(10.seconds) { received.await() }
                }
                awaitCondition("each handler's failure is counted") {
                    p.quic.client.stats.uncaughtFailures == 4L && p.quic.server.stats.uncaughtFailures == 2L
                }
                assertFalse(p.client.closed.isCompleted || p.server.closed.isCompleted)
            }
        }

    /** The session's streams and its CONNECT end after `closed`: a handler that throws there must not leave them open. */
    @Test fun aThrowingHandlerOfAWebTransportSessionsEndStillEndsItsStreams() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val accepted = CompletableDeferred<WebTransportSession>()
                launch { accepted.complete(p.server.acceptRequest().acceptWebTransport()) }
                val session = p.client.webTransport(wtReq())
                val peer = withTimeout(5.seconds) { accepted.await() }
                session.closed.invokeOnCompletion { error("the application's handler") }
                val stream = session.openUni()
                withTimeout(10.seconds) { session.close(7, "bye") }
                assertTrue(stream.output.isClosedForWrite)
                assertEquals(7, withTimeout(10.seconds) { peer.closed.await() }.code)
                assertFalse(p.client.closed.isCompleted)
            }
        }

    /** A request body of the application's own making: `cancel`, which releases its writer, throws. */
    private class ThrowingCancel(
        private val inner: ByteChannel,
    ) : ByteReadChannel by inner {
        val cancelled = CompletableDeferred<Throwable?>()

        override fun cancel(cause: Throwable?) {
            inner.cancel(cause)
            cancelled.complete(cause)
            error("the application's cancel")
        }
    }

    /** The request's own failure is what its caller gets, not that of the body it is released with. */
    @Test fun negative_aBodyWhoseCancelThrowsDoesNotReplaceTheRequestsFailure() =
        h3Test {
            H3Pair.open().useScoped { p ->
                val body = ThrowingCancel(ByteChannel())
                assertFailsWith<IllegalArgumentException> {
                    p.client.request(
                        http3Request("POST", "server.test", "/") {
                            this.body = body
                            headers = Http3Headers.of("x-a" to "v ")
                        },
                    )
                }
                assertIs<IllegalArgumentException>(withTimeout(10.seconds) { body.cancelled.await() })
                awaitCondition("counted as the application's") { p.quic.client.stats.uncaughtFailures == 1L }
                assertFalse(p.client.closed.isCompleted)
            }
        }

    /** RFC 9114 section 4.1: a response that came before the request's content was sent counts, whatever the content's channel does. */
    @Test fun aBodyWhoseCancelThrowsLeavesTheEarlyResponse() =
        h3Test {
            H3Pair.open().useScoped { p ->
                launch {
                    repeat(2) {
                        val w = p.server.acceptRequest().respond(200)
                        w.output.writeStringUtf8("done")
                        w.finish()
                    }
                }
                repeat(2) {
                    val upload = ByteChannel()
                    val body = ThrowingCancel(upload)
                    val resp = p.client.request(http3Request("POST", "server.test", "/") { this.body = body })
                    assertEquals("done", resp.body.readAllBytes().decodeToString())
                    launch { runCatching { while (true) upload.writeFully(ByteArray(1000)) } } // until the stop is seen
                    withTimeout(10.seconds) { body.cancelled.await() }
                }
                awaitCondition("each is counted") { p.quic.client.stats.uncaughtFailures >= 2L }
                assertFalse(p.client.closed.isCompleted)
            }
        }

    /** The last resort of the session's scopes: counted by the endpoint, and the session goes on. */
    @Test fun whatLeavesACoroutineOfTheSessionIsCounted() =
        h3Test {
            H3Pair.open().useScoped { p ->
                p.client.session.scope
                    .launch { error("a bug") }
                    .join()
                p.client.session.afterEnd
                    .launch { error("a bug") }
                    .join()
                awaitCondition("both are counted") { p.quic.client.stats.uncaughtFailures == 2L }
                assertTrue(p.client.session.job.isActive)
            }
        }
}
