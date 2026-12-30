// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.readAvailable
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.frame.FrameEncoder
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * An engine cancels a request's call from `invokeOnFailure`, a step after the runtime recorded the stream's failure. Whoever
 * learns of the failure from the stream finds the call cancelled already, whatever it asked the stream for. Each test puts the
 * caller between the two steps: the first handler lets it go on, unconfined and so inside that handler; the second cancels
 * its job, as the engine does.
 */
class H2FailureToldTest {
    private class Outcome(
        val error: Throwable?,
        val value: Any?,
        val active: Boolean,
    )

    /**
     * What [use] of a request's stream ends with when it begins between the two steps of the failure [fail] brings about;
     * [respond]: the response has begun before.
     */
    private suspend fun TestScope.between(
        respond: Boolean = false,
        fail: suspend (H2ClientStream, H2ServerStream) -> Unit = { c, _ -> c.cancel() },
        use: suspend (H2ServerStream) -> Any?,
    ): Outcome {
        val (client, server) = h2Pair()
        val c = client.request(endStream = false)
        val r = server.requests.receive()
        if (respond) r.respond(200)
        val call = Job()
        val failed = CompletableDeferred<Unit>()
        var outcome: Outcome? = null
        CoroutineScope(call + Dispatchers.Unconfined).launch {
            withContext(NonCancellable) { failed.await() }
            val result = runCatching { use(r) }
            outcome = Outcome(result.exceptionOrNull(), result.getOrNull(), call.isActive)
        }
        var early: Outcome? = null
        r.invokeOnFailure {
            assertTrue(call.isActive)
            failed.complete(Unit)
            early = outcome
        }
        r.invokeOnFailure { call.cancel(CancellationException("the stream ended", it)) }
        fail(c, r)
        runCurrent()
        assertNull(early, "the caller was told before the call was cancelled: ${early?.error}")
        return checkNotNull(outcome) { "the caller still waits" }.also {
            r.release()
            c.release()
        }
    }

    private fun assertCancelled(o: Outcome) {
        assertIs<CancellationException>(o.error)
        assertEquals(false, o.active)
    }

    private val noStall = { error("no stall") }

    @Test fun negative_aResponseHeadFindsTheCallCancelled() = runTest { assertCancelled(between { it.respond(200) }) }

    @Test fun negative_trailersFindTheCallCancelled() =
        runTest {
            assertCancelled(
                between(respond = true) { it.trailers(listOf("a" to "b")) },
            )
        }

    @Test fun negative_aSenderFindsTheCallCancelled() =
        runTest { assertCancelled(between(respond = true) { it.sendBody(ByteReadChannel(ByteArray(3)), stallError = noStall) }) }

    @Test fun negative_aSenderWhoseSourceFailedFindsTheCallCancelled() =
        runTest {
            val source = ByteChannel().apply { cancel(IOException("the source failed")) }
            assertCancelled(between(respond = true) { it.sendBody(source, stallError = noStall) })
        }

    @Test fun negative_aReaderFindsTheCallCancelled() = runTest { assertCancelled(between { it.body.readAvailable(ByteArray(3)) }) }

    @Test fun negative_aWaitForTheClientsEndFindsTheCallCancelled() = runTest { assertCancelled(between { it.awaitClientEnd() }) }

    /** A failure of this side's, which is told only after the core's events were dispatched. */
    @Test fun negative_aResetOfOursFindsTheCallCancelled() =
        runTest {
            assertCancelled(
                between(fail = {
                    _,
                    r,
                    ->
                    r.reset(Http2ErrorCode.INTERNAL_ERROR)
                }) { it.body.readAvailable(ByteArray(3)) },
            )
        }

    /** A caller that takes no cancellation gets the failure itself, later: the handlers have run. */
    @Test fun aCallerThatIsNotCancelledGetsTheFailure() =
        runTest {
            val o = between { withContext(NonCancellable) { it.body.readAvailable(ByteArray(3)) } }
            assertIs<Http2Exception.StreamReset>(o.error)
            assertEquals(false, o.active)
        }

    /**
     * [use] is refused by the core for what [bytes] did to the stream, while the event that says so is still with another
     * thread, not taken for its dispatch yet or, with [taken], taken; [begun]: the response's head went out before. The call is cancelled for it here, and the failure told
     * is the event's, [code] and [byPeer], at once and once the event was dispatched.
     */
    private suspend fun TestScope.refusedBeforeTheDispatch(
        code: Http2ErrorCode,
        byPeer: Boolean,
        taken: Boolean = false,
        begun: Boolean = false,
        bytes: (Int) -> ByteArray,
        use: suspend (H2ServerStream) -> Unit,
    ) {
        val (client, server) = h2Pair()
        val c = client.request(endStream = false)
        val r = server.requests.receive()
        if (begun) r.respond(200)
        val call = Job()
        r.invokeOnFailure { call.cancel(CancellationException("the stream ended", it)) }
        server.rt.holdDispatchForTest()
        server.rt.receiveWithoutDispatchForTest(bytes(r.id))
        if (taken) server.rt.takeEventForTest()
        var thrown: Throwable? = null
        CoroutineScope(call + Dispatchers.Unconfined).launch { thrown = runCatching { use(r) }.exceptionOrNull() }
        val cause = assertIs<Http2Exception.StreamReset>(assertIs<CancellationException>(thrown).cause)
        assertEquals(code to byPeer, cause.code to cause.byPeer, "$cause")
        assertSame(cause, r.failure)
        server.rt.releaseDispatchForTest()
        runCurrent()
        assertSame(cause, r.failure)
        r.release()
        c.release()
    }

    private val clientsReset = { id: Int -> FrameEncoder.rstStream(id, Http2ErrorCode.INTERNAL_ERROR.code) }

    /** RFC 9113 section 6.9.1: a window above 2^31-1 is a stream error of ours. */
    private val windowOverflow = { id: Int -> FrameEncoder.windowUpdate(id, Int.MAX_VALUE) }

    @Test fun negative_aHeadRefusedBeforeTheClientsResetIsDispatchedTellsThatReset() =
        runTest {
            for (taken in listOf(false, true)) {
                refusedBeforeTheDispatch(Http2ErrorCode.INTERNAL_ERROR, byPeer = true, taken, bytes = clientsReset) { it.respond(200) }
            }
        }

    @Test fun negative_aHeadRefusedBeforeOurStreamErrorIsDispatchedTellsThatError() =
        runTest {
            for (taken in listOf(false, true)) {
                refusedBeforeTheDispatch(
                    Http2ErrorCode.FLOW_CONTROL_ERROR,
                    byPeer = false,
                    taken,
                    bytes = windowOverflow,
                ) { it.respond(200) }
            }
        }

    @Test fun negative_trailersRefusedBeforeTheResetIsDispatchedTellThatReset() =
        runTest {
            val trailers: suspend (H2ServerStream) -> Unit = { it.trailers(listOf("a" to "b")) }
            refusedBeforeTheDispatch(Http2ErrorCode.INTERNAL_ERROR, byPeer = true, begun = true, bytes = clientsReset, use = trailers)
            refusedBeforeTheDispatch(
                Http2ErrorCode.FLOW_CONTROL_ERROR,
                byPeer = false,
                begun = true,
                bytes = windowOverflow,
                use = trailers,
            )
        }

    /** The client's reset came first, the connection's end right behind it: the stream ended by the reset. */
    @Test fun negative_aHeadRefusedForAResetBeforeTheConnectionsEndTellsTheReset() =
        runTest {
            // a PING of 4 bytes: FRAME_SIZE_ERROR, a connection error (RFC 9113 section 6.7)
            val badPing = byteArrayOf(0, 0, 4, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4)
            refusedBeforeTheDispatch(Http2ErrorCode.INTERNAL_ERROR, byPeer = true, bytes = { clientsReset(it) + badPing }) {
                it.respond(200)
            }
        }

    /**
     * A reader that gives up before the engine was told of the failure (its deadline) leaves the body as it was: the next
     * read waits as the first did, and finds the call cancelled.
     */
    @Test fun negative_aReadAfterOneGivenUpBeforeTheCallIsCancelledFindsItCancelled() =
        runTest {
            val (client, server) = h2Pair()
            val c = client.request(endStream = false)
            val r = server.requests.receive()
            val call = Job()
            var second: Outcome? = null
            var closedEarly: Throwable? = null
            r.invokeOnFailure {
                val first = CoroutineScope(call + Dispatchers.Unconfined).launch { r.body.readAvailable(ByteArray(3)) }
                assertTrue(first.isActive, "the first read waits")
                first.cancel()
                assertTrue(first.isCompleted)
                closedEarly = r.body.closedCause
                CoroutineScope(call + Dispatchers.Unconfined).launch {
                    val e = runCatching { r.body.readAvailable(ByteArray(3)) }.exceptionOrNull()
                    second = Outcome(e, null, call.isActive)
                }
            }
            r.invokeOnFailure { call.cancel(CancellationException("the stream ended", it)) }
            c.cancel()
            runCurrent()
            assertCancelled(checkNotNull(second) { "the second read still waits" })
            assertNull(closedEarly)
            assertSame(r.failure, r.body.closedCause, "told by now, and so the body's failure")
            r.body.cancel(IOException("the call is over"))
            assertSame(r.failure, r.body.closedCause, "the first failure stays")
            r.release()
            c.release()
        }

    /** A second head on a stream that goes on is the caller's error: the stream is not failed for it. */
    @Test fun aHeadRefusedOnACompleteResponseFailsNothing() =
        runTest {
            val (client, server) = h2Pair()
            val c = client.request(endStream = false)
            val r = server.requests.receive()
            r.respond(200, endStream = true)
            assertIs<Http2Exception>(runCatching { r.respond(200) }.exceptionOrNull())
            assertEquals(false, r.failed)
            r.release()
            c.release()
        }

    /** What the sender's own source failed with stays that, though the stream it fails cancels the call. */
    @Test fun aSourcesOwnFailureStaysItself() =
        runTest {
            val (client, server) = h2Pair()
            val c = client.request(endStream = false)
            val r = server.requests.receive()
            r.respond(200)
            val call = Job()
            r.invokeOnFailure { call.cancel(CancellationException("the stream ended", it)) }
            val source = ByteChannel().apply { cancel(IOException("the source failed")) }
            var thrown: Throwable? = null
            CoroutineScope(call + Dispatchers.Unconfined).launch {
                thrown = runCatching { r.sendBody(source, stallError = noStall) }.exceptionOrNull()
            }
            runCurrent()
            assertEquals("the source failed", thrown?.message)
            assertSame(r.failure, thrown)
            assertEquals(false, call.isActive)
            r.release()
            c.release()
        }
}
