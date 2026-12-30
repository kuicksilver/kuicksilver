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

    /** The core refuses the head for a reset whose event is still with another thread: the call is cancelled for it here. */
    @Test fun negative_aHeadRefusedBeforeTheResetIsDispatchedFindsTheCallCancelled() =
        runTest {
            val (client, server) = h2Pair()
            val c = client.request(endStream = false)
            val r = server.requests.receive()
            val call = Job()
            r.invokeOnFailure { call.cancel(CancellationException("the stream ended", it)) }
            server.rt.holdDispatchForTest()
            server.rt.receiveWithoutDispatchForTest(FrameEncoder.rstStream(r.id, Http2ErrorCode.CANCEL.code))
            var thrown: Throwable? = null
            CoroutineScope(call + Dispatchers.Unconfined).launch { thrown = runCatching { r.respond(200) }.exceptionOrNull() }
            assertIs<CancellationException>(thrown)
            server.rt.releaseDispatchForTest()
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
