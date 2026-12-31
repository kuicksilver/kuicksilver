// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class, io.ktor.utils.io.InternalAPI::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.hpack.HpackEncoder
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * Which failures of a request's stream reach its handler once the server has answered, the request unfinished: those that cut the
 * response, and none that meet a whole one, whose END_STREAM the transport took (RFC 9113 section 8.1). The body's reader
 * learns of every one.
 */
class H2WholeResponseTest {
    /** A server's output whose flush [flushing] holds or fails once it is set. */
    private class HeldOutput(
        private val to: ByteChannel,
    ) : ByteWriteChannel by to {
        var flushing: (suspend () -> Unit)? = null

        override suspend fun flush() {
            to.flush()
            flushing?.invoke()
        }
    }

    private class Exchange(
        val connection: H2ClientConnection,
        val client: H2ClientStream,
        val server: H2ServerConnection,
        val request: H2ServerStream,
        val output: HeldOutput,
        private val toServer: ByteChannel,
    ) {
        suspend fun clientSends(frame: ByteArray) {
            toServer.writeFully(frame)
            toServer.flush()
        }

        suspend fun clientResets(code: Http2ErrorCode) = clientSends(FrameEncoder.rstStream(request.id, code.code))

        /** What the engine's handler was told. */
        var told: Throwable? = null

        /** What the reader of the request's body got. */
        val read = CompletableDeferred<Result<Int>>()
    }

    private suspend fun TestScope.exchange(
        connect: Boolean = false,
        fields: List<Pair<String, String>> = emptyList(),
        settings: Http2Settings = Http2Settings.Default,
        scope: CoroutineScope = backgroundScope,
    ): Exchange {
        val w = MemoryWire()
        val output = HeldOutput(w.toClient)
        val server =
            H2ServerConnection.start(
                w.toServer,
                output,
                settings,
                scope,
                { w.close() },
                nanos(),
                enableConnectProtocol = connect,
                sendBound = SEND_BOUND,
            )
        val client = h2Client(w)
        runCurrent()
        val c =
            if (connect) {
                client.tryReserve()
                client.open("CONNECT", "https", "example.com", "/", emptyList(), endStream = false, protocol = "websocket")
            } else {
                client.request(endStream = false, fields = fields)
            }
        val x = Exchange(client, c, server, server.requests.receive(), output, w.toServer)
        x.request.invokeOnFailure { x.told = it }
        backgroundScope.launch { x.read.complete(runCatching { x.request.body.readAvailable(ByteArray(1)) }) }
        runCurrent()
        return x
    }

    private suspend fun Exchange.assertBodyFailed() {
        assertTrue(read.isCompleted, "the reader still waits")
        assertIs<IOException>(assertNotNull(read.await().exceptionOrNull(), "the cut request passed for a whole one"))
    }

    @Test fun negative_aResetAfterTheWholeResponseIsNotToldToTheHandler() =
        runTest {
            for (code in listOf(Http2ErrorCode.CANCEL, Http2ErrorCode.NO_ERROR)) {
                val x = exchange()
                x.request.respond(200, endStream = true)
                runCurrent()
                x.clientResets(code)
                runCurrent()
                x.assertBodyFailed()
                assertNull(x.told, "$code")
                assertEquals(code, assertIs<Http2Exception.StreamReset>(x.request.failure).code)
                x.request.release()
                assertEquals(0, x.server.openRequests.value)
                x.client.release()
            }
        }

    /** Our own reset, for content past what the request declared: the handler is done with its answer all the same. */
    @Test fun negative_aMalformedRequestAfterTheWholeResponseIsNotToldToTheHandler() =
        runTest {
            val x = exchange(fields = listOf("content-length" to "1"))
            x.request.respond(200, endStream = true)
            runCurrent()
            x.clientSends(FrameEncoder.data(x.request.id, ByteArray(2), 0, 2, endStream = false))
            runCurrent()
            x.assertBodyFailed()
            assertNull(x.told)
            assertIs<Http2Exception.MalformedMessage>(x.request.failure)
            x.request.release()
        }

    /** The writer has not taken the END_STREAM: the reset drops it, and the client never gets the whole response. */
    @Test fun negative_aResetThatFindsTheEndQueuedIsToldToTheHandler() =
        runTest {
            val x = exchange()
            x.server.rt.writerPassForTest = { awaitCancellation() }
            x.request.respond(200)
            runCurrent()
            x.request.respondEnd()
            x.clientResets(Http2ErrorCode.CANCEL)
            runCurrent()
            assertIs<Http2Exception.StreamReset>(x.told)
            x.assertBodyFailed()
            x.request.release()
        }

    @Test fun negative_aLossThatFindsTheEndQueuedIsToldToTheHandler() =
        runTest {
            val x = exchange()
            x.server.rt.writerPassForTest = { awaitCancellation() }
            x.request.respond(200)
            runCurrent()
            x.request.respondEnd()
            x.server.rt.lost(IOException("the client closed"))
            runCurrent()
            assertIs<Http2Exception.ConnectionClosed>(x.told)
            x.assertBodyFailed()
            x.request.release()
        }

    /** What can fail a stream while the writer is at the end of its response. */
    private enum class Fails(
        val by: suspend Exchange.() -> Unit,
    ) {
        TheClientsReset({ clientResets(Http2ErrorCode.CANCEL) }),
        AMalformedRequest({ clientSends(FrameEncoder.data(request.id, ByteArray(2), 0, 2, endStream = false)) }),
        OurConnectionError({ server.goAway(Http2ErrorCode.ENHANCE_YOUR_CALM) }),
        TheClientsConnectionError({ clientSends(FrameEncoder.data(0, ByteArray(1), 0, 1, endStream = false)) }),
        AResetAsTheServerStops({
            server.shutdown()
            clientResets(Http2ErrorCode.CANCEL)
        }),
        TheLossInOrder({ server.rt.lost(IOException("no answer"), inOrder = true) }),
        TheLoss({ server.rt.lost(IOException("the client closed")) }),
        AMalformedRequestAsItIsLost({
            server.rt.lost(IOException("no answer"), inOrder = true)
            clientSends(FrameEncoder.data(request.id, ByteArray(2), 0, 2, endStream = false))
        }),
    }

    /** Whatever failed the stream, the flush that was under way ended well: the response is whole. */
    @Test fun negative_aFailureDuringTheFlushThatEndsTheResponseIsNotToldToTheHandler() =
        duringTheFlush { fails, x, flush ->
            flush.complete(Unit)
            runCurrent()
            assertNull(x.told, "$fails")
        }

    /** The flush failed after all: the client never got the whole response. */
    @Test fun negative_aFailureDuringAFlushThatFailsIsToldToTheHandler() =
        duringTheFlush { fails, x, flush ->
            flush.completeExceptionally(IOException("the transport took nothing"))
            runCurrent()
            assertNotNull(x.told, "$fails")
        }

    /** A client that takes nothing more holds the writer for good, and the handler no longer than the send bound. */
    @Test fun negative_aFailureDuringAFlushThatDoesNotEndIsToldWithinTheSendBound() =
        duringTheFlush { fails, x, flush ->
            advanceTimeBy(SEND_BOUND)
            assertNull(x.told, "$fails: told before the bound")
            runCurrent()
            assertNotNull(x.told, "$fails")
            flush.complete(Unit) // ends the writer
            runCurrent()
        }

    /**
     * Each of [Fails] while the flush behind a response's END_STREAM has not returned: the reader of the request's body gets the
     * failure at once, the handler is not told yet, and then [then] with what that flush waits for.
     */
    private fun duringTheFlush(then: suspend TestScope.(Fails, Exchange, CompletableDeferred<Unit>) -> Unit) =
        runTest {
            for (fails in Fails.entries) {
                val x = exchange(fields = listOf("content-length" to "1"))
                val gate = CompletableDeferred<Unit>()
                // also under the writer's cancellation, as a write that does not return
                x.output.flushing = { withContext(NonCancellable) { gate.await() } }
                x.request.respond(200, endStream = true)
                runCurrent()
                fails.by(x)
                runCurrent()
                x.assertBodyFailed()
                assertNull(x.told, "$fails: told before the flush had ended")
                then(fails, x, gate)
                x.request.release()
                x.server.abort(IOException("the test is over"))
                runCurrent()
            }
        }

    /** The writer has more to write, and does not come to where it has nothing left; the client has the response and leaves. */
    @Test fun negative_aLossOnABusyConnectionAfterTheWholeResponseIsNotToldToTheHandler() =
        runTest {
            val x = exchange()
            var passes = 0
            x.server.rt.writerPassForTest = { if (++passes == 2) awaitCancellation() }
            x.request.respond(200, endStream = true)
            runCurrent()
            assertEquals(200, x.client.response().status)
            x.server.rt.lost(IOException("the client closed"))
            runCurrent()
            x.assertBodyFailed()
            assertNull(x.told)
            x.request.release()
        }

    /**
     * The last frame of [Exchange.request]'s response went out in part, behind the ends of three other responses, and the stream
     * fails while that is flushed ([flush]); the rest of the frame waits for [rest].
     */
    private class CutFrame(
        val x: Exchange,
        val flush: CompletableDeferred<Unit>,
        val rest: CompletableDeferred<Unit>,
    )

    private suspend fun TestScope.cutFrame(by: suspend Exchange.() -> Unit): CutFrame {
        val x = exchange()
        val cut = CutFrame(x, CompletableDeferred(), CompletableDeferred())
        val queued = CompletableDeferred<Unit>()
        val others =
            List(3) {
                x.connection.request()
                runCurrent()
                x.server.requests.receive()
            }
        for (r in others) r.respond(200)
        x.request.choosePriority { _, _ -> 7 * 2 } // behind the others
        x.request.respond(200)
        runCurrent()
        var takes = 0
        x.server.rt.writerPassForTest = {
            queued.await()
            if (++takes == 2) cut.rest.await()
        }
        x.output.flushing = { cut.flush.await() }
        // four frames of 16 KiB and their headers are more than the writer takes at once (64 KiB): the last, this one's, is cut
        for (r in others + x.request) r.sendBody(ByteReadChannel(ByteArray(16_384))) { error("no stall") }
        queued.complete(Unit)
        runCurrent()
        x.by()
        runCurrent()
        x.assertBodyFailed()
        assertNull(x.told, "the rest of the frame can still follow")
        return cut
    }

    /** The flush behind the others' ends says nothing of this response: the connection is lost before the rest went out. */
    @Test fun negative_aLossAmidTheLastFrameIsToldToTheHandler() =
        runTest {
            for (fails in listOf(Fails.TheClientsReset, Fails.TheLossInOrder, Fails.OurConnectionError)) {
                val cut = cutFrame(fails.by)
                val x = cut.x
                cut.flush.complete(Unit)
                runCurrent()
                assertNull(x.told, "$fails: told before the rest was due")
                x.server.abort(IOException("the client closed"))
                runCurrent()
                assertNotNull(x.told, "$fails")
                x.request.release()
            }
        }

    /** The rest of the frame follows whatever failed the stream, and the flush behind it makes the response whole. */
    @Test fun negative_aFailureAmidALastFrameThatIsFinishedIsNotToldToTheHandler() =
        runTest {
            val cut = cutFrame(Fails.TheClientsReset.by)
            cut.flush.complete(Unit)
            runCurrent()
            cut.rest.complete(Unit)
            runCurrent()
            cut.x.server.abort(IOException("the client closed"))
            advanceTimeBy(SEND_BOUND * 2)
            assertNull(cut.x.told)
            cut.x.request.release()
        }

    /** The rest of the frame never goes: the handler waits no longer than the bound, counted from the failure. */
    @Test fun negative_aFailureAmidALastFrameThatIsNotFinishedIsToldWithinTheSendBound() =
        runTest {
            val cut = cutFrame(Fails.TheClientsReset.by)
            advanceTimeBy(SEND_BOUND / 2)
            cut.flush.complete(Unit)
            advanceTimeBy(SEND_BOUND / 2)
            assertNull(cut.x.told, "told before the bound")
            runCurrent()
            assertIs<Http2Exception.StreamReset>(cut.x.told)
            cut.x.request.release()
        }

    /** What waits for the flush in the handler's place ends with the flush, or with the handler, and not only at its bound. */
    @Test fun negative_nothingWaitsForAFlushThatEndedOrForAHandlerThatIsDone() =
        runTest {
            for (released in listOf(false, true)) {
                val owner = Job(backgroundScope.coroutineContext.job)
                val x = exchange(scope = CoroutineScope(backgroundScope.coroutineContext + owner))
                val flush = CompletableDeferred<Unit>()
                x.output.flushing = { flush.await() }
                x.request.respond(200, endStream = true)
                runCurrent()
                val before = owner.descendants()
                x.clientResets(Http2ErrorCode.CANCEL)
                runCurrent()
                assertTrue(owner.descendants() > before, "released=$released: nothing bounds the wait")
                if (released) x.request.release() else flush.complete(Unit)
                runCurrent()
                assertEquals(before, owner.descendants(), "released=$released")
                // a handler that is done is not told of its response any more
                if (released) flush.completeExceptionally(IOException("the transport took nothing"))
                runCurrent()
                assertNull(x.told, "released=$released")
                if (!released) x.request.release()
                owner.cancel()
            }
        }

    private fun Job.descendants(): Int = children.sumOf { 1 + it.descendants() }

    /** Once the writer is over, no flush decides any more: a stream that fails then is told at once. */
    @Test fun negative_aFailureAfterTheWritersEndIsToldToTheHandler() =
        runTest {
            val owner = Job(backgroundScope.coroutineContext.job)
            val x = exchange(scope = CoroutineScope(backgroundScope.coroutineContext + owner))
            x.output.flushing = { awaitCancellation() }
            x.request.respond(200, endStream = true)
            runCurrent()
            owner.cancel() // the engine's scope ends, and the writer amid its flush
            runCurrent()
            x.server.abort(IOException("the engine stopped"))
            runCurrent()
            assertNotNull(x.told)
            x.request.release()
        }

    /** The stream of a handler that goes on still counts toward the client's limit (RFC 9113 section 10.5). */
    @Test fun negative_aResetAfterTheWholeResponseGivesNoStreamBackBeforeItsHandlerEnds() =
        runTest {
            val x = exchange(settings = Http2Settings.Builder().apply { maxConcurrentStreams = 1 }.build())
            x.request.respond(200, endStream = true)
            runCurrent()
            x.clientResets(Http2ErrorCode.CANCEL)
            val hpack = HpackEncoder()
            val get = listOf(":method" to "GET", ":scheme" to "https", ":authority" to "example.com", ":path" to "/")
            x.clientSends(FrameEncoder.headers(3, hpack.encode(get), true, true, -1))
            runCurrent()
            assertEquals(1L, x.server.requestsTaken.value)
            x.request.release()
            x.clientSends(FrameEncoder.headers(5, hpack.encode(get), true, true, -1))
            runCurrent()
            assertEquals(2L, x.server.requestsTaken.value)
        }

    /** A tunnel has no response to be whole: its other direction is the handler's (RFC 9113 section 8.5). */
    @Test fun negative_aResetOfATunnelTheServerEndedIsToldToTheHandler() =
        runTest {
            val x = exchange(connect = true)
            x.request.respond(200)
            x.request.respondEnd()
            runCurrent()
            x.clientResets(Http2ErrorCode.CANCEL)
            runCurrent()
            assertIs<Http2Exception.StreamReset>(x.told)
            x.assertBodyFailed()
            x.request.release()
        }

    private suspend fun H2ServerStream.respondEnd() = sendBody(ByteReadChannel.Empty) { error("no stall") }

    private companion object {
        val SEND_BOUND = 7.seconds
    }
}
