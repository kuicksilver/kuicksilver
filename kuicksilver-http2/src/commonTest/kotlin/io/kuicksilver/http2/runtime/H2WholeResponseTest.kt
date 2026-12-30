// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class, io.ktor.utils.io.InternalAPI::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.frame.FrameEncoder
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Which failures of a request's stream reach its handler once the server has answered, the request unfinished: those that cut the
 * response, and none that meet a whole one, whose END_STREAM went to the transport (RFC 9113 section 8.1). The body's reader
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
    ): Exchange {
        val w = MemoryWire()
        val output = HeldOutput(w.toClient)
        val server =
            H2ServerConnection.start(
                w.toServer,
                output,
                Http2Settings.Default,
                backgroundScope,
                { w.close() },
                nanos(),
                enableConnectProtocol = connect,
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
        val x = Exchange(c, server, server.requests.receive(), output, w.toServer)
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

    /** The client closed on having it all, and the writer has yet to hear that its flush went through. */
    @Test fun negative_aLossDuringTheFlushThatEndsTheResponseIsNotToldToTheHandler() = lostDuringTheFlush { }

    /** The write that had the end failed: the response is cut. */
    @Test fun negative_aLossThatFailsTheFlushOfTheEndIsToldToTheHandler() =
        lostDuringTheFlush(told = true) { throw IOException("the transport took nothing") }

    private fun lostDuringTheFlush(
        told: Boolean = false,
        ends: () -> Unit,
    ) = runTest {
        val x = exchange()
        val gate = CompletableDeferred<Unit>()
        x.output.flushing = {
            // the writer is cancelled with the loss: a write that is under way ends all the same
            kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) { gate.await() }
            ends()
        }
        x.request.respond(200, endStream = true)
        runCurrent()
        x.server.rt.lost(IOException("the client closed"))
        runCurrent()
        assertNull(x.told, "told before the write had ended")
        gate.complete(Unit)
        runCurrent()
        x.assertBodyFailed()
        if (told) assertIs<Http2Exception.ConnectionClosed>(x.told) else assertNull(x.told)
        x.request.release()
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

    private suspend fun H2ServerStream.respondEnd() = sendBody(io.ktor.utils.io.ByteReadChannel.Empty) { error("no stall") }
}
