// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.receiveChannel
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.discard
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readByte
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.afterResponseFinForTest
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicStream
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlinx.io.Source
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A client that abandons its HTTP/3 request (STOP_SENDING on the response, a reset, the connection's end) ends the call as
 * cancelled, by whatever the handler learns of it: a coroutine of the engine watches for the abandonment and cancels the
 * handler, and a handler that sends or reads before that one ran must not get the failure into a call that still counts as
 * active. The engine then tried to answer a client that had left.
 */
class ServerH3AbandonedCallTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val ended = EndedCalls()
    private val log = CapturedLog()

    /** The handler runs: a client that leaves before that ends a call that never began. */
    private val started = CompletableDeferred<Unit>()

    /** Completed once the engine's watch saw the abandonment, with the call not yet cancelled by it. */
    private val failed = CompletableDeferred<Unit>()

    /** What the handler got, and whether its call was still active then. */
    private val thrown = CompletableDeferred<Pair<Throwable?, Boolean>>()

    private suspend fun awaitFailed() = withContext(NonCancellable) { failed.await() }

    private fun Application.handles(handle: suspend (ApplicationCall) -> Unit) {
        routing {
            post("/") {
                started.complete(Unit)
                val e = runCatching { handle(call) }.exceptionOrNull()
                thrown.complete(e to call.coroutineContext.isActive)
                e?.let { throw it }
            }
        }
    }

    private enum class Leaves(
        /** The code the cause of the call's end has, and whose it is. */
        val code: Long,
        val from: Initiator,
        val leave: suspend (Http3Connection, QuicStream) -> Unit,
    ) {
        ByStop(Http3ErrorCode.REQUEST_CANCELLED, Initiator.Peer, { _, st -> st.stopSending(Http3ErrorCode.REQUEST_CANCELLED) }),
        ByReset(Http3ErrorCode.REQUEST_CANCELLED, Initiator.Peer, { _, st -> st.reset(Http3ErrorCode.REQUEST_CANCELLED) }),
        ByClose(Http3ErrorCode.NO_ERROR, Initiator.Peer, { c, _ -> c.close() }),

        /** SETTINGS on a request stream: a connection error (RFC 9114 section 7.2.4), which the server closes the connection with. */
        ByMistake(Http3ErrorCode.FRAME_UNEXPECTED, Initiator.Local, { _, st ->
            serverCloses(Http3ErrorCode.FRAME_UNEXPECTED) {
                st.output.writeFully(byteArrayOf(0x04, 0x00))
                st.output.flush()
            }
        }),

        /** Ends the request inside a DATA frame, a connection error too (section 7.1). */
        ByCut(Http3ErrorCode.FRAME_ERROR, Initiator.Local, { _, st ->
            serverCloses(Http3ErrorCode.FRAME_ERROR) {
                st.output.writeFully(byteArrayOf(0x00, 0x05))
                st.output.flushAndClose()
            }
        }),

        /** Trailers with a static table entry there is not: index 99 (RFC 9204 section 3.1). */
        ByBadTrailers(Http3ErrorCode.QPACK_DECOMPRESSION_FAILED, Initiator.Local, { _, st ->
            serverCloses(Http3ErrorCode.QPACK_DECOMPRESSION_FAILED) {
                st.output.writeFully(byteArrayOf(0x01, 0x04, 0x00, 0x00, 0xFF.toByte(), 0x24))
                st.output.flush()
            }
        }),
    }

    /**
     * A POST whose body stays open, answered by [handle], while the client [leaves], once the response's first bytes came with
     * [afterContent]. The engine's watch stands before its cancellation of the call until the handler got something; not when it
     * [passes] at once. [orFailure]: the handler may get the failure itself in place of the cancellation, once it is cancelled.
     */
    private fun abandonedUnder(
        leaves: Leaves,
        afterContent: Boolean = false,
        passes: Boolean = false,
        orFailure: Boolean = false,
        handle: suspend (ApplicationCall) -> Unit,
    ) = h3ServerTest {
        withServer(passes, handle) { c, st ->
            withTimeout(10.seconds) { started.await() }
            if (afterContent) awaitContent(st)
            leaves.leave(c, st)
            val (e, active) = withTimeout(10.seconds) { thrown.await() }
            val cause = ended.await(1).single()
            val seen = "the handler got $e (active: $active), the call ended with $cause, the log ${log.callLines} ${log.debugs}"
            assertEquals(false, active, seen)
            assertNotNull(cause, seen)
            if (!orFailure || e !is Http3Exception) {
                assertIs<CancellationException>(e, seen)
                assertIs<CancellationException>(cause, seen)
                val byServer = "the server closed the request's connection"
                assertEquals(if (leaves.from == Initiator.Local) byServer else "the client abandoned the request", cause.message, seen)
            }
            // the body's own QPACK failure does not tell whose it is
            val left =
                when (val how = generateSequence<Throwable>(cause) { it.cause }.firstNotNullOfOrNull { it as? Http3Exception }) {
                    is Http3Exception.Protocol -> how.h3Code to how.initiator
                    is Http3Exception.Qpack -> how.code to leaves.from
                    else -> null
                }
            assertEquals(leaves.code to leaves.from, left, seen)
            assertTrue(log.debugs.none { "the error response failed" in it }, seen)
        }
        assertEquals(emptyList(), log.callLines) // the client's doing: neither a warning nor an error
    }

    private suspend fun withServer(
        passes: Boolean,
        handle: suspend (ApplicationCall) -> Unit,
        onConnection: (Http3Connection) -> Unit = {},
        block: suspend (Http3Connection, QuicStream) -> Unit,
    ) {
        val (server, port) =
            tlsServer(configure = { observability { eventListener = ended.listener } }, log = log) { handles(handle) }
        server.engine.beforeH3AbandonmentCancelsForTest = {
            failed.complete(Unit)
            if (!passes) thrown.await()
        }
        server.engine.h3ConnectionForTest = onConnection
        val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
        try {
            val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
            c.peerSettings.filterNotNull().first()
            val st = c.quic.openBidi()
            val post = RawH2Client.get().map { if (it.first == ":method") ":method" to "POST" else it }
            st.output.writeFully(rawHeadersFrame(rawFieldSection(post)))
            st.output.flush()
            block(c, st)
        } finally {
            ep.close()
            server.stop(100, 500)
        }
    }

    private val head: suspend (ApplicationCall) -> Unit = { call ->
        awaitFailed()
        call.respond(HttpStatusCode.NoContent)
    }

    private val bytes: suspend (ApplicationCall) -> Unit = { call ->
        awaitFailed()
        call.respondBytes(ByteArray(400_000))
    }

    private val streamed: suspend (ApplicationCall) -> Unit = { call ->
        call.respondBytesWriter {
            writeFully(ByteArray(3))
            flush()
            awaitFailed()
            writeUntilItFails()
        }
    }

    private suspend fun ByteWriteChannel.writeUntilItFails() {
        while (true) {
            writeFully(ByteArray(10_000))
            flush()
        }
    }

    private val body: suspend (ApplicationCall) -> Unit = { call ->
        awaitFailed()
        call.receiveChannel().readAvailable(ByteArray(16))
        call.respondText("not reached")
    }

    private val waiting: suspend (ApplicationCall) -> Unit = { call ->
        call.receiveChannel().readAvailable(ByteArray(16))
        call.respondText("not reached")
    }

    @Test fun negative_aHeadSentAsTheClientStopsEndsTheCallAsCancelled() = abandonedUnder(Leaves.ByStop, handle = head)

    @Test fun negative_aHeadSentAsTheConnectionEndsEndsTheCallAsCancelled() = abandonedUnder(Leaves.ByClose, handle = head)

    @Test fun negative_bytesSentAsTheClientStopsEndTheCallAsCancelled() = abandonedUnder(Leaves.ByStop, handle = bytes)

    @Test fun negative_bytesSentAsTheConnectionEndsEndTheCallAsCancelled() = abandonedUnder(Leaves.ByClose, handle = bytes)

    @Test fun negative_aStreamedResponseWrittenAsTheClientStopsEndsTheCallAsCancelled() =
        abandonedUnder(Leaves.ByStop, afterContent = true, handle = streamed)

    @Test fun negative_aStreamedResponseWrittenAsTheConnectionEndsEndsTheCallAsCancelled() =
        abandonedUnder(Leaves.ByClose, afterContent = true, handle = streamed)

    /** Nothing but the end of the response meets the client's stop. */
    @Test fun negative_aResponseEndedAsTheClientStopsEndsTheCallAsCancelled() =
        abandonedUnder(Leaves.ByStop, afterContent = true) { call ->
            call.respondBytesWriter {
                writeFully(ByteArray(3))
                flush()
                awaitFailed()
            }
        }

    @Test fun negative_aBodyReadAsTheClientResetsEndsTheCallAsCancelled() = abandonedUnder(Leaves.ByReset, orFailure = true, handle = body)

    @Test fun negative_aBodyReadAsTheClientClosesEndsTheCallAsCancelled() = abandonedUnder(Leaves.ByClose, orFailure = true, handle = body)

    @Test fun negative_aReaderThatWaitsAsTheClientResetsEndsTheCallAsCancelled() =
        abandonedUnder(Leaves.ByReset, orFailure = true, handle = waiting)

    @Test fun negative_aReaderThatWaitsAsTheConnectionEndsEndsTheCallAsCancelled() =
        abandonedUnder(Leaves.ByClose, orFailure = true, handle = waiting)

    @Test fun negative_aReaderThatWaitsAsTheClientErrsEndsTheCallAsCancelled() =
        abandonedUnder(Leaves.ByMistake, orFailure = true, handle = waiting)

    @Test fun negative_aReaderThatWaitsAsTheRequestIsCutEndsTheCallAsCancelled() =
        abandonedUnder(Leaves.ByCut, orFailure = true, handle = waiting)

    @Test fun negative_aReaderThatWaitsAsBadTrailersComeEndsTheCallAsCancelled() =
        abandonedUnder(Leaves.ByBadTrailers, orFailure = true, handle = waiting)

    /** The connection the server closed for the client's error is not said to be the client's doing. */
    @Test fun negative_aHeadSentAsTheClientErrsEndsTheCallAsCancelled() = abandonedUnder(Leaves.ByMistake, handle = head)

    /** The next bytes of a source meet the failed stream, with and without a length said of them. */
    @Test fun negative_aSourceReadAsTheClientStopsEndsTheCallAsCancelled() = source(null)

    @Test fun negative_aSourceOfAKnownLengthReadAsTheClientStopsEndsTheCallAsCancelled() = source(2L * STEP)

    private fun source(length: Long?) =
        abandonedUnder(Leaves.ByStop, afterContent = true) { call -> call.respond(content(TwoSteps { awaitFailed() }, length)) }

    /**
     * The source is a coroutine of the call: the client's stop has cancelled the call, and the source with it, before the
     * engine asks the source for more. That failure is no other than the call's cancellation.
     */
    @Test fun negative_aSourceTheClientsStopCancelledEndsTheCallAsCancelled() = sourceEndedByTheCall(null)

    @Test fun negative_aSourceOfAKnownLengthTheClientsStopCancelledEndsTheCallAsCancelled() = sourceEndedByTheCall(2L * STEP)

    private fun sourceEndedByTheCall(length: Long?) =
        abandonedUnder(Leaves.ByStop, afterContent = true, passes = true) { call ->
            val cancelled = CompletableDeferred<Unit>()
            CoroutineScope(call.coroutineContext).launch(start = CoroutineStart.UNDISPATCHED) {
                try {
                    awaitCancellation()
                } finally {
                    cancelled.complete(Unit)
                }
            }
            val source = TwoSteps { withContext(NonCancellable) { cancelled.await() } }
            source.failure = { CancellationException("the source's job was cancelled with its call") }
            call.respond(content(source, length))
        }

    /**
     * Returns once a byte of the response's content came, not of its head: a client that stops at the first byte of the stream
     * can meet the engine still writing the rest of the head, and the writer of the content then never runs.
     */
    private suspend fun awaitContent(st: QuicStream) =
        withTimeout(10.seconds) {
            while (readVarint(st) != DATA_FRAME) st.input.discard(readVarint(st))
            assertTrue(readVarint(st) > 0)
            st.input.readByte()
        }

    /** A variable-length integer (RFC 9000 section 16). */
    private suspend fun readVarint(st: QuicStream): Long {
        val first = st.input.readByte().toInt() and 0xff
        var value = (first and 0x3f).toLong()
        repeat((1 shl (first ushr 6)) - 1) { value = (value shl 8) or (st.input.readByte().toLong() and 0xff) }
        return value
    }

    /** A failure of the writer's own stays itself, thrown before the client's stop has cancelled its call or after. */
    @Test fun negative_aWritersOwnFailureAsTheClientStopsStaysItself() = ownFailure(afterAWrite = false)

    @Test fun negative_aWritersOwnFailureAfterTheClientsStopStaysItself() = ownFailure(afterAWrite = true)

    private fun ownFailure(afterAWrite: Boolean) =
        h3ServerTest {
            // the client has the bytes before the writer's flush returned: a stop then would fail that flush
            val flushed = CompletableDeferred<Unit>()
            withServer(passes = false, {
                it.respondBytesWriter {
                    writeFully(ByteArray(3))
                    flush()
                    flushed.complete(Unit)
                    awaitFailed()
                    if (afterAWrite) assertNotNull(runCatching { writeUntilItFails() }.exceptionOrNull())
                    throw IOException("the writer's own")
                }
            }) { _, st ->
                awaitContent(st)
                withTimeout(10.seconds) { flushed.await() }
                st.stopSending(Http3ErrorCode.REQUEST_CANCELLED)
                assertEquals("the writer's own", withTimeout(10.seconds) { thrown.await() }.first?.message)
                assertEquals("the writer's own", assertNotNull(ended.await(1).single()).message)
            }
        }

    /**
     * A client with the whole response abandons nothing by its STOP_SENDING with H3_NO_ERROR (RFC 9114 section 4.1) and its
     * close: a handler that then reads the request's body gets its failure, and the call goes on.
     */
    @Test fun negative_aBodyReadAfterAWholeResponseDoesNotCancelTheCall() = wholeResponse(heldFin = false)

    /** The same while the response's FIN has gone out and its sender has not come to know it. */
    @Test fun negative_aBodyReadAsTheResponseEndsDoesNotCancelTheCall() = wholeResponse(heldFin = true)

    private fun wholeResponse(heldFin: Boolean) =
        h3ServerTest {
            val finSent = CompletableDeferred<Unit>()
            val read = CompletableDeferred<Unit>()
            val served = CompletableDeferred<Http3Connection>()
            withServer(
                passes = true,
                handle = { call ->
                    val answer = CoroutineScope(call.coroutineContext).launch { call.respondText("ok") }
                    if (heldFin) finSent.await() else answer.join()
                    served.await().closed.await()
                    val e = runCatching { call.receiveChannel().readAvailable(ByteArray(16)) }.exceptionOrNull()
                    val active = call.coroutineContext.isActive
                    read.complete(Unit)
                    assertTrue(e is IOException && active, "the reader got $e (active: $active)")
                },
                onConnection = { conn ->
                    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                    conn.afterResponseFinForTest {
                        finSent.complete(Unit)
                        if (heldFin) read.await()
                    }
                    served.complete(conn)
                },
            ) { c, st ->
                withTimeout(10.seconds) { st.input.readFullBody() }
                st.stopSending(Http3ErrorCode.NO_ERROR)
                c.close()
                assertNull(withTimeout(10.seconds) { thrown.await() }.first)
                assertNull(ended.await(1).single())
            }
            assertEquals(emptyList(), log.callLines)
        }

    private fun content(
        source: ByteReadChannel,
        length: Long?,
    ) = object : OutgoingContent.ReadChannelContent() {
        override val contentLength = length

        override fun readFrom() = source
    }

    /** [STEP] bytes, then, once [between] returned, as many more, or [failure] when there is one. */
    @OptIn(InternalAPI::class)
    private class TwoSteps(
        private val between: suspend () -> Unit,
    ) : ByteReadChannel {
        var failure: (() -> Throwable)? = null
        private val buffer = Buffer()
        private var steps = 0
        override var closedCause: Throwable? = null
            private set

        override val isClosedForRead: Boolean get() = steps == 2 && buffer.exhausted()
        override val readBuffer: Source get() = buffer

        override suspend fun awaitContent(min: Int): Boolean {
            while (buffer.size < min) {
                if (steps == 2) return false
                if (steps++ == 1) {
                    between()
                    closedCause = failure?.invoke()
                    if (closedCause != null) return true
                }
                buffer.write(ByteArray(STEP))
            }
            return true
        }

        override fun cancel(cause: Throwable?) = Unit
    }

    private companion object {
        /** More than ktor-io's channel holds before a writer of it has to flush. */
        const val STEP = 8 * 1024

        /** RFC 9114 section 7.2.1. */
        const val DATA_FRAME = 0x0L
    }
}
