// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.http.content.OutgoingContent
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.receiveChannel
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.http2.runtime.Http2Exception
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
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
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * A client that resets its HTTP/2 stream ends the call as cancelled, by whatever the handler learns of it: the stream's
 * failure is recorded on the connection's thread, which then cancels the call, and a handler on another thread that sends or
 * reads in between must not get the failure into a call that still counts as active. The engine then tried to answer the client
 * that had left, and could report the call as one that ended well.
 */
class ServerH2ResetCancelsTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val ended = EndedCalls()
    private val log = CapturedLog()

    /** Completed once the client's reset has failed the stream, while the call is not cancelled for it yet. */
    private val failed = CompletableDeferred<Unit>()

    /** What the handler got, and whether its call was still active then. */
    private val thrown = CompletableDeferred<Pair<Throwable?, Boolean>>()
    private val thrownLatch = ThreadLatch()

    /** The connection's thread stands between a stream's failure and the call's cancellation until the handler got something. */
    private fun KuicksilverApplicationEngine.Configuration.holdsTheCancellation() {
        h2BeforeFailureCancelsForTest = {
            failed.complete(Unit)
            thrownLatch.await(300.milliseconds)
        }
    }

    /** Waits, whatever happens to the call, until its stream has failed. */
    private suspend fun awaitFailed() = withContext(NonCancellable) { failed.await() }

    private fun Application.handles(handle: suspend (ApplicationCall) -> Unit) {
        val told: suspend (ApplicationCall) -> Unit = { call ->
            val e = runCatching { handle(call) }.exceptionOrNull()
            thrown.complete(e to call.coroutineContext.isActive)
            thrownLatch.open()
            e?.let { throw it }
        }
        routing {
            get("/") { told(call) }
            post("/") { told(call) }
        }
    }

    /**
     * The client resets the stream of its request once [ready] says so; [handle] goes on after [awaitFailed], and the
     * connection's thread stands before the call's cancellation until the handler got something, or for as long as an
     * implementation that hands out nothing yet deserves. [orReset]: the handler may get the reset itself in place of the
     * cancellation, once the call is cancelled.
     */
    private fun resetUnder(
        post: Boolean = false,
        orReset: Boolean = false,
        ready: suspend (RawH2Client) -> Unit = { assertNotNull(it.await { f -> f.type == RawFrame.DATA }) },
        handle: suspend (ApplicationCall) -> Unit,
    ) = serverTest {
        val (server, port) =
            tlsServer(
                configure = {
                    observability { eventListener = ended.listener }
                    holdsTheCancellation()
                },
                log = log,
            ) { handles(handle) }
        try {
            RawH2Client.connect(port).use { raw ->
                raw.preface()
                val head = RawH2Client.get()
                raw.headers(1, if (post) head.map { if (it.first == ":method") ":method" to "POST" else it } else head, endStream = !post)
                ready(raw)
                raw.rstStream(1, 0x8)
                val (e, active) = withTimeout(10.seconds) { thrown.await() }
                val cause = assertNotNull(ended.await(1).single(), "the call ended as failed")
                if (!orReset ||
                    e !is Http2Exception.StreamReset
                ) {
                    assertIs<CancellationException>(e, "the handler got $e (active: $active), the log ${log.callLines}")
                }
                assertEquals(false, active, "the call was cancelled when the handler got $e")
                assertTrue("reset with CANCEL by the peer" in generateSequence(cause) { it.cause }.joinToString(), "$cause")
            }
        } finally {
            server.stop(100, 500)
        }
        assertEquals(emptyList(), log.callLines) // the client's doing: neither a warning nor an error
    }

    /** A response of bytes in hand that begins as the client leaves: its head meets the failed stream. */
    @Test fun negative_bytesSentAsTheClientResetsEndTheCallAsCancelled() =
        resetUnder(post = true, ready = { it.awaitSettingsAck() }) { call ->
            awaitFailed()
            call.respondBytes(ByteArray(40_000))
        }

    /** The next bytes of a source meet the failed stream, with and without a length said of them. */
    @Test fun negative_aSourceReadAsTheClientResetsEndsTheCallAsCancelled() =
        resetUnder { call -> call.respond(content(TwoSteps { awaitFailed() })) }

    @Test fun negative_aSourceOfAKnownLengthReadAsTheClientResetsEndsTheCallAsCancelled() =
        resetUnder { call -> call.respond(content(TwoSteps { awaitFailed() }, length = 6)) }

    /**
     * The writer's next bytes meet the failed stream in the engine's own coroutine, whose failure ends the writer's writes: the
     * reset is what ended them.
     */
    @Test fun negative_aStreamedResponseWrittenAsTheClientResetsEndsTheCallAsCancelled() =
        resetUnder(orReset = true) { call ->
            call.respondBytesWriter {
                writeFully(ByteArray(3))
                flush()
                awaitFailed()
                while (true) {
                    writeFully(ByteArray(10_000))
                    flush()
                }
            }
        }

    /** A failure of the writer's own, thrown before the reset has cancelled its call, came of nothing the engine did: it stays itself. */
    @Test fun negative_aWritersOwnFailureAsTheClientResetsStaysItself() =
        serverTest {
            val (server, port) =
                tlsServer(configure = { holdsTheCancellation() }, log = log) {
                    handles { call ->
                        call.respondBytesWriter {
                            writeFully(ByteArray(3))
                            flush()
                            awaitFailed()
                            throw IOException("the writer's own")
                        }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, RawH2Client.get())
                    assertNotNull(raw.await { it.type == RawFrame.DATA })
                    raw.rstStream(1, 0x8)
                    assertEquals("the writer's own", withTimeout(10.seconds) { thrown.await() }.first?.message)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** The request's content ends with the reset for a handler that begins to read just then. */
    @Test fun negative_aBodyReadAsTheClientResetsEndsTheCallAsCancelled() =
        resetUnder(post = true, ready = { it.awaitSettingsAck() }) { call ->
            awaitFailed()
            call.receiveChannel().readAvailable(ByteArray(16))
            call.respondText("not reached")
        }

    /**
     * The source is a coroutine of the call: the reset has cancelled the call, and the source with it, before the engine
     * asks the source for more. It is then found failed, not waited for, and that failure is no other than the call's
     * cancellation.
     */
    private fun sourceEndedByTheCall(length: Long?) =
        resetUnder { call ->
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

    @Test fun negative_aSourceTheResetCancelledBeforeItsReadEndsTheCallAsCancelled() = sourceEndedByTheCall(null)

    @Test fun negative_aSourceOfAKnownLengthTheResetCancelledEndsTheCallAsCancelled() = sourceEndedByTheCall(6)

    private suspend fun RawH2Client.awaitSettingsAck() = assertNotNull(await { it.type == RawFrame.SETTINGS && it.flags and 0x1 != 0 })

    private fun content(
        source: ByteReadChannel,
        length: Long? = null,
    ) = object : OutgoingContent.ReadChannelContent() {
        override val contentLength = length

        override fun readFrom() = source
    }

    /** Three bytes, then, once [between] returned, three more, or [failure] when there is one. */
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
                buffer.write(ByteArray(3))
            }
            return true
        }

        override fun cancel(cause: Throwable?) = Unit
    }
}
