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
import io.ktor.utils.io.ByteWriteChannel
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
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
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

    /** The handler runs: a client that resets its stream before that ends a request whose call never began. */
    private val started = CompletableDeferred<Unit>()

    /** Completed once the client's reset has failed the stream, while the call is not cancelled for it yet. */
    private val failed = CompletableDeferred<Unit>()

    /** What the handler got, and whether its call was still active then. */
    private val thrown = CompletableDeferred<Pair<Throwable?, Boolean>>()

    /** Opened once the handler got something, or something of its call waits in the stream for the call's cancellation. */
    private val handedOver = ThreadLatch()
    private val held = CompletableDeferred<Boolean>()

    /**
     * The connection's thread stands between a stream's failure and the call's cancellation until [handedOver]; the bound only
     * ends a test that hangs, which [assertHandedOver] then fails.
     */
    private fun KuicksilverApplicationEngine.Configuration.holdsTheCancellation() {
        h2BeforeFailureCancelsForTest = { r ->
            r.failureAwaitedForTest = { handedOver.open() }
            failed.complete(Unit)
            held.complete(handedOver.await(HAND_OVER_BOUND))
        }
    }

    private suspend fun assertHandedOver() = assertTrue(held.await(), "the handler neither got anything nor waited in the stream")

    /** Waits, whatever happens to the call, until its stream has failed. */
    private suspend fun awaitFailed() = withContext(NonCancellable) { failed.await() }

    private fun Application.handles(handle: suspend (ApplicationCall) -> Unit) {
        val told: suspend (ApplicationCall) -> Unit = { call ->
            started.complete(Unit)
            val e = runCatching { handle(call) }.exceptionOrNull()
            thrown.complete(e to call.coroutineContext.isActive)
            handedOver.open()
            e?.let { throw it }
        }
        routing {
            get("/") { told(call) }
            post("/") { told(call) }
        }
    }

    /**
     * The client resets the stream of its request once the handler runs and [ready] says so; [handle] goes on after [awaitFailed], and the
     * connection's thread stands before the call's cancellation until the handler got something or waits for it
     * ([holdsTheCancellation]); not with [hold] false. [orReset]: the handler may get the reset itself in place of the
     * cancellation, once the call is cancelled.
     */
    private fun resetUnder(
        post: Boolean = false,
        orReset: Boolean = false,
        hold: Boolean = true,
        ready: suspend (RawH2Client) -> Unit = { assertNotNull(it.await { f -> f.type == RawFrame.DATA }) },
        handle: suspend (ApplicationCall) -> Unit,
    ) = serverTest {
        val (server, port) =
            tlsServer(
                configure = {
                    observability { eventListener = ended.listener }
                    if (hold) holdsTheCancellation()
                },
                log = log,
            ) { handles(handle) }
        try {
            RawH2Client.connect(port).use { raw ->
                raw.preface()
                val head = RawH2Client.get()
                raw.headers(1, if (post) head.map { if (it.first == ":method") ":method" to "POST" else it } else head, endStream = !post)
                withTimeout(HAND_OVER_BOUND) { started.await() }
                ready(raw)
                raw.rstStream(1, 0x8)
                val (e, active) = withTimeout(HAND_OVER_BOUND * 2) { thrown.await() }
                if (hold) assertHandedOver()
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
        resetUnder(post = true, ready = {}) { call ->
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

    /** A failure of the writer's own came of nothing the engine did: it stays itself, thrown before the reset has cancelled its call. */
    @Test fun negative_aWritersOwnFailureAsTheClientResetsStaysItself() = ownFailure { awaitFailed() }

    /** The same after the reset has cancelled the call and failed the writer's writes, as over HTTP/3. */
    @Test fun negative_aWritersOwnFailureAfterTheClientsResetStaysItself() =
        ownFailure {
            awaitFailed()
            val failed =
                runCatching {
                    while (true) {
                        writeFully(ByteArray(10_000))
                        flush()
                    }
                }
            assertNotNull(failed.exceptionOrNull())
        }

    private fun ownFailure(before: suspend ByteWriteChannel.() -> Unit) =
        serverTest {
            val configure: KuicksilverApplicationEngine.Configuration.() -> Unit = {
                observability { eventListener = ended.listener }
                holdsTheCancellation()
            }
            val (server, port) =
                tlsServer(configure = configure, log = log) {
                    handles { call ->
                        call.respondBytesWriter {
                            writeFully(ByteArray(3))
                            flush()
                            before()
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
                    assertEquals("the writer's own", withTimeout(HAND_OVER_BOUND * 2) { thrown.await() }.first?.message)
                    assertHandedOver()
                    assertEquals("the writer's own", ended.await(1).single()?.message)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * The reset comes before the engine watches the stream: no call begins, nothing waits, and the stream is given back as
     * cancelled for the reset. The connection serves the next request.
     */
    @Test fun negative_aRequestResetBeforeItsHandlingBeganNeverReachesTheHandler() =
        serverTest {
            val release = CompletableDeferred<CancellationException?>()
            val (server, port) =
                tlsServer(
                    configure = {
                        observability { eventListener = ended.listener }
                        h2BeforeRequestForTest = { r ->
                            if (r.id == 1) {
                                r.invokeOnFailure { failed.complete(Unit) }
                                failed.await()
                            }
                        }
                        h2ReleaseForTest = { r, cancelled ->
                            r.release()
                            release.complete(cancelled)
                        }
                    },
                    log = log,
                ) { handles { it.respondText("ok") } }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, RawH2Client.get())
                    raw.rstStream(1, 0x8)
                    val cancelled = withTimeout(HAND_OVER_BOUND) { release.await() }
                    assertTrue(
                        "reset with CANCEL by the peer" in generateSequence<Throwable>(cancelled) { it.cause }.joinToString(),
                        "$cancelled",
                    )
                    assertFalse(started.isCompleted, "the handler ran")
                    raw.headers(3, RawH2Client.get())
                    assertNotNull(raw.await { it.stream == 3 && it.type == RawFrame.DATA })
                    assertEquals(listOf(null), ended.await(1))
                }
            } finally {
                server.stop(100, 500)
            }
            assertEquals(emptyList(), log.callLines)
        }

    /** The request's content ends with the reset for a handler that begins to read just then. */
    @Test fun negative_aBodyReadAsTheClientResetsEndsTheCallAsCancelled() =
        resetUnder(post = true, ready = {}) { call ->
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
        resetUnder(hold = false) { call ->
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

    private companion object {
        /** No test waits for this unless it fails. */
        val HAND_OVER_BOUND = 20.seconds
    }
}
