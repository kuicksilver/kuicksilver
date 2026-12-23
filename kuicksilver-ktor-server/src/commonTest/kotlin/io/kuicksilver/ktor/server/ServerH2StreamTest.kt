// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.server.request.receiveText
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * One stream's end never takes the connection with it (RFC 9113 section 5.4.2: a stream error affects that stream only),
 * and the server never answers a client's RST_STREAM with one of its own (section 5.4.2: "MUST NOT send a RST_STREAM
 * frame in response to a RST_STREAM frame").
 */
class ServerH2StreamTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Reads frames until stream [id] ends (a frame with END_STREAM or a RST_STREAM), returning all of them. */
    private suspend fun RawH2Client.untilEnd(id: Int): List<RawFrame> {
        val seen = ArrayList<RawFrame>()
        withTimeout(10.seconds) {
            while (true) {
                val f = readFrame() ?: error("the connection ended before stream $id did; read $seen")
                seen += f
                if (f.stream == id && ((f.endStream && f.type != RawFrame.WINDOW_UPDATE) || f.type == RawFrame.RST_STREAM)) break
            }
        }
        return seen
    }

    /** Sends a PING and returns the frames read up to its acknowledgement: everything the server wrote before it. */
    private suspend fun RawH2Client.roundTrip(): List<RawFrame> {
        val payload = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)
        write(RawH2Client.frame(RawFrame.PING, 0, 0, payload))
        val seen = ArrayList<RawFrame>()
        withTimeout(10.seconds) {
            while (true) {
                val f = readFrame() ?: error("the connection ended; read $seen")
                if (f.type == RawFrame.PING && f.flags and 1 == 1 && f.payload.contentEquals(payload)) break
                seen += f
            }
        }
        return seen
    }

    @Test fun negative_clientResetOfOneStreamLeavesTheOthers() = resetOfOneStreamLeavesTheOthers(throwOnCancel = false)

    /** As above, with a handler that throws an exception of its own once cancelled (its failure is not the connection's). */
    @Test fun negative_handlerThrowingAfterItsStreamWasResetLeavesTheOthers() = resetOfOneStreamLeavesTheOthers(throwOnCancel = true)

    /** As above, with a handler that answers anyway once cancelled: the answer fails (the stream is gone), the connection stays. */
    @Test fun negative_handlerAnsweringAResetStreamLeavesTheOthers() =
        resetOfOneStreamLeavesTheOthers(throwOnCancel = false, answerOnCancel = true)

    private fun resetOfOneStreamLeavesTheOthers(
        throwOnCancel: Boolean,
        answerOnCancel: Boolean = false,
    ) = serverTest {
        val started = CompletableDeferred<Unit>()
        val cancelled = CompletableDeferred<Unit>()
        val second = CompletableDeferred<Unit>()
        val secondStarted = CompletableDeferred<Unit>()
        val log = CapturedLog()
        val ended = endedCauses()
        val (server, port) =
            h2TlsServer(configure = { observability { eventListener = ended.listener } }, log = log) {
                routing {
                    get("/hold") {
                        started.complete(Unit)
                        try {
                            awaitCancellation()
                        } catch (e: kotlinx.coroutines.CancellationException) {
                            if (throwOnCancel) throw IllegalStateException("the handler's own failure")
                            if (answerOnCancel) {
                                kotlinx.coroutines.withContext(
                                    kotlinx.coroutines.NonCancellable,
                                ) { call.respondText("late") }
                            }
                            throw e
                        } finally {
                            cancelled.complete(Unit)
                        }
                    }
                    get("/second") {
                        secondStarted.complete(Unit)
                        second.await()
                        call.respondText("second")
                    }
                }
            }
        try {
            RawH2Client.connect(port).use { raw ->
                raw.preface()
                raw.headers(1, RawH2Client.get("/hold"))
                raw.headers(3, RawH2Client.get("/second"))
                withTimeout(10.seconds) {
                    started.await()
                    secondStarted.await()
                }
                raw.rstStream(1, 0x8) // CANCEL
                withTimeout(10.seconds) { cancelled.await() }
                second.complete(Unit)
                val frames = raw.untilEnd(3) + raw.roundTrip()
                val last = frames.last { it.stream == 3 }
                assertEquals(3, last.stream, "$frames")
                assertEquals(RawFrame.DATA, last.type, "the other stream completes: $frames")
                assertTrue(frames.none { it.type == RawFrame.GOAWAY }, "the connection goes on: $frames")
                assertTrue(
                    frames.none { it.stream == 1 && it.type != RawFrame.WINDOW_UPDATE },
                    "nothing after the client's reset on stream 1: $frames",
                )
            }
            withTimeout(10.seconds) { ended.causes.first { it.size == 2 } }
            if (throwOnCancel) {
                // the application's own exception after its cancellation is still its failure, logged at ERROR
                log.assertLogged("ERROR", "the handler's own failure")
            } else {
                assertEquals(emptyList(), log.callLines, "a client's reset is not a server error")
            }
        } finally {
            server.stop(100, 500)
        }
    }

    /** A request whose content turns out malformed under a running handler fails that stream only. */
    @Test fun negative_malformedBodyUnderARunningHandlerLeavesTheConnection() =
        serverTest {
            val (server, port) =
                h2TlsServer {
                    routing {
                        post("/") { call.respondText(call.receiveText()) }
                        get("/") { call.respondText("fine") }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    val post = listOf(":method" to "POST", ":scheme" to "https", ":authority" to "server.test", ":path" to "/")
                    raw.headers(1, post + ("content-length" to "5"), endStream = false)
                    raw.data(1, "ab".encodeToByteArray(), endStream = false)
                    raw.data(1, "c".encodeToByteArray(), endStream = true)
                    val rst = assertNotNull(raw.await { it.stream == 1 && it.type == RawFrame.RST_STREAM })
                    assertEquals(0x1L, rst.errorCode)
                    raw.headers(3, RawH2Client.get())
                    val frames = raw.untilEnd(3)
                    assertEquals(RawFrame.DATA, frames.last().type, "$frames")
                    assertTrue(frames.none { it.type == RawFrame.GOAWAY }, "$frames")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A client RST_STREAM with NO_ERROR on a request it sent completely still cancels the request (RFC 9113 section 8.1
     * gives NO_ERROR a special meaning only from a server after its complete response).
     */
    @Test fun negative_clientResetWithNoErrorCancelsTheHandler() =
        serverTest {
            val started = CompletableDeferred<Unit>()
            val cancelled = CompletableDeferred<Unit>()
            val (server, port) =
                h2TlsServer {
                    routing {
                        get("/") {
                            started.complete(Unit)
                            try {
                                awaitCancellation()
                            } finally {
                                cancelled.complete(Unit)
                            }
                        }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, RawH2Client.get())
                    withTimeout(10.seconds) { started.await() }
                    raw.rstStream(1, 0x0) // NO_ERROR
                    withTimeout(10.seconds) { cancelled.await() }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A client's RST_STREAM CANCEL (RFC 9113 section 8.7: a browser leaving a page) ends the call as a cancellation, never
     * as an "Unhandled server error": the application log gets no warning or error for it, and the call still ends with
     * the cancellation as its cause. Ktor's last-resort handler (`setupFallbackResponse`, `EnginePipeline.Before`) logs
     * every Throwable that leaves an unanswered call at ERROR with its stack trace, a cancellation too; on Kotlin/Native
     * that printed a full native stack per cancelled stream, thousands in a flood test.
     */
    @Test fun negative_clientCancelIsNotAnUnhandledServerError() = heldCallsEndQuietly(HeldEnd.CANCEL)

    /** As above, for every request of a connection the client drops (its streams fail with the connection). */
    @Test fun negative_droppedConnectionIsNotAnUnhandledServerError() = heldCallsEndQuietly(HeldEnd.DROP)

    /** As above, for the calls a stopping server cancels once its grace period is over. */
    @Test fun negative_stopCancellingHeldCallsIsNotAnUnhandledServerError() = heldCallsEndQuietly(HeldEnd.STOP)

    private enum class HeldEnd { CANCEL, DROP, STOP }

    private fun heldCallsEndQuietly(how: HeldEnd) =
        serverTest {
            val log = CapturedLog()
            val started = kotlinx.coroutines.flow.MutableStateFlow(0)
            val ended = kotlinx.coroutines.flow.MutableStateFlow(emptyList<Throwable?>())
            val events =
                object : KuicksilverServerEventListener() {
                    override fun requestEnded(
                        protocol: io.ktor.http.HttpProtocolVersion,
                        call: io.ktor.server.application.ApplicationCall,
                        cause: Throwable?,
                    ) {
                        ended.update { it + cause }
                    }
                }
            val (server, port) =
                h2TlsServer(configure = { observability { eventListener = events } }, log = log) {
                    routing {
                        get("/hold") {
                            started.update { it + 1 }
                            awaitCancellation()
                        }
                        get("/") { call.respondText("ok") }
                    }
                }
            try {
                val streams = listOf(1, 3, 5, 7, 9)
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    for (id in streams) raw.headers(id, RawH2Client.get("/hold"))
                    withTimeout(10.seconds) { started.first { it == streams.size } }
                    if (how == HeldEnd.STOP) server.stop(100, 500)
                    if (how == HeldEnd.CANCEL) {
                        for (id in streams) raw.rstStream(id, 0x8) // CANCEL
                        withTimeout(10.seconds) { ended.first { it.size == streams.size } }
                        // the connection goes on: the cancellations were the streams' alone
                        raw.headers(11, RawH2Client.get())
                        val f =
                            assertNotNull(
                                raw.await(within = 10.seconds) {
                                    (it.stream == 11 && it.endStream) ||
                                        it.type == RawFrame.GOAWAY
                                },
                            )
                        assertEquals(11, f.stream, "$f")
                    }
                }
                withTimeout(10.seconds) { ended.first { it.size >= streams.size } }
                assertEquals(emptyList(), log.callLines, "a cancelled call is not a server error")
                val causes = ended.value.take(streams.size)
                assertTrue(causes.all { it != null }, "each held call still ends with its cancellation as the cause: $causes")
                if (how != HeldEnd.STOP) {
                    assertTrue(
                        causes.all { generateSequence(it) { c -> c.cause }.any { c -> c is io.kuicksilver.http2.runtime.Http2Exception } },
                        "the cause names the client's end of the stream: $causes",
                    )
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** The causes `requestEnded` reported, in order, and the listener that reports them. */
    private class EndedCauses {
        val causes = kotlinx.coroutines.flow.MutableStateFlow(emptyList<Throwable?>())
        val listener =
            object : KuicksilverServerEventListener() {
                override fun requestEnded(
                    protocol: io.ktor.http.HttpProtocolVersion,
                    call: io.ktor.server.application.ApplicationCall,
                    cause: Throwable?,
                ) {
                    causes.update { it + cause }
                }
            }
    }

    private fun endedCauses() = EndedCauses()

    /**
     * A call that answered completely and returned is not failed by the client's later RST_STREAM: the reset cancels the
     * handler while it waits for the rest of the request, the handler takes the cancellation and returns, and the call
     * ends without a cause and without a log line (only what the application threw under the cancellation is the call's
     * failure).
     */
    @Test fun negative_resetAfterACompleteAnswerDoesNotFailTheCall() =
        serverTest {
            val log = CapturedLog()
            val ended = endedCauses()
            val handlerCancelled = CompletableDeferred<Unit>()
            val (server, port) =
                h2TlsServer(configure = { observability { eventListener = ended.listener } }, log = log) {
                    routing {
                        get("/") {
                            call.respondText("ok")
                            try {
                                awaitCancellation()
                            } catch (_: kotlinx.coroutines.CancellationException) {
                                handlerCancelled.complete(Unit) // and returns normally
                            }
                        }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, RawH2Client.get(), endStream = false) // the request stays open
                    val frames = raw.untilEnd(1)
                    assertEquals(RawFrame.DATA, frames.last().type, "the answer is complete: $frames")
                    raw.rstStream(1, 0x8) // CANCEL
                    withTimeout(10.seconds) { handlerCancelled.await() }
                    withTimeout(10.seconds) { ended.causes.first { it.size == 1 } }
                }
                assertEquals(listOf<Throwable?>(null), ended.causes.value, "the answered call did not fail")
                assertEquals(emptyList(), log.callLines)
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A handler that fails after its response went out whole: nothing can answer the failure any more (Ktor's error
     * handling only logs it), and the call ends with it as the cause of `requestEnded`, as on HTTP/1.1 and HTTP/3 (the
     * engine's shared call phase keeps it). The stream itself ended complete, so it is not reset.
     */
    @Test fun negative_aFailureAfterACompleteAnswerIsTheCallsCause() =
        serverTest {
            val ended = endedCauses()
            val (server, port) =
                h2TlsServer(configure = { observability { eventListener = ended.listener } }) {
                    routing {
                        get("/") {
                            call.respondText("ok")
                            throw IllegalStateException("failed after the answer")
                        }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, RawH2Client.get(), endStream = true)
                    val frames = raw.untilEnd(1)
                    assertEquals(RawFrame.DATA, frames.last().type, "the answer is complete: $frames")
                    withTimeout(10.seconds) { ended.causes.first { it.size == 1 } }
                }
                val cause = ended.causes.value.single()
                assertTrue(
                    generateSequence(cause) { it.cause }.any { it is IllegalStateException && it.message == "failed after the answer" },
                    "requestEnded reports the failure after the answer: $cause",
                )
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * A handler that takes its call's cancellation (the client's RST_STREAM CANCEL) and returns without answering leaves
     * the call failed by that cancellation: `requestEnded` has a cause, and nothing is logged (no "Unhandled server
     * error", no 500 attempted on the reset stream).
     */
    @Test fun negative_cancelledHandlerReturningWithoutAnAnswerEndsWithTheCancellation() =
        serverTest {
            val log = CapturedLog()
            val ended = endedCauses()
            val started = CompletableDeferred<Unit>()
            val (server, port) =
                h2TlsServer(configure = { observability { eventListener = ended.listener } }, log = log) {
                    routing {
                        get("/") {
                            started.complete(Unit)
                            try {
                                awaitCancellation()
                            } catch (_: kotlinx.coroutines.CancellationException) {
                                // taken, and the handler returns without answering
                            }
                        }
                    }
                }
            try {
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, RawH2Client.get())
                    withTimeout(10.seconds) { started.await() }
                    raw.rstStream(1, 0x8) // CANCEL
                    withTimeout(10.seconds) { ended.causes.first { it.size == 1 } }
                }
                assertNotNull(ended.causes.value.single(), "the unanswered call ends with its cancellation")
                assertEquals(emptyList(), log.callLines)
            } finally {
                server.stop(100, 500)
            }
        }
}
