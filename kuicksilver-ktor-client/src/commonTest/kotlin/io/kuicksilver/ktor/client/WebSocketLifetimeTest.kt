// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.writeFully
import io.ktor.websocket.Frame
import io.ktor.websocket.WebSocketSession
import io.ktor.websocket.readFrame
import io.ktor.websocket.readReason
import io.kuicksilver.ktor.network.WebSocketPongs
import io.kuicksilver.ktor.network.guardWebSocketInput
import io.kuicksilver.ktor.network.guardWebSocketOutput
import io.kuicksilver.ktor.network.holdsWebSocketOutputEnd
import io.kuicksilver.testkit.steppedTest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * [WebSocketLifetime]: the session's coroutines outlive a call cancelled after the session's own Close was queued (within
 * the close wait), and only then; a call that ends in order waits for them as before.
 */
@OptIn(ExperimentalAtomicApi::class)
class WebSocketLifetimeTest {
    /**
     * Dispatchers.Default, with the test choosing when a coroutine dispatched meanwhile runs: at once on the dispatching
     * thread ([inline]), or only once [release]d ([hold]).
     */
    private class SteeredDispatcher : CoroutineDispatcher() {
        private val mode = AtomicInt(DEFAULT)
        private val held = Channel<Runnable>(Channel.UNLIMITED)

        override fun dispatch(
            context: CoroutineContext,
            block: Runnable,
        ) {
            when (mode.load()) {
                INLINE -> {
                    block.run()
                }

                HELD -> {
                    held.trySend(block).getOrThrow()
                    // a release() between the mode read and the send drained before this block was queued
                    if (mode.load() != HELD) drain()
                }

                else -> {
                    Dispatchers.Default.dispatch(context, block)
                }
            }
        }

        fun inline() = mode.store(INLINE)

        fun hold() = mode.store(HELD)

        /** Back to Dispatchers.Default; what was held goes there now. */
        fun release() {
            mode.store(DEFAULT)
            drain()
        }

        private fun drain() {
            while (true) Dispatchers.Default.dispatch(EmptyCoroutineContext, held.tryReceive().getOrNull() ?: break)
        }

        private companion object {
            const val DEFAULT = 0
            const val INLINE = 1
            const val HELD = 2
        }
    }

    /** A session whose outgoing frames go nowhere: only what passes through [WebSocketLifetime.watch] matters here. */
    private class NullSession(
        override val coroutineContext: CoroutineContext,
        override val outgoing: Channel<Frame>,
    ) : WebSocketSession {
        override var masking = false
        override var maxFrameSize = Long.MAX_VALUE
        override val incoming = Channel<Frame>()
        override val extensions = emptyList<io.ktor.websocket.WebSocketExtension<*>>()

        override suspend fun flush() {}

        @Deprecated("Use cancel() instead.", level = DeprecationLevel.ERROR)
        override fun terminate() {}
    }

    /** Records [KuicksilverEventListener.webSocketFailed]. */
    private class Failures : KuicksilverEventListener() {
        val failed = CompletableDeferred<Throwable>()

        override fun webSocketFailed(
            request: io.ktor.client.request.HttpRequestData,
            cause: Throwable,
        ) {
            failed.complete(cause)
        }
    }

    private class Setup(
        closeWait: Long = 60_000,
        val listener: Failures = Failures(),
        /** Whether the session was made ([WebSocketLifetime.watch]): false for a handshake still under way. */
        watched: Boolean = true,
        /** The call's job; a test may put a completion handler on it ahead of the lifetime's. */
        val call: CompletableJob = Job(),
        /** The call's dispatcher, when the test steers it ([SteeredDispatcher]); else none (Dispatchers.Default). */
        dispatcher: CoroutineDispatcher? = null,
        /** The session's own outgoing channel: unlimited as Ktor's default, or bounded as `channels { outgoing = bounded(n) }`. */
        outgoing: Channel<Frame> = Channel(Channel.UNLIMITED),
        /** The engine's sessions, when the test needs their hooks. */
        sessions: WebSocketSessions? = null,
    ) {
        /** The engine's in-flight job of the call: it waits for the session's end. */
        val inFlight = Job()
        val data =
            io.ktor.client.request.HttpRequestBuilder().build().also {
                it.attributes.put(
                    WebSocketCallTrackKey,
                    WebSocketCallTrack(inFlight, EngineEvents(listener, io.kuicksilver.quic.KuicksilverLogger.None), sessions),
                )
            }
        val lifetime = WebSocketLifetime(data, if (dispatcher == null) call else call + dispatcher, closeWait)
        val ended = CompletableDeferred<Throwable?>()

        // the session's writer: runs until released (or cancelled)
        val release = CompletableDeferred<Unit>()
        val writer = kotlinx.coroutines.CoroutineScope(lifetime.context).launch { release.await() }
        val raw = NullSession(lifetime.context, outgoing)
        val session = if (watched) lifetime.watch(raw) else raw

        /** The Close frames that reached the session's own outgoing channel, as codes. */
        fun closesSent(): List<Short?> =
            generateSequence { raw.outgoing.tryReceive().getOrNull() }
                .filterIsInstance<Frame.Close>()
                .map { it.readReason()?.code }
                .toList()

        init {
            lifetime.invokeOnEnd { ended.complete(it) }
        }
    }

    @Test fun aCallEndingInOrderWaitsForTheSession(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = Setup()
                s.call.complete()
                assertFalse(s.call.isCompleted, "the call waits for the session's coroutines")
                s.release.complete(Unit)
                s.call.join()
                assertFalse(s.call.isCancelled)
                assertNull(s.ended.await())
            }
        }

    /**
     * A call cancelled before the session queued its own Close: the established session still closes with one Close
     * frame, 1001 Going Away (RFC 6455 sections 7.1.7 and 7.3), and its coroutines go on within the close wait to write it
     * and read the server's; the session ends in order. Before, it was cancelled at once, without a Close.
     */
    @Test fun negative_aCallCancelledBeforeTheOwnCloseClosesTheSessionWith1001(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = Setup()
                s.call.cancel(CancellationException("the application gave up"))
                s.call.join()
                assertGoingAwayOnce(s)
                assertTrue(s.writer.isActive, "the writer goes on to write it")
                s.release.complete(Unit)
                s.writer.join()
                assertNull(s.ended.await(), "the session ended in order")
            }
        }

    /**
     * The call's job is completed before its completion handlers run: kotlinx.coroutines stores the final state, then runs
     * the handlers on the thread that completed the job, and a `join()` that finds the final state returns at once. The
     * lifetime's Close for the ended call comes from such a handler, so it may follow the end of `join()`: here the thread
     * that completes the call is held in a handler ahead of the lifetime's. The Close comes once it runs, and only one.
     *
     * The call completes on the thread that ends its last child (the lifetime's, under the call's dispatcher). That child
     * resumes from its cancellation on that dispatcher, so it may end before the cancelling `cancel()` waits for it, and
     * the call then completes inside `cancel()`, on the test's thread (CI run 11, linux arm64: the held handler blocked the
     * test there, the lifetime's ran before the check). The child's run is held here until `cancel()` returned.
     */
    @Test fun negative_theCloseForACancelledCallMayFollowTheCallsJoin(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val call = Job()
                val entered = CompletableDeferred<Unit>()
                val held = CompletableDeferred<Unit>()
                // ahead of the lifetime's handler (registered by Setup), on the thread that completes the call; bounded, and
                // released in the finally below, so a failing test does not keep a Dispatchers.Default thread
                call.invokeOnCompletion {
                    entered.complete(Unit)
                    runBlocking { kotlinx.coroutines.withTimeoutOrNull(30.seconds) { held.await() } }
                }
                val steer = SteeredDispatcher()
                val s = Setup(call = call, dispatcher = steer)
                try {
                    steer.hold()
                    s.call.cancel(CancellationException("the application gave up"))
                    assertFalse(s.call.isCompleted, "the call waits for the lifetime's child, which has not run yet")
                    steer.release() // the child ends on Dispatchers.Default and completes the call there
                    entered.await()
                    assertTrue(s.call.isCompleted)
                    s.call.join() // returns at once
                    assertFalse(s.lifetime.ownCloseQueued, "the call is completed, the lifetime's handler has not run yet")
                } finally {
                    steer.release() // a no-op once released above; on a failure it does not leave the child suspended
                    held.complete(Unit)
                }
                assertGoingAwayOnce(s)
                s.release.complete(Unit)
                s.writer.join()
                assertNull(s.ended.await(), "the session ended in order")
            }
        }

    /**
     * The lifetime's child of the call ends before the call waits for it (forced here: its cancellation runs at once on
     * the cancelling thread), so the call completes inside `cancel()` and its handlers run there: the session still gets
     * its Close, 1001 Going Away (RFC 6455 sections 7.1.7 and 7.4.1), queued before `cancel()` returned. That a second
     * Close is never queued is the claim's compare-and-set, which [negative_anApplicationsCloseFromAFinallyKeepsItsCode]
     * exercises.
     */
    @Test fun negative_aCallCompletedOnTheCancellingThreadStillClosesTheSession(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val steer = SteeredDispatcher()
                val s = Setup(dispatcher = steer)
                steer.inline()
                s.call.cancel(CancellationException("the application gave up"))
                steer.release()
                assertTrue(s.call.isCompleted, "completed inside cancel(): its child had ended")
                assertTrue(s.lifetime.ownCloseQueued, "its handlers ran on this thread, before cancel() returned")
                assertGoingAwayOnce(s)
                assertTrue(s.writer.isActive, "the writer goes on to write it")
                s.release.complete(Unit)
                s.writer.join()
                assertNull(s.ended.await(), "the session ended in order")
            }
        }

    /**
     * The session's one Close for its ended call, 1001 Going Away, awaited in its outgoing channel: it is queued by the
     * call's completion handler, which may run after the call's `join()` returned.
     */
    private suspend fun assertGoingAwayOnce(s: Setup) {
        val first = s.raw.outgoing.receive()
        assertTrue(s.lifetime.ownCloseQueued, "the session's Close")
        val codes = listOf(assertIs<Frame.Close>(first).readReason()?.code) + s.closesSent()
        assertEquals(listOf<Short?>(1001), codes, "one Close, Going Away")
    }

    /** A session whose bounded outgoing channel (one frame) is full, the state of a sender under backpressure. */
    private fun fullSetup(closeWait: Long = 60_000) =
        Setup(closeWait, outgoing = Channel<Frame>(1).also { it.trySend(Frame.Text("queued before")).getOrThrow() })

    /** The queued frame, then the session's one Close with [code], and nothing after it. */
    private suspend fun assertCloseBehindTheQueuedFrame(
        s: Setup,
        code: Short,
    ) {
        assertIs<Frame.Text>(s.raw.outgoing.receive())
        assertEquals(code, assertIs<Frame.Close>(s.raw.outgoing.receive()).readReason()?.code)
        assertEquals(emptyList(), s.closesSent(), "one Close")
        assertTrue(s.writer.isActive, "the session goes on to write it")
        s.release.complete(Unit)
        s.writer.join()
    }

    /**
     * A call that ends while the outgoing channel is full: the session's Close (RFC 6455 section 7.1.7) is queued as soon as
     * the channel has room, within the close wait; a full channel is no closed one.
     */
    @Test fun negative_aCallCancelledWhileTheOutgoingChannelIsFullStillClosesTheSession(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = fullSetup()
                s.call.cancel(CancellationException("the application gave up"))
                s.call.join()
                assertCloseBehindTheQueuedFrame(s, 1001)
                assertNull(s.ended.await(), "the session ended in order")
            }
        }

    /**
     * The same with Ktor's own session (`channels { outgoing = bounded(1) }`) and an output the server does not read yet:
     * once it reads, every frame queued before arrives, and the Close 1001 behind them.
     */
    @OptIn(io.ktor.utils.io.InternalAPI::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    @Test
    fun negative_aCallCancelledUnderBackpressureEndsWithAClose() =
        kotlinx.coroutines.test.runTest {
            val call = Job()
            val lifetime = WebSocketLifetime(Setup().data, coroutineContext + call, 60_000)
            val output = ByteChannel()
            val config = io.ktor.websocket.WebSocketChannelsConfig()
            config.outgoing = config.bounded(1)
            val raw =
                io.ktor.websocket
                    .RawWebSocket(ByteChannel(), output, coroutineContext = lifetime.context, channelsConfig = config)
            val session = lifetime.watch(raw)
            session.send(Frame.Binary(true, ByteArray(1 shl 20))) // more than the output takes: the writer waits in it
            var queued = 0
            // full, and the writer (which takes some frames ahead) does nothing more until the server reads
            while (true) {
                testScheduler.runCurrent()
                if (session.outgoing.trySend(Frame.Text("queued")).isSuccess) queued++ else break
            }
            call.cancel(CancellationException("the application gave up"))
            assertEquals(1 shl 20, output.readFrame(Long.MAX_VALUE, 0).data.size)
            repeat(queued) { assertIs<Frame.Text>(output.readFrame(Long.MAX_VALUE, 0)) }
            assertEquals(1001.toShort(), assertIs<Frame.Close>(output.readFrame(Long.MAX_VALUE, 0)).readReason()?.code)
            raw.coroutineContext[Job]?.cancel()
        }

    /** The application's trySend of a Close takes it although the channel is full; a second Close is not sent. */
    @Test fun negative_aCloseTriedOnAFullChannelGoesOut(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = fullSetup()
                val tried = s.session.outgoing.trySend(Frame.Close(io.ktor.websocket.CloseReason(4000, "bye")))
                assertTrue(tried.isSuccess)
                s.session.outgoing.send(Frame.Close(io.ktor.websocket.CloseReason(4001, "again")))
                assertCloseBehindTheQueuedFrame(s, 4000)
                s.call.complete()
            }
        }

    /** A `send` of a Close cancelled while it waits for room, and the application closing again: one Close, the first. */
    @Test fun negative_aCloseWhoseSendWasCancelledGoesOut(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = fullSetup()
                val sender =
                    launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
                        s.session.outgoing.send(Frame.Close(io.ktor.websocket.CloseReason(4000, "bye")))
                    }
                assertTrue(sender.isActive, "the send waits for room")
                sender.cancel()
                sender.join()
                s.session.send(Frame.Close(io.ktor.websocket.CloseReason(4001, "again")))
                assertCloseBehindTheQueuedFrame(s, 4000)
                s.call.complete()
            }
        }

    /** A `send` of a Close on a full channel returns once the channel took it, as any other frame's does. */
    @Test fun aCloseSentOnAFullChannelWaitsForRoom(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = fullSetup()
                val sender =
                    launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
                        s.session.outgoing.send(Frame.Close(io.ktor.websocket.CloseReason(4000, "bye")))
                    }
                assertTrue(sender.isActive, "the send waits for room")
                assertIs<Frame.Text>(s.raw.outgoing.receive())
                sender.join()
                assertFalse(sender.isCancelled)
                assertEquals(listOf<Short?>(4000), s.closesSent())
                s.release.complete(Unit)
                s.call.complete()
            }
        }

    /** A channel that never has room: the close wait still ends the session, and the Close waiting for room with it. */
    @Test fun negative_aCloseThatNeverGetsRoomEndsWithTheCloseWait(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = fullSetup(closeWait = 50)
                s.call.cancel(CancellationException("the application gave up"))
                assertIs<CancellationException>(s.ended.await())
                assertTrue(s.lifetime.cutByCloseWait)
                assertIs<Frame.Text>(s.raw.outgoing.receive())
                assertEquals(emptyList(), s.closesSent(), "nothing is queued after the cut")
            }
        }

    /** A closed channel takes no Close: the application's attempt says so, and an ended call's session ends at once. */
    @Test fun negative_aClosedChannelTakesNoClose(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = Setup()
                s.raw.outgoing.close()
                assertTrue(
                    s.session.outgoing
                        .trySend(Frame.Close(io.ktor.websocket.CloseReason(4000, "")))
                        .isClosed,
                )
                s.release.complete(Unit)
                s.call.complete()

                val t = Setup()
                t.raw.outgoing.close()
                assertFailsWith<kotlinx.coroutines.channels.ClosedSendChannelException> {
                    t.session.outgoing.send(Frame.Close(io.ktor.websocket.CloseReason(4000, "")))
                }
                t.release.complete(Unit)
                t.call.complete()

                val u = Setup()
                u.raw.outgoing.close()
                u.call.cancel(CancellationException("the application gave up"))
                assertIs<CancellationException>(u.ended.await())
                assertFalse(u.lifetime.cutByCloseWait, "at once, not at the close wait")
            }
        }

    /** The channel closes while the ended call's Close waits for room: the session ends then. */
    @Test fun negative_aChannelClosedUnderAWaitingCloseEndsTheSession(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = fullSetup()
                s.call.cancel(CancellationException("the application gave up"))
                s.call.join()
                assertTrue(s.writer.isActive)
                s.raw.outgoing.cancel()
                assertIs<CancellationException>(s.ended.await())
                assertFalse(s.lifetime.cutByCloseWait)
            }
        }

    /** A handshake still under way ([WebSocketLifetime.watch] not called): there is no session to close, it is cancelled. */
    @Test fun aCallCancelledBeforeTheSessionWasMadeCancelsItAtOnce(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = Setup(watched = false)
                s.call.cancel(CancellationException("the application gave up"))
                s.writer.join()
                assertTrue(s.writer.isCancelled, "the session's coroutines are cancelled with the call")
                assertIs<CancellationException>(s.ended.await())
                assertEquals(emptyList(), s.closesSent())
            }
        }

    /**
     * Ktor's session answers its call's cancellation by closing its outgoing channel, and its processor then sends a Close
     * 1000 without a reason: whichever comes first, it or the lifetime's own, exactly one Close goes out, and it is 1001
     * Going Away. Before, that Close went out as 1000 when it came first (about once in 400 runs on a loaded host).
     */
    @Test fun negative_aCloseKtorSendsBecauseTheCallIsCancelledGoesOutOnceAs1001(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = Setup()
                // as Ktor's outgoing processor does: a coroutine of the call that sends a Close once the call is cancelled
                val processor =
                    kotlinx.coroutines.CoroutineScope(s.call).launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
                        try {
                            kotlinx.coroutines.awaitCancellation()
                        } finally {
                            kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) {
                                s.session.outgoing.send(Frame.Close(io.ktor.websocket.CloseReason(1000, "")))
                            }
                        }
                    }
                s.call.cancel(CancellationException("the application gave up"))
                processor.join()
                s.call.join()
                assertEquals(listOf<Short?>(1001), s.closesSent(), "one Close, Going Away")
                assertFalse(s.lifetime.cutByCloseWait)
            }
        }

    /** The application's own Close from a `finally` of a cancelled call keeps its code; nothing is sent after it. */
    @Test fun negative_anApplicationsCloseFromAFinallyKeepsItsCode(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = Setup()
                val app =
                    kotlinx.coroutines.CoroutineScope(s.call).launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) {
                        try {
                            kotlinx.coroutines.awaitCancellation()
                        } finally {
                            kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) {
                                s.session.outgoing.send(Frame.Close(io.ktor.websocket.CloseReason(4000, "bye")))
                                s.session.outgoing.send(Frame.Close(io.ktor.websocket.CloseReason(1000, ""))) // a second
                            }
                        }
                    }
                s.call.cancel(CancellationException("the application gave up"))
                app.join()
                s.call.join()
                assertEquals(listOf<Short?>(4000), s.closesSent(), "the application's Close, once")
            }
        }

    @Test fun aCallCancelledAfterTheOwnCloseLetsTheSessionFinish(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = Setup()
                s.session.outgoing.send(Frame.Close())
                assertTrue(s.lifetime.ownCloseQueued)
                s.call.cancel(CancellationException("Ktor's webSocketSession() after the Close"))
                s.call.join()
                assertTrue(s.writer.isActive, "the writer outlives the call")
                s.release.complete(Unit)
                s.writer.join()
                assertFalse(s.writer.isCancelled)
                assertNull(s.ended.await(), "the session ended in order")
            }
        }

    /** The Close sent through the session's `send` (Ktor's `close()`) and `trySend` count too. */
    @Test fun everySendPathOfTheOwnCloseCounts(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val viaSend = Setup()
                viaSend.session.send(Frame.Close())
                assertTrue(viaSend.lifetime.ownCloseQueued)
                val viaTrySend = Setup()
                assertTrue(
                    viaTrySend.session.outgoing
                        .trySend(Frame.Close())
                        .isSuccess,
                )
                assertTrue(viaTrySend.lifetime.ownCloseQueued)
                val notAClose = Setup()
                notAClose.session.outgoing.send(Frame.Text("x"))
                assertFalse(notAClose.lifetime.ownCloseQueued, "a data frame is no Close")
                for (s in listOf(viaSend, viaTrySend, notAClose)) {
                    s.release.complete(Unit)
                    s.call.complete()
                    s.call.join()
                }
            }
        }

    @Test fun negative_aSessionThatDoesNotFinishWithinTheCloseWaitIsCancelled(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = Setup(closeWait = 100)
                s.session.outgoing.send(Frame.Close())
                s.call.cancel(CancellationException("after the Close"))
                // the writer never finishes on its own
                s.writer.join()
                assertTrue(s.writer.isCancelled, "cancelled once the close wait is over")
                assertIs<CancellationException>(s.ended.await())
                assertTrue(s.lifetime.cutByCloseWait, "cut by the close wait: what it queued must not leave")
            }
        }

    @Test fun negative_aSessionCancelledOnItsOwnEndsWithItsCause(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = Setup()
                val failure = IllegalStateException("the writer failed")
                kotlinx.coroutines
                    .CoroutineScope(s.lifetime.context)
                    .launch { throw failure }
                    .join()
                s.call.complete()
                s.call.join()
                assertTrue(s.writer.isCancelled, "a failing child cancels the session")
                assertEquals(failure, withTimeout(10.seconds) { s.listener.failed.await() }, "reported to the listener")
                val cause = s.ended.await()
                assertEquals(failure, cause?.let { generateSequence(it) { c -> c.cause }.firstOrNull { c -> c is IllegalStateException } })
            }
        }

    @Test fun anEndHandlerAddedAfterTheEndRunsAtOnce(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = Setup()
                s.release.complete(Unit)
                s.call.complete()
                s.call.join()
                val late = CompletableDeferred<Throwable?>()
                s.lifetime.invokeOnEnd { late.complete(it) }
                assertNull(late.await())
            }
        }

    /**
     * The engine's in-flight job of the call (its cleanup after `client.close()` waits for it) completes only after the
     * session's end handlers ran, also when the call ended long before: the pools are not closed under a session that is
     * still writing its Close.
     */
    @Test fun theEngineWaitsForTheSessionsEndNotTheCalls(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = Setup()
                val handlerRan = CompletableDeferred<Unit>()
                val releaseHandler = CompletableDeferred<Unit>()
                s.lifetime.invokeOnEnd {
                    handlerRan.complete(Unit)
                    releaseHandler.await() // a transport's bounded wait (HTTP/2: the server's END_STREAM)
                }
                s.session.outgoing.send(Frame.Close())
                s.call.cancel(CancellationException("Ktor's webSocketSession() after the Close"))
                s.inFlight.complete()
                s.call.join()
                assertFalse(s.inFlight.isCompleted, "in flight while the session writes its Close")
                s.release.complete(Unit)
                handlerRan.await()
                assertFalse(s.inFlight.isCompleted, "in flight while an end handler runs")
                releaseHandler.complete(Unit)
                s.inFlight.join()
            }
        }

    /**
     * A lifetime given up before its session was made (a refused answer, a request that goes again): a call that then ends
     * in order is not held by it, its handlers run with the cause, and the request no longer names it.
     */
    @Test fun negative_anAbandonedLifetimeHoldsNothing(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val call = Job()
                val inFlight = Job()
                val data =
                    io.ktor.client.request
                        .HttpRequestBuilder()
                        .build()
                data.attributes.put(
                    WebSocketCallTrackKey,
                    WebSocketCallTrack(inFlight, EngineEvents(null, io.kuicksilver.quic.KuicksilverLogger.None)),
                )
                val lifetime = WebSocketLifetime(data, call, 60_000)
                val ended = CompletableDeferred<Throwable?>()
                lifetime.invokeOnEnd { ended.complete(it) }
                assertTrue(data.attributes.getOrNull(WebSocketLifetimeKey) === lifetime)
                val refused = IllegalStateException("handshake refused")
                lifetime.abandon(refused)
                assertNull(data.attributes.getOrNull(WebSocketLifetimeKey))
                call.complete() // the retry's call ends in order
                call.join()
                assertFalse(call.isCancelled)
                assertTrue(ended.await() != null, "the end handlers see the abandon")
                inFlight.complete()
                inFlight.join()
            }
        }

    /** One deadline, counted from the session's own Close: what is left of it shrinks, never restarts. */
    @Test fun theCloseWaitCountsFromTheOwnClose(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = Setup(closeWait = 60_000)
                assertEquals(60_000, s.lifetime.remainingCloseWaitMillis(), "the whole wait before the own Close")
                s.session.outgoing.send(Frame.Close())
                val first = s.lifetime.remainingCloseWaitMillis()
                assertTrue(first in 1..60_000, "$first")
                // the subject is the clock: some of the wait goes by, so that a restarted one is seen to be longer
                while (s.lifetime.remainingCloseWaitMillis() > first - 100) kotlinx.coroutines.yield()
                val later = s.lifetime.remainingCloseWaitMillis()
                s.session.outgoing.send(Frame.Close()) // a second Close does not restart it
                assertTrue(s.lifetime.remainingCloseWaitMillis() <= later, "a second Close restarted the wait")
                s.release.complete(Unit)
                s.call.complete()
                s.call.join()
            }
        }

    /** A handler that fails, a cancellation included, does not keep the later ones (the HTTP/3 pool's release) from running. */
    @Test fun negative_aFailingEndHandlerDoesNotStopTheNextOnes(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = Setup()
                val last = CompletableDeferred<Unit>()
                s.lifetime.invokeOnEnd { throw CancellationException("a handler's own cancellation") }
                s.lifetime.invokeOnEnd { throw IllegalStateException("a handler's failure") }
                s.lifetime.invokeOnEnd { last.complete(Unit) }
                s.release.complete(Unit)
                s.call.complete()
                s.inFlight.complete()
                last.await()
                s.inFlight.join()
            }
        }

    /**
     * The end handlers run within one close wait (200 ms here): one that never returns is cancelled there, the ones after
     * it still run, and the engine's in-flight job completes, so `client.close()` is not held for good.
     */
    @Test fun negative_anEndHandlerThatNeverReturnsIsBounded(): Unit =
        runBlocking {
            withTimeout(10.seconds) {
                val s = Setup(closeWait = 200)
                val cancelled = CompletableDeferred<Unit>()
                val after = CompletableDeferred<Unit>()
                s.lifetime.invokeOnEnd {
                    try {
                        kotlinx.coroutines.awaitCancellation()
                    } finally {
                        cancelled.complete(Unit)
                    }
                }
                s.lifetime.invokeOnEnd { after.complete(Unit) }
                s.release.complete(Unit)
                s.call.complete()
                s.inFlight.complete()
                s.inFlight.join()
                cancelled.await()
                after.await()
            }
        }

    /**
     * A held end that ends while the writer's delivery wait is still on (the Pongs' close wait passed first, or the server's
     * Close came) waits for that same delivery: it skipped it, the engine took a Close still queued in front of a kernel
     * that took nothing as written and did not cut the session at its close wait (gate, ClientWebSocketCloseOrderTest over
     * TLS on an emulator). Without the fix the end returns at once, before the delivery.
     */
    @Test fun negative_aHeldEndRacingTheWritersDeliveryWaitsForIt(): Unit =
        runBlocking {
            val entered = CompletableDeferred<Unit>()
            val release = CompletableDeferred<Unit>()
            val waits = AtomicInt(0)
            val held =
                HeldTransportEnd(
                    io.ktor.utils.io
                        .ByteChannel(),
                    null,
                ) { _ ->
                    waits.addAndFetch(1)
                    entered.complete(Unit)
                    release.await()
                }
            val writer = launch { held.writerDoneHeld() }
            entered.await()
            // undispatched: without the fix the end runs to its end right here, it has nothing else to wait for
            val end = launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) { held.flushAndClose() }
            assertTrue(end.isActive, "the held end did not wait for the writer's delivery")
            assertFalse(held.endRequested, "the end was requested before the delivery")
            release.complete(Unit)
            withTimeout(10.seconds) {
                writer.join()
                end.join()
            }
            assertTrue(held.endRequested)
            assertEquals(1, waits.load(), "the delivery is waited for once")
        }

    /**
     * The writer's delivery wait cancelled (the session cut at its close wait while the server's Close had come and the
     * held end waited behind it): the held end ends at once and not in order. It waited for the delivery again, which over
     * HTTP/1.1 ends only once the kernel took the bytes, and so kept the cut transport for up to one more close wait.
     */
    @Test fun negative_aHeldEndAfterTheWritersCancelledDeliveryDoesNotWaitAgain(): Unit =
        runBlocking {
            val entered = CompletableDeferred<Unit>()
            val waits = AtomicInt(0)
            val held =
                HeldTransportEnd(
                    io.ktor.utils.io
                        .ByteChannel(),
                    null,
                ) { _ ->
                    waits.addAndFetch(1)
                    entered.complete(Unit)
                    kotlinx.coroutines.awaitCancellation()
                }
            val writer = launch { held.writerDoneHeld() }
            entered.await()
            val end = launch(start = kotlinx.coroutines.CoroutineStart.UNDISPATCHED) { held.flushAndClose() }
            writer.cancel()
            withTimeout(10.seconds) {
                writer.join()
                end.join()
            }
            assertFalse(held.endRequested, "a Close that never left was taken as ended in order")
            assertEquals(1, waits.load(), "the held end waited for the delivery again")
        }

    /**
     * The engine ends the transport after a session that left no held end while a Pong waits for room (its writer gone
     * without an end): the Pong's write is over when [WebSocketLifetime.awaitHeldOutputEnd] returned, so nothing writes to
     * the output beside the engine's own end.
     */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    @Test
    fun negative_noPongIsWrittenBesideTheEnginesEnd() =
        kotlinx.coroutines.test.runTest {
            val server = ByteChannel()
            val output = TakesNothing(ByteChannel())
            val pongs = WebSocketPongs()
            val job = Job()
            guardWebSocketInput(server, 0, false, peerMasks = false, context = coroutineContext + job, pongs = pongs)
            val guard = guardWebSocketOutput(output, masking = false, pongs = pongs)
            server.writeFully(byteArrayOf(0x89.toByte(), 1, 1)) // a Ping
            server.flush()
            testScheduler.runCurrent()
            assertTrue(output.waiting, "the Pong waits for room")
            val s = Setup()
            s.lifetime.awaitHeldOutputEnd(guard, discardsUnread = false)
            assertFalse(output.waiting, "the Pong's write is over")
            s.release.complete(Unit)
            s.call.complete()
            job.cancel()
            server.flushAndClose()
        }

    /**
     * The same after a held end that was given up elsewhere (its wait for the Pong's lock ran out, [WebSocketPongs]) while
     * the engine's own bounded wait for it was being cut: no end is held any more then, and the Pong's write is over all the
     * same when the wait returned. In virtual time the hold is over 700 ms after the engine's first bound (1 s, less what
     * the test itself took) or after its own close wait, whichever comes first, so within the second bound (1 s) always.
     */
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    @Test
    fun negative_noPongIsWrittenAfterAHoldThatEndedAsItsWaitWasCut() =
        kotlinx.coroutines.test.runTest {
            val server = ByteChannel()
            val output = TakesNothing(ByteChannel(), closed = false)
            val pongs = WebSocketPongs(closeWait = 700.milliseconds)
            val job = Job()
            guardWebSocketInput(server, 0, false, peerMasks = false, context = coroutineContext + job, pongs = pongs)
            val guard = guardWebSocketOutput(output, masking = false, pongs = pongs)
            guard.writeFully(byteArrayOf(0x88.toByte(), 2, 0x03, 0xe8.toByte())) // the session's Close
            guard.flushAndClose()
            assertTrue(guard.holdsWebSocketOutputEnd, "the end is held for Pongs")
            output.closed = true
            server.writeFully(byteArrayOf(0x89.toByte(), 1, 1)) // a Ping
            server.flush()
            testScheduler.runCurrent()
            assertTrue(output.waiting, "the Pong waits for room")
            val sessions = WebSocketSessions()
            var heldWhenCut: Boolean? = null
            sessions.heldEndForTest = {
                try {
                    awaitCancellation()
                } finally {
                    heldWhenCut = guard.holdsWebSocketOutputEnd
                }
            }
            val s = Setup(sessions = sessions)
            s.lifetime.hurry()
            s.lifetime.awaitHeldOutputEnd(guard, discardsUnread = false)
            assertEquals(false, heldWhenCut, "the hold was over before its wait was cut")
            assertFalse(output.waiting, "the Pong's write is over")
            s.release.complete(Unit)
            s.call.complete()
            job.cancel()
            server.flushAndClose()
        }

    /**
     * The close waits and the marks they count from are one clock, a test's here. Two of the 60 s of T1 have passed when the
     * engine closes: what its transport then waits for the server, over one whose end discards unread data, is the other 58 s.
     */
    @Test fun whatIsLeftOfTheCloseWaitCountsOnTheClockItsTimerRunsOn() =
        steppedTest {
            val s = Setup(dispatcher = seams.dispatcher, sessions = WebSocketSessions(seams))
            s.lifetime.invokeOnEnd {
                s.lifetime.serverWithin(
                    100.seconds,
                    afterOwnEnd = true,
                    discardsUnread = true,
                ) { awaitCancellation() }
            }
            s.session.outgoing.send(Frame.Close())
            clock.awaitTimer(60.seconds) // T1
            clock.advance(2.seconds)
            assertEquals(58_000, s.lifetime.remainingCloseWaitMillis())
            s.lifetime.hurry()
            s.lifetime.writerEnded()
            s.call.complete()
            s.ended.await()
            assertFalse(s.lifetime.cutByCloseWait, "the engine's close ended the session, not T1")
            clock.awaitTimer(58.seconds)
            clock.advance(8.seconds)
            assertEquals(52_000, s.lifetime.remainingTransportWaitMillis(), "T2 counts from the session's end")
            val hold = s.inFlight.children.single()
            assertTrue(hold.isActive, "the transport still waits for the server")
            clock.advance(50.seconds)
            hold.join()
        }

    /**
     * An output whose flush waits for good while [closed]: what was written stays written, and a Pong's flush keeps the
     * guard's lock.
     */
    private class TakesNothing(
        private val wire: ByteChannel,
        var closed: Boolean = true,
    ) : ByteWriteChannel by wire {
        var waiting = false

        override suspend fun flush() {
            wire.flush()
            if (!closed) return
            waiting = true
            try {
                awaitCancellation()
            } finally {
                waiting = false
            }
        }
    }
}
