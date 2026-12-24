// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.ktor.client

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield
import kotlinx.io.readByteArray
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.seconds

/**
 * The socket timeout as an inactivity timeout over a request body as its sender takes it (the HTTP/3 request path:
 * `Http3Connection.request` sends the body and returns at the response head), under virtual time.
 */
class InactivityTest {
    private class Timeout : Exception()

    /** Takes [body] 1 KiB at a time, [every] ms apart, as a flow-controlled stream would; then waits for [answerAfter]. */
    private suspend fun send(
        body: ByteReadChannel,
        every: Long,
        answerAfter: Long = 0,
    ): Int {
        val buf = ByteArray(1024)
        var total = 0
        while (true) {
            val n = body.readAvailable(buf, 0, buf.size)
            if (n < 0) break
            total += n
            delay(every)
        }
        delay(answerAfter)
        return total
    }

    /** 24 KiB taken 1 KiB per 100 ms (2.4 s) under a 1 s timeout: never 1 s without progress. */
    @Test fun bodyTakenSteadilyNeverTimesOut() =
        runTest(timeout = 20.seconds) {
            val activity = Activity()
            val body = ConsumedBody(ByteReadChannel(ByteArray(24 * 1024)), activity, step = 1024)
            val sent = activity.within(1_000, { Timeout() }) { send(body, every = 100) }
            assertEquals(24 * 1024, sent)
            assertEquals(2_400L, currentTime)
        }

    /** A response head that does not come within 1 s of the body's end times out then. */
    @Test fun negative_silenceAfterTheBodyTimesOut() =
        runTest(timeout = 20.seconds) {
            val activity = Activity()
            val body = ConsumedBody(ByteReadChannel(ByteArray(4 * 1024)), activity, step = 1024)
            assertFailsWith<Timeout> { activity.within(1_000, { Timeout() }) { send(body, every = 100, answerAfter = 5_000) } }
            assertEquals(300L + 1_000L, currentTime) // the last piece was taken at 300 ms
        }

    /** A sender that stops taking the body (flow control, a peer that does not read) times out 1 s after it stopped. */
    @Test fun negative_stalledSenderTimesOut() =
        runTest(timeout = 20.seconds) {
            val activity = Activity()
            val body = ConsumedBody(ByteReadChannel(ByteArray(24 * 1024)), activity, step = 1024)
            assertFailsWith<Timeout> {
                activity.within(1_000, { Timeout() }) {
                    val buf = ByteArray(1024)
                    repeat(3) {
                        body.readAvailable(buf, 0, buf.size)
                        delay(100)
                    }
                    awaitCancellation()
                }
            }
            assertEquals(200L + 1_000L, currentTime)
        }

    /** An application that stops writing its body times out 1 s after its last write. */
    @Test fun negative_stalledApplicationTimesOut() =
        runTest(timeout = 20.seconds) {
            val activity = Activity()
            val app = ByteChannel()
            backgroundScope.launch {
                repeat(2) {
                    app.writeFully(ByteArray(1024))
                    app.flush()
                    delay(100)
                }
                awaitCancellation()
            }
            val body = ConsumedBody(app, activity, step = 1024)
            assertFailsWith<Timeout> { activity.within(1_000, { Timeout() }) { send(body, every = 0) } }
            assertEquals(100L + 1_000L, currentTime)
        }

    /** The caller's own cancellation is not a timeout. */
    @Test fun callerCancellationIsNotATimeout() =
        runTest(timeout = 20.seconds) {
            val activity = Activity()
            val job = launch { activity.within(1_000, { Timeout() }) { awaitCancellation() } }
            delay(500)
            job.cancel()
            job.join()
            assertEquals(true, job.isCancelled)
            assertEquals(500L, currentTime)
        }

    /**
     * A block that returns at the deadline, after the timer fired but before the watchdog ran, keeps its result: the
     * expiry is not reported, and [Activity.within]'s `onExpiry` (which closes the connection) does not run.
     */
    @Test fun blockReturningAsTheTimerFiresKeepsItsResult() =
        runTest(timeout = 20.seconds) {
            val activity = Activity()
            var expiries = 0
            val result =
                activity.within(1_000, { Timeout() }, onExpiry = { expiries++ }) {
                    yield() // the watchdog arms its timer first, so it fires first at 1 s
                    delay(1_000)
                    "done"
                }
            assertEquals("done", result)
            assertEquals(0, expiries)
            assertEquals(1_000L, currentTime)
        }

    /**
     * H3 of the DX review: while the hold is up (an HTTP/3 stall in force) the timer stands still; when it falls the timer
     * starts over. A 1 s timeout survives a 5 s hold, then fires 1 s after the hold ended.
     */
    @Test fun aHoldStopsTheTimerAndItStartsOverAfter() =
        runTest(timeout = 20.seconds) {
            val activity = Activity()
            val hold = MutableStateFlow(false)
            backgroundScope.launch {
                delay(500)
                hold.value = true
                delay(5_000)
                hold.value = false
            }
            assertFailsWith<Timeout> { activity.within(1_000, { Timeout() }, hold = hold) { awaitCancellation() } }
            assertEquals(6_500L, currentTime)
        }

    /** A block that ends during a hold keeps its result, however long the hold lasted. */
    @Test fun aBlockThatEndsDuringAHoldIsNoTimeout() =
        runTest(timeout = 20.seconds) {
            val activity = Activity()
            val hold = MutableStateFlow(true)
            val result = activity.within(1_000, { Timeout() }, hold = hold) { delay(30_000).let { "done" } }
            assertEquals("done", result)
            assertEquals(30_000L, currentTime)
        }

    /** A transport whose data moves at [moves] (virtual milliseconds), without a tick. */
    private class Moves(
        private val now: () -> Long,
        private vararg val moves: Long,
    ) : TransportProgress {
        override suspend fun movedAt(): Long = moves.lastOrNull { it <= now() } ?: Long.MIN_VALUE

        override fun millisSince(at: Long): Long = now() - at
    }

    /** Data the transport moved without a tick restarts the timer from the moment it moved. */
    @Test fun negative_aBodyTheTransportStillMovesDoesNotTimeOut() =
        runTest(timeout = 20.seconds) {
            val moves = Moves({ currentTime }, 200, 900, 1_700, 2_600)
            assertFailsWith<Timeout> { Activity().within(1_000, { Timeout() }, transport = moves) { awaitCancellation() } }
            assertEquals(2_600L + 1_000L, currentTime)
        }

    /** Data that moved before the last tick, or before the wait, adds nothing to it. */
    @Test fun negative_whatTheTransportMovedBeforeTheLastTickDoesNotExtendTheTimeout() =
        runTest(timeout = 20.seconds) {
            val activity = Activity()
            val moves = Moves({ currentTime }, 0, 300)
            backgroundScope.launch {
                delay(500)
                activity.tick()
            }
            assertFailsWith<Timeout> { activity.within(1_000, { Timeout() }, transport = moves) { awaitCancellation() } }
            assertEquals(1_500L, currentTime)
        }

    /** The hold wins over the transport's progress: the timer starts over whole when it falls. */
    @Test fun aHoldOutlastsTheTransportsProgress() =
        runTest(timeout = 20.seconds) {
            val hold = MutableStateFlow(false)
            backgroundScope.launch {
                delay(1_200)
                hold.value = true
                delay(1_000)
                hold.value = false
            }
            val moves = Moves({ currentTime }, 400)
            assertFailsWith<Timeout> { Activity().within(1_000, { Timeout() }, hold = hold, transport = moves) { awaitCancellation() } }
            assertEquals(2_200L + 1_000L, currentTime)
        }

    /** A transport that says nothing new, and does [whileAsked] each time it is asked in the course of the wait. */
    private class Asked(
        private val now: () -> Long,
        private val whileAsked: suspend (times: Int) -> Unit,
    ) : TransportProgress {
        private var times = -1 // the first question comes as the wait starts

        override suspend fun movedAt(): Long {
            if (++times > 0) whileAsked(times)
            return Long.MIN_VALUE
        }

        override fun millisSince(at: Long): Long = now() - at
    }

    /** Data that moves while the transport is asked, the time being up, is progress: the timer starts over. */
    @Test fun negative_aTickWhileTheTransportIsAskedIsNoTimeout() =
        runTest(timeout = 20.seconds) {
            val activity = Activity()
            val asked =
                Asked({ currentTime }) { times ->
                    delay(50)
                    if (times <= 2) activity.tick()
                }
            assertFailsWith<Timeout> { activity.within(1_000, { Timeout() }, transport = asked) { awaitCancellation() } }
            assertEquals(3 * 1_050L, currentTime)
        }

    /** So is a hold that comes while the transport is asked: the timer stands still, and starts over once it falls. */
    @Test fun negative_aHoldWhileTheTransportIsAskedIsNoTimeout() =
        runTest(timeout = 20.seconds) {
            val hold = MutableStateFlow(false)
            val asked =
                Asked({ currentTime }) { times ->
                    delay(50)
                    if (times == 1) hold.value = true
                }
            backgroundScope.launch {
                delay(3_000)
                hold.value = false
            }
            assertFailsWith<Timeout> { Activity().within(1_000, { Timeout() }, hold = hold, transport = asked) { awaitCancellation() } }
            assertEquals(3_000L + 1_050L, currentTime)
        }

    /** A response body that keeps arriving every 900 ms under a 1 s socket timeout reads to its end (virtual time). */
    @Test fun aBodyThatKeepsMovingNeverTimesOut() =
        runTest(timeout = 20.seconds) {
            val wire = ByteChannel()
            backgroundScope.launch {
                repeat(20) {
                    wire.writeFully(ByteArray(10))
                    wire.flush()
                    delay(900)
                }
                wire.flushAndClose()
            }
            val body =
                SocketTimeoutChannel(
                    wire,
                    1_000,
                    io.ktor.client.request
                        .HttpRequestBuilder()
                        .build(),
                )
            assertEquals(200, body.readBuffer().readByteArray().size)
            assertEquals(18_000L, currentTime)
        }

    /** A body that stops times out 1 s after its last byte; with a hold up meanwhile, 1 s after the hold fell (M1). */
    @Test fun negative_aStalledBodyTimesOutAndAHoldDefersIt() =
        runTest(timeout = 20.seconds) {
            val request =
                io.ktor.client.request
                    .HttpRequestBuilder()
                    .build()
            val wire = ByteChannel()
            backgroundScope.launch {
                wire.writeFully(ByteArray(10))
                wire.flush()
                awaitCancellation()
            }
            val body = SocketTimeoutChannel(wire, 1_000, request)
            body.readAvailable(ByteArray(10), 0, 10)
            assertFailsWith<io.ktor.client.network.sockets.SocketTimeoutException> { body.readAvailable(ByteArray(10), 0, 10) }
            assertEquals(1_000L, currentTime)
            val hold = MutableStateFlow(true)
            val marker = IllegalStateException("the stall")
            val held = SocketTimeoutChannel(ByteChannel(), 1_000, request, hold = hold, cause = { marker })
            backgroundScope.launch {
                delay(4_000)
                hold.value = false
            }
            val e = assertFailsWith<io.ktor.client.network.sockets.SocketTimeoutException> { held.readAvailable(ByteArray(1), 0, 1) }
            assertEquals(marker, e.cause)
            assertEquals(1_000L + 5_000L, currentTime)
        }
}
