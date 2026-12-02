// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server.h1

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.discard
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeStringUtf8
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A handler that writes in a loop whose only suspension point is its flush (`writeBuffer.write` and `flush()`), on its
 * own thread, when the pipeline stops it over a malformed body. The pipeline detaches the handler's output first and then
 * cancels the handler; a detached flush that returned at once never let the handler see that cancellation, so it spun at
 * full CPU and its coroutine never ended. A detached flush is still where the handler meets its cancellation: the handler
 * ends at once. Real threads: the handler runs on Dispatchers.Default in the first test and on its own spin thread in
 * the second.
 */
@OptIn(InternalAPI::class)
class H1MalformedBodyStopTest {
    @AfterTest fun resetHook() {
        bodyReadStartForTest = null
    }

    @Test fun negative_aHandlerFlushingInALoopEndsWhenTheMalformedBodyStopsIt() =
        runBlocking {
            val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
            val toServer = ByteChannel()
            val fromServer = ByteChannel()
            val handlerJob = CompletableDeferred<Job>()
            val looping = CompletableDeferred<Unit>()
            bodyReadStartForTest = {
                looping.await()
                throw IllegalStateException("the body read failed")
            }
            try {
                scope.launch { runCatching { fromServer.discard() } }
                scope.startH1Pipeline(H1Connection(toServer, fromServer, null, null), 45.seconds, 30.seconds) { request ->
                    request.release()
                    handlerJob.complete(currentCoroutineContext().job)
                    kotlinx.coroutines.withContext(Dispatchers.Default) {
                        val chunk = ByteArray(1024)
                        while (true) {
                            output.writeBuffer.write(chunk)
                            output.flush()
                            looping.complete(Unit)
                        }
                    }
                }
                toServer.writeStringUtf8("POST /up HTTP/1.1\r\nHost: s\r\nContent-Length: 5\r\n\r\nhello")
                toServer.flush()
                val job = assertNotNull(withTimeoutOrNull(10.seconds) { handlerJob.await() }, "the handler did not start")
                val ended = withTimeoutOrNull(10.seconds) { job.join() } != null
                assertTrue(ended, "the handler went on flushing after the pipeline stopped it")
            } finally {
                scope.cancel()
            }
        }

    /**
     * The handler fails with an exception of its own that wraps the stop (a blocking stream adapter, `respondOutputStream`,
     * turns the failed flush into an IOException): it is still this request's stop, recognized by identity along the chain
     * of causes, so the response stays the pipeline's, and a handler that wrote nothing gets the 400. Taken for a failure
     * of the handler's own, the response was failed and the client got nothing.
     */
    @Test fun negative_aHandlerFailureWrappingTheStopStillGets400() =
        runBlocking {
            val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
            val toServer = ByteChannel()
            val fromServer = ByteChannel()
            val looping = CompletableDeferred<Unit>()
            val spinExecutor =
                java.util.concurrent.Executors
                    .newSingleThreadExecutor { r -> Thread(r, "h1-stop-spin").apply { isDaemon = true } }
            val spinThread = spinExecutor.asCoroutineDispatcher()
            val spinThreadOf = CompletableDeferred<Thread>()
            spinExecutor.execute { spinThreadOf.complete(Thread.currentThread()) }
            // the pipeline went past the handler's launch, which returns only once the handler suspended
            val pipelinePastHandler = CompletableDeferred<Unit>()
            val loopThread =
                java.util.concurrent.atomic
                    .AtomicReference<Thread?>(null)
            bodyReadStartForTest = {
                pipelinePastHandler.complete(Unit)
                looping.await()
                throw IllegalStateException("the body read failed")
            }
            try {
                scope.startH1Pipeline(H1Connection(toServer, fromServer, null, null), 45.seconds, 30.seconds) { request ->
                    request.release()
                    // on a thread of its own from here (the handler's dispatcher is Unconfined), and in the handler's own
                    // coroutine: its failure reaches the pipeline as thrown, not as the cancellation a withContext would
                    // report instead. Not a thread of Dispatchers.Default: the loop spins until the stop, and on a host
                    // with two of them (a CI runner) it took the one the pipeline needed while other work held the other,
                    // so the stop never came within the test's bound. The switch waits on the spin thread until the
                    // pipeline is past the handler's launch: an empty block could end there before the handler suspended,
                    // and withContext then returned at once, on the pipeline's thread, which the loop then held inside the
                    // (undispatched) launch: the pipeline never read the body, and the connection never ended
                    kotlinx.coroutines.withContext(spinThread) { pipelinePastHandler.await() }
                    loopThread.set(Thread.currentThread())
                    while (true) {
                        try {
                            output.flush() // nothing written: an adapter waiting for its stream's first bytes
                        } catch (e: Throwable) {
                            throw kotlinx.io.IOException("the stream adapter failed", e)
                        }
                        looping.complete(Unit)
                    }
                }
                toServer.writeStringUtf8("POST /up HTTP/1.1\r\nHost: s\r\nContent-Length: 5\r\n\r\nhello")
                toServer.flush()
                toServer.close()
                val got = StringBuilder()
                val ended =
                    withTimeoutOrNull(10.seconds) {
                        val b = ByteArray(4096)
                        runCatching {
                            while (true) {
                                val n = fromServer.readAvailable(b, 0, b.size)
                                if (n < 0) break
                                got.append(b.decodeToString(0, n))
                            }
                        }
                    } != null
                assertTrue(ended, "the connection did not end: '$got' (the handler looped on ${loopThread.get()?.name})")
                assertSame(spinThreadOf.await(), loopThread.get(), "the handler did not loop on its own thread")
                assertTrue(got.startsWith("HTTP/1.1 400 "), "no 400 for a handler that failed on the stop: '$got'")
            } finally {
                scope.cancel()
                spinExecutor.shutdownNow()
            }
        }
}
