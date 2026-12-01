// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server.h1

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.discard
import io.ktor.utils.io.writeStringUtf8
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A handler that writes in a loop whose only suspension point is its flush (`writeBuffer.write` and `flush()`), on its
 * own thread, when the pipeline stops it over a malformed body. The pipeline detaches the handler's output first and then
 * cancels the handler; a detached flush that returned at once never let the handler see that cancellation, so it spun at
 * full CPU and its coroutine never ended. A detached flush is still where the handler meets its cancellation: the handler
 * ends at once. Real threads (the handler on Dispatchers.Default).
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
}
