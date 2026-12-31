// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server.h1

import io.ktor.http.cio.Request
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.server.asDeadlineFires
import io.kuicksilver.testkit.steppedTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.withContext
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.seconds

/**
 * The HTTP/1.1 pipeline's deadlines on real threads: a step done as its deadline fires (the deadline lands on another thread
 * after the step returned, before the deadline's scope completed) counts as done. A head parsed then is the request, not a
 * 408; a response the writer took off its channel then is written, not dropped with the connection; a flush the socket
 * took then is progress, not a client that stopped reading.
 *
 * The race is made by a hook that returns only once the deadline cancelled its block ([asDeadlineFires]), with all of the
 * deadline left when the hook was reached.
 *
 * The hooks are global: a test's hook acts only for its own connection (the channels it made), and each test waits for its
 * pipeline to end.
 */
class H1PipelineDeadlineRaceTest {
    @AfterTest fun reset() {
        headParsedForTest = null
        responseFlushedForTest = null
    }

    private val ok = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n"

    /**
     * What the client reads of the answer to one GET over a pipeline whose head is parsed ([headRace]), or else whose first
     * flush of the response returns, as its deadline fires (the request-head deadline, the send stall); all its other
     * deadlines are longer. The handler writes [ok] and "ab", flushes, and writes "cd": in the flush race only once the race
     * is over, else the whole body could go out in the raced flush.
     */
    @OptIn(InternalAPI::class)
    private fun answer(headRace: Boolean): String {
        var got: Result<String>? = null
        steppedTest {
            val deadline = 10.seconds
            val others = 30.seconds
            got =
                asDeadlineFires(deadline) { hold ->
                    val toServer = ByteChannel()
                    val fromServer = ByteChannel()
                    val over = CompletableDeferred<Unit>()
                    val hook: suspend (Any) -> Unit = { of ->
                        if (of === toServer || of === fromServer) { // this test's pipeline
                            hold()
                            over.complete(Unit)
                        }
                    }
                    if (headRace) headParsedForTest = hook else responseFlushedForTest = hook
                    val scope = CoroutineScope(seams.dispatcher + SupervisorJob())
                    val pipeline =
                        scope.startH1Pipeline(
                            H1Connection(toServer, fromServer, null, null),
                            timeout = others,
                            headerTimeout = if (headRace) deadline else others,
                            sendTimeout = if (headRace) others else deadline,
                        ) { request: Request ->
                            request.release()
                            output.writeStringUtf8(ok + "ab")
                            output.flush()
                            if (!headRace) over.await()
                            output.writeStringUtf8("cd")
                            output.flush()
                        }
                    try {
                        toServer.writeStringUtf8("GET / HTTP/1.1\r\nHost: s\r\n\r\n")
                        toServer.flush()
                        fromServer.readByteArray(ok.length + 4).decodeToString()
                    } finally {
                        withContext(NonCancellable) { pipeline.cancelAndJoin() }
                        scope.cancel()
                    }
                }
        }
        return checkNotNull(got).getOrThrow()
    }

    @Test fun negative_aHeadParsedAsItsDeadlineFiresIsTheRequest() = assertEquals(ok + "abcd", answer(headRace = true))

    /** The first flush of the response returns as the send-stall deadline fires: the rest of the body follows. */
    @Test fun negative_aFlushDoneAsTheStallDeadlineFiresIsProgress() = assertEquals(ok + "abcd", answer(headRace = false))
}
