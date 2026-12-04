// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.request.post
import io.ktor.client.request.prepareGet
import io.ktor.client.request.setBody
import io.ktor.client.request.url
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.content.OutgoingContent
import io.ktor.server.request.receiveChannel
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.io.keptCause
import io.kuicksilver.ktor.client.h1.writeBody
import io.kuicksilver.ktor.client.h1.writeHeaders
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CopyableThrowable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.job
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.readByteArray
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A body cut by a job's own cancellation (a cancelled call, a writer cancelled under its content) is never taken for a
 * complete one. Ktor-io re-creates a CopyableThrowable cause through `createCopy()` wherever it hands it on, and a
 * `JobCancellationException` answers that with null outside the coroutines debug mode (Android, a JVM without
 * assertions): a channel cancelled with it read as ended cleanly. The JVM tests run in debug mode, where the copy
 * survives: the cause's type is what tells there (a CancellationException that is not copyable, so ktor keeps it); with
 * `-Dkotlinx.coroutines.debug=off` (`-Pkuicksilver.test.jvmArgs=...`) the cut itself fails these tests on the previous
 * engine. On Kotlin/Native a JobCancellationException is not copyable, ktor-io keeps it, and these tests guard the same
 * ends there.
 */
@OptIn(ExperimentalCoroutinesApi::class, InternalCoroutinesApi::class, io.ktor.utils.io.InternalAPI::class)
class JobCancellationCauseTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** A job's own cancellation, as a cancelled call's job or a writer cancelled under its content throws it. */
    private fun jobCancellation(): CancellationException = Job().apply { cancel() }.getCancellationException()

    /** [cause] reaches a reader on every runtime: a CancellationException ktor wraps, never re-creates through createCopy(). */
    private fun assertKept(
        cause: Throwable?,
        what: String,
    ) {
        assertIs<CancellationException>(cause, "$what: the reader's cause")
        assertFalse(cause is CopyableThrowable<*>, "$what: a cause re-created through createCopy(), null outside the debug mode: $cause")
    }

    /**
     * RFC 9112 section 7.1 and section 8: a chunked request body whose writer was cancelled midway gets no last chunk.
     * The writer's own channel was cancelled with the JobCancellationException, and the encoder, reading it as ended
     * cleanly outside the debug mode, wrote `0\r\n\r\n`: the server took the cut body for the whole.
     */
    @Test fun negative_aChunkedUploadCutByAJobCancellationGetsNoLastChunk() =
        clientTest {
            val content =
                object : OutgoingContent.WriteChannelContent() {
                    override val headers = io.ktor.http.headersOf(HttpHeaders.TransferEncoding, "chunked")

                    override suspend fun writeTo(channel: ByteWriteChannel) {
                        channel.writeStringUtf8("hello")
                        channel.flush()
                        throw jobCancellation()
                    }
                }
            val request =
                io.ktor.client.request
                    .HttpRequestBuilder()
                    .apply {
                        url("https://127.0.0.1:8443/")
                        method = HttpMethod.Post
                        setBody(content)
                    }.build()
            val wire = ByteChannel()
            writeHeaders(request, wire, overProxy = false)
            val call = Job()
            assertFailsWith<CancellationException> {
                CoroutineScope(call).async { writeBody(request, wire, coroutineContext) }.await()
            }
            val sent = StringBuilder()
            val b = ByteArray(8192)
            val ended =
                runCatching {
                    withTimeout(10.seconds) {
                        while (true) {
                            val n = wire.readAvailable(b, 0, b.size)
                            if (n < 0) break
                            sent.append(b.decodeToString(0, n))
                        }
                    }
                }
            assertFalse(sent.contains("\r\n0\r\n\r\n"), "a cut body ended with the last chunk: $sent")
            assertTrue(ended.isFailure || wire.closedCause != null, "the connection's output ended cleanly after a cut body: $sent")
            assertKept(wire.closedCause, "the connection's output")
            call.cancel()
        }

    /**
     * The same cut, many times, on Dispatchers.Default: the chunked encoder, a child of the call's job, races the body's
     * kept failure (which it hands on to the connection's output) against the call's own end, which cancels it. When the
     * cancellation reached it first it ended the connection's output with the job's own JobCancellationException, which
     * ktor-io drops outside the coroutines debug mode: the output ended with no cause (seen on ART, API 24).
     */
    @Test fun negative_aChunkedUploadCutByAJobCancellationKeepsItsCauseAgainstTheEncodersCancellation() =
        kotlinx.coroutines.runBlocking {
            val odd = ArrayList<String>()
            repeat(CUT_ROUNDS) { round ->
                val content =
                    object : OutgoingContent.WriteChannelContent() {
                        override val headers = io.ktor.http.headersOf(HttpHeaders.TransferEncoding, "chunked")

                        override suspend fun writeTo(channel: ByteWriteChannel) {
                            channel.writeStringUtf8("hello")
                            channel.flush()
                            throw jobCancellation()
                        }
                    }
                val request =
                    io.ktor.client.request
                        .HttpRequestBuilder()
                        .apply {
                            url("https://127.0.0.1:8443/")
                            method = HttpMethod.Post
                            setBody(content)
                        }.build()
                val wire = ByteChannel()
                writeHeaders(request, wire, overProxy = false)
                val call = Job()
                runCatching { CoroutineScope(call + Dispatchers.Default).async { writeBody(request, wire, coroutineContext) }.await() }
                val b = ByteArray(8192)
                runCatching { withTimeout(10.seconds) { while (wire.readAvailable(b, 0, b.size) >= 0) continue } }
                val cause = wire.closedCause
                if (cause !is CancellationException || cause is CopyableThrowable<*>) odd += "round $round: the output's cause $cause"
                call.cancel()
            }
            assertEquals(emptyList<String>(), odd.take(5), "${odd.size} of $CUT_ROUNDS rounds")
        }

    private companion object {
        /** Rounds of the encoder race: the call's cancellation against the body's failure. */
        const val CUT_ROUNDS = 2000
    }

    /**
     * A streamed request body whose writer is cancelled midway is not sent as complete: over HTTP/1.1 the connection is
     * cut before a last chunk, over HTTP/3 the stream is reset (RFC 9114 section 4.1.1), so the server's handler never
     * reads it as whole. Before, ktor's `writer {}` ended the body's channel with the JobCancellationException and the
     * sender read a clean end: the FIN went out.
     */
    private suspend fun cutUpload(discovery: Http3Discovery?) {
        val received = CompletableDeferred<Result<String>>()
        val handling = CompletableDeferred<Unit>()
        val (server, port) =
            testServer {
                routing {
                    post("/upload") {
                        handling.complete(Unit) // the request reached the handler: a reset now fails its read
                        val r =
                            runCatching {
                                call
                                    .receiveChannel()
                                    .readBuffer()
                                    .readByteArray()
                                    .decodeToString()
                            }
                        received.complete(r)
                        call.respondText("done")
                    }
                }
            }
        try {
            testClient(discovery).use { c ->
                val content =
                    object : OutgoingContent.WriteChannelContent() {
                        override suspend fun writeTo(channel: ByteWriteChannel) {
                            channel.writeStringUtf8("hello")
                            channel.flush()
                            handling.await()
                            throw jobCancellation()
                        }
                    }
                withTimeoutOrNull(10.seconds) { runCatching { c.post("https://127.0.0.1:$port/upload") { setBody(content) } } }
                val r = assertNotNull(withTimeoutOrNull(10.seconds) { received.await() }, "the server's handler never ended")
                assertTrue(r.isFailure, "the server read a cut upload as complete: ${r.getOrNull()}")
            }
        } finally {
            server.stop(100, 500)
        }
    }

    @Test fun negative_anUploadCutByAJobCancellationIsNotCompleteH1() = clientTest { cutUpload(null) }

    @Test fun negative_anUploadCutByAJobCancellationIsResetH3() = h3Test { cutUpload(Http3Discovery.H3Only) }

    /**
     * A response body read in another coroutine than the call's fails when the call is cancelled, never ends as complete:
     * the engine cancelled it with the call's own cancellation (`callContext[Job].invokeOnCompletion` over HTTP/3, ktor's
     * body writer over HTTP/1.1), a JobCancellationException that ktor-io dropped outside the debug mode. With
     * [readAfterTheCallEnded] the reader reads on only once the call's job has ended (the order CI 20 met on API 24, where
     * the reader was between two reads when the body failed): ktor-io's `readAvailable` answered -1 for a body that had
     * failed before the read, and the HTTP/1.1 body passed for a complete one.
     */
    private suspend fun cancelledCall(
        discovery: Http3Discovery?,
        readAfterTheCallEnded: Boolean = false,
    ) {
        val (server, port) =
            testServer {
                routing {
                    get("/held") {
                        call.respondBytesWriter(ContentType.Application.OctetStream) {
                            writeStringUtf8("hello")
                            flush()
                            awaitCancellation()
                        }
                    }
                }
            }
        val readers = CoroutineScope(Dispatchers.Default)
        var checked = false
        try {
            testClient(discovery).use { c ->
                // execute {} may end with the call's cancellation once its block returned: the block's checks are what count
                runCatching {
                    c.prepareGet("https://127.0.0.1:$port/held").execute { r ->
                        val body: ByteReadChannel = r.rawContent
                        val started = CompletableDeferred<Unit>()
                        val callEnded = CompletableDeferred<Unit>()
                        val reader =
                            readers.async {
                                val b = ByteArray(8192)
                                var read = 0
                                while (true) {
                                    val n = body.readAvailable(b, 0, b.size)
                                    if (n < 0) break
                                    read += n
                                    if (read >= 5) {
                                        started.complete(Unit)
                                        if (readAfterTheCallEnded) callEnded.await()
                                    }
                                }
                                read
                            }
                        withTimeout(10.seconds) { started.await() }
                        val call = r.coroutineContext.job
                        // the engine's work under the call (the HTTP/1.1 body parser), for the failure's message
                        val engineJobs = call.children.toList()
                        call.cancel()
                        if (readAfterTheCallEnded) {
                            withTimeout(10.seconds) { call.join() }
                            callEnded.complete(Unit)
                        }
                        withTimeout(10.seconds) { reader.join() } // a reader that hangs fails the test here
                        assertNotNull(
                            reader.getCompletionExceptionOrNull(),
                            "the body of a cancelled call read as complete: " +
                                "${if (reader.isCancelled) "" else reader.getCompleted()} bytes; " +
                                "the body's cause ${body.closedCause}; the call's job $call; its jobs at the cancel $engineJobs",
                        )
                        assertKept(body.closedCause, "the cancelled call's body")
                        checked = true
                    }
                }.onFailure { if (it is AssertionError) throw it }
            }
            assertTrue(checked, "the cancelled call's body was never checked")
        } finally {
            readers.cancel()
            server.stop(100, 500)
        }
    }

    @Test fun negative_aCancelledCallsBodyFailsInAnotherReaderH1() = clientTest { cancelledCall(null) }

    @Test fun negative_aCancelledCallsBodyFailsInAnotherReaderH3() = h3Test { cancelledCall(Http3Discovery.H3Only) }

    @Test fun negative_aCancelledCallsBodyFailsInAReaderThatReadsOnAfterTheCallH1() =
        clientTest { cancelledCall(null, readAfterTheCallEnded = true) }

    @Test fun negative_aCancelledCallsBodyFailsInAReaderThatReadsOnAfterTheCallH3() =
        h3Test { cancelledCall(Http3Discovery.H3Only, readAfterTheCallEnded = true) }

    /** The helper itself: what reaches a ktor channel's reader of a job's cancellation, of our own types and of a timeout. */
    @Test fun keptCauseKeepsOnlyWhatKtorWouldDrop() {
        run {
            val jce = jobCancellation()
            val kept = keptCause(jce)
            assertKept(kept, "a job's cancellation")
            // copyable on the JVM and Android (wrapped), not on Kotlin/Native (kept as it is)
            assertEquals(jce, if (jce is CopyableThrowable<*>) kept?.cause else kept, "the job's cancellation is kept")
            val plain = CancellationException("plain")
            assertEquals(plain, keptCause(plain), "a plain CancellationException as it is")
            val failure = kotlinx.io.IOException("io")
            assertEquals(failure, keptCause(failure), "a failure as it is")
            assertEquals(null, keptCause(null))
            val channel = ByteChannel()
            channel.cancel(keptCause(jce))
            assertKept(channel.closedCause, "a ktor channel cancelled with the kept cause")
        }
    }
}
