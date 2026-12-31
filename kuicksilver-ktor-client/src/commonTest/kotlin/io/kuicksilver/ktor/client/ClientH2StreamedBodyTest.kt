// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.content.OutgoingContent
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.toByteArray
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writer
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.runtime.H2ServerConnection
import io.kuicksilver.http2.runtime.H2ServerStream
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A streamed request body (`setBody(ByteReadChannel)`) over HTTP/2 whose sending ends before the body did, in every way it
 * can: the channel ends with it, so its producer, which may wait for room in it, ends too and a scope around both
 * completes, as over HTTP/1.1 and HTTP/3. The body exists once: no attempt after this one could send it.
 */
@OptIn(
    io.kuicksilver.annotations.ExperimentalKuicksilverApi::class,
    io.kuicksilver.annotations.InternalKuicksilverApi::class,
    ExperimentalAtomicApi::class,
)
class ClientH2StreamedBodyTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * Posts 4 MiB, more than the channel and the windows hold, to a server that reads 64 KiB of them and then runs [onBody];
     * the producer and the call share a scope. [onCall] sees the call once the server read. Returns the call's result.
     */
    private suspend fun upload(
        onConnection: suspend (Int, H2ServerConnection) -> Unit = { _, _ -> },
        onBody: suspend (H2ServerStream) -> Unit,
        onCall: suspend (Deferred<*>) -> Unit = {},
        read: suspend (HttpResponse) -> Unit = {},
    ): Result<Int> {
        var result: Result<Int>? = null
        val reached = CompletableDeferred<Unit>()
        tlsH2WithSilentUdp(onConnection = onConnection, onRequest = { _, r ->
            r.body.readByteArray(64 * 1024)
            reached.complete(Unit)
            onBody(r)
        }) { port, _ ->
            testClient().use { c ->
                val ended =
                    withTimeoutOrNull(20.seconds) {
                        kotlinx.coroutines.supervisorScope {
                            val channel: ByteReadChannel =
                                writer {
                                    val chunk = ByteArray(64 * 1024)
                                    repeat(64) { channel.writeFully(chunk) }
                                }.channel
                            val call =
                                async {
                                    c
                                        .post("https://127.0.0.1:$port/") { setBody(channel) }
                                        .also { read(it) }
                                        .status.value
                                }
                            reached.await()
                            onCall(call)
                            result = runCatching { call.await() }
                        }
                    }
                assertNotNull(result, "the call never ended")
                assertNotNull(ended, "the body's producer never ended")
            }
        }
        return result!!
    }

    /** RFC 9113 section 8.1: the final response before the whole request, then RST_STREAM NO_ERROR. */
    @Test fun negative_anEarlyAnswerEndsAStreamedBody() =
        clientTest {
            val r =
                upload(onBody = {
                    it.respond(413, listOf("content-type" to "text/plain"))
                    it.sendBody(ByteReadChannel("too large".encodeToByteArray()))
                    it.reset(Http2ErrorCode.NO_ERROR)
                }, read = { assertEquals("too large", it.bodyAsText()) })
            assertEquals(413, r.getOrThrow())
        }

    /**
     * A server that answers at the request's head and then reads the content (a proxy, a two-way exchange): its response
     * head is there before the client started the body. RFC 9113 section 8.1 lets the answer come first, and the request is
     * whole only with its content and END_STREAM, so the body is sent as if the answer had come a moment later.
     */
    private fun answeredBeforeTheBody(
        status: Int,
        content: Any = ByteReadChannel("the content".encodeToByteArray()),
        expect: Boolean = false,
        interim: Int? = null,
        read: suspend (H2ServerStream) -> String,
    ): String {
        var text = ""
        clientTest {
            val answered = CompletableDeferred<Boolean>()
            tlsH2WithSilentUdp(onRequest = { _, r ->
                interim?.let { r.respond(it, emptyList()) }
                r.respond(status, listOf("content-type" to "text/plain"))
                r.sendBody(ByteReadChannel(read(r).encodeToByteArray()))
            }) { port, _ ->
                testClient().use { c ->
                    (c.engine as KuicksilverEngine).h1.h2.beforeBodyForTest = { s ->
                        s.response()
                        answered.complete(s.hasResponse)
                    }
                    text =
                        assertNotNull(
                            withTimeoutOrNull(20.seconds) {
                                c
                                    .post("https://127.0.0.1:$port/") {
                                        if (expect) header("Expect", "100-continue")
                                        setBody(content)
                                    }.bodyAsText()
                            },
                            "the server waits for a body that never came",
                        )
                    assertTrue(answered.await(), "the response head came before the body could start")
                }
            }
        }
        return text
    }

    @Test fun anAnswerBeforeTheBodyStartsLeavesTheBodyToBeSent() {
        for (status in listOf(200, 421)) { // 421 on a connection of the request's own origin is an answer as any other
            assertEquals("the content", answeredBeforeTheBody(status) { it.body.toByteArray().decodeToString() }, "$status")
        }
    }

    /**
     * RFC 9110 section 10.1.1: a 100 asks for the content. The final head right behind it, there before the client looked,
     * takes nothing of that back: the server reads on.
     */
    @Test fun aFinalAnswerBehindA100LeavesTheBodyToBeSent() {
        val echoed = answeredBeforeTheBody(200, expect = true, interim = 100) { it.body.toByteArray().decodeToString() }
        assertEquals("the content", echoed)
    }

    /**
     * RFC 9110 section 10.1.1: a final answer to `Expect: 100-continue`, no 100 before it: the content is not wanted. The
     * answer is there before the body may start, whether the wait for it ended with it or had timed out; another interim
     * response is no 100.
     */
    @Test fun negative_aFinalAnswerToAnExpectationLeavesTheBodyAlone() {
        for (interim in listOf(null, 103)) {
            val asked = AtomicBoolean(false)
            val content =
                object : OutgoingContent.ReadChannelContent() {
                    override fun readFrom(): ByteReadChannel {
                        asked.store(true)
                        return ByteReadChannel("the content".encodeToByteArray())
                    }
                }
            assertEquals("too large", answeredBeforeTheBody(413, content, expect = true, interim) { "too large" })
            assertFalse(asked.load(), "the body was started for an answer that refused it (interim $interim)")
        }
    }

    /** The stream reset, as processed and as not processed: the body was consumed, so the call fails either way. */
    @Test fun negative_aResetEndsAStreamedBody() =
        clientTest {
            assertNotNull(upload(onBody = { it.reset(Http2ErrorCode.CANCEL) }).exceptionOrNull())
            assertIs<RequestBodyConsumedException>(upload(onBody = { it.reset(Http2ErrorCode.REFUSED_STREAM) }).exceptionOrNull())
        }

    @Test fun negative_aLostConnectionEndsAStreamedBody() =
        clientTest {
            val connection = CompletableDeferred<H2ServerConnection>()
            val r =
                upload(onConnection = { _, c -> connection.complete(c) }, onBody = {
                    connection.await().abort(kotlinx.io.IOException("the server went away (the test)"))
                    awaitCancellation()
                })
            assertNotNull(r.exceptionOrNull())
        }

    @Test fun negative_aCancelledCallEndsAStreamedBody() =
        clientTest {
            val r = upload(onBody = { awaitCancellation() }, onCall = { it.cancel(CancellationException("the user left")) })
            assertIs<CancellationException>(r.exceptionOrNull())
        }

    /** The call's end with its response, read or not, while the server still took the upload. */
    @Test fun negative_aCallThatEndsWithItsAnswerEndsAStreamedBody() =
        clientTest {
            val r =
                upload(onBody = {
                    it.respond(200, emptyList())
                    it.sendBody(ByteReadChannel("enough".encodeToByteArray()))
                    awaitCancellation()
                }, read = { assertEquals("enough", it.bodyAsText()) })
            assertEquals(200, r.getOrThrow())
        }
}
