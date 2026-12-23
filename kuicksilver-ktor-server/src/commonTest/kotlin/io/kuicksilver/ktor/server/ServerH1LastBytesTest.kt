// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.http.HttpStatusCode
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.ApplicationCall
import io.ktor.server.engine.connector
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.network.abort
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.ktor.server.h1.inputEndedForTest
import io.kuicksilver.ktor.server.h1.lastBytesFlushedForTest
import io.kuicksilver.ktor.server.h1.pipelineResponseTakenForTest
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration.Companion.seconds

/**
 * An HTTP/1.1 client that leaves with the last bytes of a response, before the engine has ended the response's channel: the
 * handler has answered and runs to its end, however the response tells its length. Real sockets, cleartext.
 */
class ServerH1LastBytesTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @AfterTest fun hooks() {
        lastBytesFlushedForTest = null
        pipelineResponseTakenForTest = null
        inputEndedForTest = null
    }

    /** How a handler answers, and what the client reads last. */
    private class Answer(
        val last: String,
        val give: suspend ApplicationCall.() -> Unit,
    )

    private val answers =
        mapOf(
            "/text" to Answer("done") { respondText("done") },
            "/bytes" to Answer("done") { respondBytes(ByteArray(20_000) { 'x'.code.toByte() } + "done".encodeToByteArray()) },
            "/declared" to
                Answer("done") {
                    respondBytesWriter(contentLength = 4) { writeStringUtf8("done") }
                },
            "/chunked" to Answer("\r\n0\r\n\r\n") { respondBytesWriter { writeStringUtf8("done") } },
            "/channel" to Answer("\r\n0\r\n\r\n") { respond(ByteReadChannel("done")) },
            "/none" to Answer("\r\n\r\n") { respond(HttpStatusCode.NoContent) },
            "/zero" to Answer("\r\n\r\n") { respondBytesWriter(contentLength = 0) { } },
        )

    private suspend fun served(
        answer: Answer,
        block: suspend (Server, Int, worked: CompletableDeferred<Throwable?>) -> Unit,
    ) {
        val worked = CompletableDeferred<Throwable?>()
        val goOn = CompletableDeferred<Unit>()
        val server =
            kuicksilverServer(null, configure = {
                http3 { enabled = false }
                connector {
                    host = "127.0.0.1"
                    port = 0
                }
            }) {
                routing {
                    post("/") {
                        try {
                            answer.give(call)
                            goOn.await()
                            worked.complete(null)
                        } catch (e: Throwable) {
                            worked.complete(e)
                            throw e
                        }
                    }
                }
            }
        server.startSuspend(false)
        try {
            val port =
                server.engine
                    .resolvedConnectors()
                    .first()
                    .port
            block(server, port, worked)
            withTimeout(10.seconds) { server.engine.openTcpSockets.first { it == 0 } }
            goOn.complete(Unit)
            assertNull(withTimeout(10.seconds) { worked.await() }, "the handler was ended with its client")
        } finally {
            server.stop(0, 500)
        }
    }

    /**
     * Reads the response up to its [last] bytes and resets the connection. A POST: until its handler has ended the server
     * reads no further request and only watches the connection ([inputEndedForTest]).
     */
    private suspend fun readAndLeave(
        port: Int,
        last: String,
    ) {
        val selector = SelectorManager(Dispatchers.IO)
        try {
            val socket = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
            try {
                val output = socket.openWriteChannel(autoFlush = true)
                val input = socket.openReadChannel()
                output.writeStringUtf8("POST / HTTP/1.1\r\nHost: server.test\r\nContent-Length: 0\r\n\r\n")
                val response = StringBuilder()
                val b = ByteArray(8192)
                while (!response.endsWith(last)) {
                    val n = input.readOrFail(b)
                    if (n < 0) fail("the connection ended before the response did: $response")
                    response.append(b.decodeToString(0, n))
                }
            } finally {
                socket.abort()
                withContext(NonCancellable) { socket.socketContext.join() }
            }
        } finally {
            selector.close()
        }
    }

    @Test fun negative_aHandlerWhoseLastBytesAreOutHasAnswered() =
        serverTest {
            for ((name, answer) in answers) {
                val gone = CompletableDeferred<Unit>()
                val held = CompletableDeferred<Unit>()
                inputEndedForTest = { gone.complete(Unit) }
                lastBytesFlushedForTest = {
                    held.complete(Unit)
                    gone.await()
                }
                served(answer) { _, port, _ ->
                    readAndLeave(port, answer.last)
                    withTimeout(10.seconds) { gone.await() }
                }
                assertTrue(held.isCompleted, "$name: the last bytes went out unmarked")
            }
        }

    /** A writer that works on after the last byte of its declared length holds neither the socket nor its own answer. */
    @Test fun negative_aWriterThatWorksOnAfterItsLastByteHoldsNoSocket() =
        serverTest {
            val wrote = CompletableDeferred<Unit>()
            val end = CompletableDeferred<Unit>()
            val cancelled = CompletableDeferred<Unit>()
            val answer =
                Answer("done") {
                    respondBytesWriter(contentLength = 4) {
                        writeStringUtf8("done")
                        flush()
                        wrote.complete(Unit)
                        try {
                            end.await()
                        } catch (e: CancellationException) {
                            cancelled.complete(Unit)
                            throw e
                        }
                    }
                }
            served(answer) { server, port, _ ->
                readAndLeave(port, answer.last)
                wrote.await()
                withTimeout(10.seconds) { server.engine.openTcpSockets.first { it == 0 } }
                assertFalse(cancelled.isCompleted, "the writer was cancelled with its client")
                end.complete(Unit)
            }
        }

    /**
     * Content that its application failed while the client had not read on: the response is cut and carries no last chunk
     * (RFC 9112 section 8). The connection's writer is held until then, so the encoder waits for room.
     */
    @Test fun negative_contentFailedBeforeTheClientReadsOnHasNoLastChunk() =
        serverTest {
            val failed = CompletableDeferred<Unit>()
            pipelineResponseTakenForTest = { failed.await() }
            val server =
                kuicksilverServer(null, configure = {
                    http3 { enabled = false }
                    connector {
                        host = "127.0.0.1"
                        port = 0
                    }
                }) {
                    routing {
                        post("/") {
                            call.respondBytesWriter {
                                writeFully(ByteArray(3 * 1024 * 1024) { 'x'.code.toByte() })
                                flush()
                                cancel(IOException("the source broke"))
                                failed.complete(Unit)
                            }
                        }
                    }
                }
            server.startSuspend(false)
            val selector = SelectorManager(Dispatchers.IO)
            try {
                val port =
                    server.engine
                        .resolvedConnectors()
                        .first()
                        .port
                val socket = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                try {
                    val output = socket.openWriteChannel(autoFlush = true)
                    val input = socket.openReadChannel()
                    output.writeStringUtf8("POST / HTTP/1.1\r\nHost: server.test\r\nContent-Length: 0\r\n\r\n")
                    val b = ByteArray(64 * 1024)
                    var tail = ""
                    coroutineScope {
                        // the reset that ends the cut response is sent once and can be lost (TlsFailedStreamTest): a byte to
                        // the server's closed socket brings another
                        val nudge =
                            launch {
                                failed.await()
                                server.engine.openTcpSockets.first { it == 0 }
                                runCatching { output.writeStringUtf8("x") }
                            }
                        // to the connection's end, a reset or a FIN: what counts is what came before it
                        try {
                            while (!tail.endsWith("\r\n0\r\n\r\n")) {
                                val n = input.readOrFail(b)
                                if (n < 0) break
                                tail = (tail + b.decodeToString(maxOf(0, n - 8), n)).takeLast(8)
                            }
                        } catch (_: IOException) {
                        }
                        nudge.cancel()
                    }
                    assertTrue(failed.isCompleted, "the connection ended before the content failed")
                    assertFalse(tail.endsWith("\r\n0\r\n\r\n"), "the cut response has a last chunk")
                } finally {
                    socket.abort()
                    withContext(NonCancellable) { socket.socketContext.join() }
                }
            } finally {
                failed.complete(Unit)
                selector.close()
                server.stop(0, 500)
            }
        }
}
