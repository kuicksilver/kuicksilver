// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.Application
import io.ktor.server.engine.connector
import io.ktor.server.engine.embeddedServer
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.ktor.server.h1.bodyReadStartForTest
import io.kuicksilver.ktor.server.h1.continueInterimForTest
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * Through the real server: a request with `Expect: 100-continue` gets the engine's `100 Continue` (TcpListener writes it
 * through the handler's counted output as an interim response), the client then sends a chunked body whose read fails as
 * malformed (the pipeline's malformed outcome, forced with [bodyReadStartForTest] so that it comes at a chosen point;
 * a broken chunk gets it too, ServerH1MalformedChunkTest), and the handler wrote nothing. The 400 must follow the 100 directly (RFC 9110 section 15.2:
 * a final response after an interim one), and the connection must close after it. Were the 100 counted as the handler's
 * (its output not the counted one, or the interim counted), the response would be cut with a reset instead. Two orders:
 * the read fails once the client had the 100 and sent its chunk (the pipeline decides after the 100), or while the
 * handler is about to write the 100 ([continueInterimForTest] holds it there until the pipeline has stopped it): the 100
 * then goes out after the pipeline detached the handler's output, and the 400 follows it.
 */
class ServerH1ContinueMalformedBodyTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @AfterTest fun resetHooks() {
        bodyReadStartForTest = null
        continueInterimForTest = null
    }

    private val routes: Application.() -> Unit = {
        routing {
            post("/up") { awaitCancellation() } // reads nothing, writes nothing
        }
    }

    @Test fun negative_aMalformedBodyAfterTheEnginesContinueGets400RightAfterIt() = continueThenMalformed(failAfterTheChunk = true)

    @Test fun negative_aMalformedBodyDecidedBeforeTheEnginesContinueGets400RightAfterIt() = continueThenMalformed(failAfterTheChunk = false)

    private fun continueThenMalformed(failAfterTheChunk: Boolean) =
        serverTest {
            val chunkSent = CompletableDeferred<Unit>()
            val atTheContinue = CompletableDeferred<Unit>()
            if (!failAfterTheChunk) {
                continueInterimForTest = {
                    atTheContinue.complete(Unit)
                    // held, whatever cancels it, until the pipeline has stopped the handler: the 100 comes after the detach
                    val handler = currentCoroutineContext().job
                    withContext(NonCancellable) { while (!handler.isCancelled) yield() }
                }
            }
            bodyReadStartForTest = {
                if (failAfterTheChunk) chunkSent.await() else atTheContinue.await()
                throw IllegalStateException("the chunked body is malformed")
            }
            val server =
                embeddedServer(Kuicksilver, configure = {
                    connector {
                        host = "127.0.0.1"
                        port = 0
                    }
                }, module = routes)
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
                    val w = socket.openWriteChannel(autoFlush = true)
                    val r = socket.openReadChannel()
                    w.writeStringUtf8("POST /up HTTP/1.1\r\nHost: s\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n")
                    w.flush()
                    val got = StringBuilder()
                    val b = ByteArray(8192)
                    val interim = "HTTP/1.1 100 Continue\r\n\r\n"
                    withTimeout(10.seconds) {
                        while (got.length < interim.length) {
                            val n = r.readOrFail(b)
                            assertTrue(n >= 0, "the connection ended before the 100: '$got'")
                            got.append(b.decodeToString(0, n))
                        }
                    }
                    assertTrue(got.startsWith(interim), "something else than the 100 came first: '$got'")
                    runCatching {
                        w.writeStringUtf8("5\r\nhelloXX") // the chunk does not end with CRLF
                        w.flush()
                    }
                    chunkSent.complete(Unit)
                    val end =
                        runCatching {
                            withTimeout(10.seconds) {
                                while (true) {
                                    val n = r.readOrFail(b)
                                    if (n < 0) break
                                    got.append(b.decodeToString(0, n))
                                }
                            }
                        }.exceptionOrNull()
                    assertEquals(null, end, "the connection did not end cleanly after: '$got'")
                    val rest = got.substring(interim.length)
                    assertTrue(rest.startsWith("HTTP/1.1 400 Bad Request\r\n"), "no 400 right after the 100: '$got'")
                    val head = rest.substringBefore("\r\n\r\n")
                    assertTrue("Connection: close" in head, "the 400 does not say the connection closes: '$head'")
                    val length = Regex("Content-Length: (\\d+)").find(head)!!.groupValues[1].toInt()
                    assertEquals(head.length + 4 + length, rest.length, "something came after the 400: '$rest'")
                } finally {
                    socket.close()
                }
            } finally {
                selector.close()
                server.stop(100, 500)
            }
        }
}
