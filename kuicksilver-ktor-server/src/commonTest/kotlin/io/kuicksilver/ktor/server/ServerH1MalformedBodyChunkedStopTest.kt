// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)

package io.kuicksilver.ktor.server

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.Application
import io.ktor.server.engine.connector
import io.ktor.server.engine.embeddedServer
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.ktor.server.h1.bodyReadStartForTest
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.concurrent.atomics.AtomicLong
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * Through the real server: a handler streams a chunked response (`respondBytesWriter`, a loop of writes and flushes) to a
 * client that keeps reading, and the request's body read fails as malformed while it does ([bodyReadStartForTest]). The
 * pipeline detaches the handler's output and stops the handler. The chunked encoder (ktor-http-cio's encodeChunked, a
 * reader in GlobalScope on Dispatchers.Unconfined) flushes into that output from a coroutine nobody cancels, inline with
 * the handler's flush of the encoder's channel, which looks at a cancellation only when it suspends: when a flush after the
 * detach only met its caller's own cancellation, the loop went on writing into nothing at full speed until the send-stall
 * bound (5 minutes), one CPU and the connection held per request. A flush after the detach now fails with the stop,
 * whoever calls it, and the writer ends at once.
 */
class ServerH1MalformedBodyChunkedStopTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @AfterTest fun resetHook() {
        bodyReadStartForTest = null
    }

    @Test fun negative_aChunkedWriterLoopEndsWhenTheMalformedBodyStopsItsHandler() =
        serverTest {
            val looping = CompletableDeferred<Unit>()
            val writerJob = CompletableDeferred<Job>()
            val iterations = AtomicLong(0)
            bodyReadStartForTest = {
                looping.await()
                throw IllegalStateException("the body is malformed")
            }
            val routes: Application.() -> Unit = {
                routing {
                    post("/up") {
                        call.respondBytesWriter {
                            writerJob.complete(currentCoroutineContext().job)
                            val chunk = ByteArray(1024)
                            while (true) {
                                writeFully(chunk)
                                flush()
                                iterations.addAndFetch(1)
                                looping.complete(Unit)
                            }
                        }
                    }
                }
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
                    // the client reads all it gets, as a streaming download does
                    val drain =
                        CoroutineScope(Dispatchers.IO).launch {
                            val b = ByteArray(64 * 1024)
                            runCatching { while (r.readOrFail(b) >= 0) continue }
                        }
                    w.writeStringUtf8("POST /up HTTP/1.1\r\nHost: s\r\nContent-Length: 5\r\n\r\nhello")
                    w.flush()
                    val job = assertNotNull(withTimeoutOrNull(10.seconds) { writerJob.await() }, "the writer did not start")
                    val ended = withTimeoutOrNull(10.seconds) { job.join() } != null
                    drain.cancel()
                    assertTrue(ended, "the chunked writer went on after the stop (${iterations.load()} writes)")
                } finally {
                    socket.close()
                }
            } finally {
                selector.close()
                server.stop(100, 500)
            }
        }
}
