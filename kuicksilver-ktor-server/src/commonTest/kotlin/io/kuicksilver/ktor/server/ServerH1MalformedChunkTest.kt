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
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondText
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A chunked request body that breaks the grammar (RFC 9112 section 7.1) is a client error the pipeline answers with 400
 * and the connection's close, whether or not the handler reads the body: the server "SHOULD respond with a 400 (Bad
 * Request) response and close the connection" (section 2.2 for invalid octets, as for the other framing errors of
 * section 6.3). A body the client cut short by closing its side is no message to answer: the connection ends without
 * a 400.
 */
class ServerH1MalformedChunkTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val routes: Application.() -> Unit = {
        routing {
            post("/ignore") { awaitCancellation() } // reads nothing, writes nothing
            post("/read") { call.respondText(call.receiveText()) }
        }
    }

    @Test fun negative_aMalformedChunkGets400WhenTheHandlerIgnoresTheBody() =
        exchange("/ignore", "5\r\nhelloXX", halfClose = false) { got ->
            assertBadRequestThenClose(got)
        }

    @Test fun negative_aMalformedChunkGets400WhenTheHandlerReadsTheBody() =
        exchange("/read", "5\r\nhelloXX", halfClose = false) { got ->
            assertBadRequestThenClose(got)
        }

    @Test fun negative_aBodyTheClientCutShortGetsNo400() =
        exchange("/ignore", "5\r\nhel", halfClose = true) { got ->
            assertEquals("", got, "an answer to a request the client cut short")
        }

    private fun assertBadRequestThenClose(got: String) {
        assertTrue(got.startsWith("HTTP/1.1 400 Bad Request\r\n"), "no 400: '$got'")
        val head = got.substringBefore("\r\n\r\n")
        assertTrue("Connection: close" in head, "the 400 does not say the connection closes: '$head'")
        val length = Regex("Content-Length: (\\d+)").find(head)!!.groupValues[1].toInt()
        assertEquals(head.length + 4 + length, got.length, "something came after the 400: '$got'")
    }

    /** Sends a chunked POST to [path] with [body], half-closes when [halfClose], and gives [check] all the server sent until its close. */
    private fun exchange(
        path: String,
        body: String,
        halfClose: Boolean,
        check: (String) -> Unit,
    ) = serverTest {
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
                w.writeStringUtf8("POST $path HTTP/1.1\r\nHost: s\r\nTransfer-Encoding: chunked\r\n\r\n$body")
                w.flush()
                if (halfClose) w.flushAndClose()
                val got = StringBuilder()
                val b = ByteArray(8192)
                val end =
                    runCatching {
                        withTimeout(20.seconds) {
                            while (true) {
                                val n = r.readOrFail(b)
                                if (n < 0) break
                                got.append(b.decodeToString(0, n))
                            }
                        }
                    }.exceptionOrNull()
                assertEquals(null, end, "the connection did not end cleanly after: '$got'")
                check(got.toString())
            } finally {
                socket.close()
            }
        } finally {
            selector.close()
            server.stop(100, 500)
        }
    }
}
