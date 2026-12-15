// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.http.HttpProtocolVersion
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.engine.connector
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.network.abort
import io.kuicksilver.ktor.network.tls
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertNotNull
import kotlin.test.fail
import kotlin.time.Duration.Companion.seconds

/**
 * A streamed HTTP/1.1 response the client cuts reports a cause in `requestEnded`: the write failure under a committed
 * response, which Ktor's call phase only logs (nothing can answer it any more), was the end of a call that otherwise
 * looked successful.
 */
class ServerH1ClientGoneTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** What the event listener heard of the first call that is not `/ok`: its cause (null for a call that succeeded). */
    private class Ended : KuicksilverServerEventListener() {
        val cause = CompletableDeferred<Throwable?>()

        override fun requestEnded(
            protocol: HttpProtocolVersion,
            call: ApplicationCall,
            cause: Throwable?,
        ) {
            if (call.request.local.uri != "/ok") this.cause.complete(cause)
        }
    }

    /** A raw HTTP/1.1 client connection, cleartext or TLS, that can read part of a response, half-close or reset. */
    private class Conn(
        private val selector: SelectorManager,
        val socket: Socket,
        val input: ByteReadChannel,
        val output: ByteWriteChannel,
    ) {
        suspend fun send(text: String) {
            output.writeStringUtf8(text)
            output.flush()
        }

        /** Reads until [text] has arrived (the bytes read so far returned), or fails once the input ends first. */
        suspend fun readUntil(text: String): String {
            val out = StringBuilder()
            val b = ByteArray(8192)
            while (text !in out) {
                val n = input.readOrFail(b)
                if (n < 0) fail("the connection ended before \"$text\": $out")
                out.append(b.decodeToString(0, n))
            }
            return out.toString()
        }

        /** Reads to the end of the input. */
        suspend fun readToEnd(): String {
            val out = StringBuilder()
            val b = ByteArray(8192)
            while (true) {
                val n = input.readOrFail(b)
                if (n < 0) return out.toString()
                out.append(b.decodeToString(0, n))
            }
        }

        /** The client's half-close: a FIN over cleartext, close_notify over TLS; it reads on. */
        suspend fun halfClose() = output.flushAndClose()

        /** The client goes away at once: SO_LINGER 0, a reset. */
        @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
        fun reset() {
            socket.abort()
            selector.close()
        }

        fun close() {
            socket.close()
            selector.close()
        }

        companion object {
            @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
            suspend fun open(
                port: Int,
                tls: Boolean,
            ): Conn {
                val selector = SelectorManager(Dispatchers.IO)
                val tcp =
                    io.kuicksilver.ktor.network
                        .connectTcp(selector, InetSocketAddress("127.0.0.1", port))
                val socket: Socket = if (tls) tcp.tls(ServerFixtures.clientTls()) else tcp
                val w = socket.openWriteChannel(autoFlush = true)
                val r = (socket as? io.kuicksilver.ktor.network.TlsSocket)?.openReadChannel() ?: socket.openReadChannel()
                return Conn(selector, socket, r, w)
            }
        }
    }

    /** A server on a loopback port, TLS or cleartext, whose event listener is [ended]. */
    private suspend fun server(
        tls: Boolean,
        ended: Ended,
        module: Application.() -> Unit,
        block: suspend (Int) -> Unit,
    ) {
        val server =
            if (tls) {
                tlsServer({ observability { eventListener = ended } }, module = module).first
            } else {
                kuicksilverServer(null, configure = {
                    observability { eventListener = ended }
                    connector {
                        host = "127.0.0.1"
                        port = 0
                    }
                }, module = module).also { it.startSuspend(false) }
            }
        try {
            block(
                server.engine
                    .resolvedConnectors()
                    .first()
                    .port,
            )
        } finally {
            server.stop(100, 500)
        }
    }

    /**
     * A streamed response the client cuts by resetting the connection: the call ends with a cause in `requestEnded`,
     * whichever side sees the cut first (the connection's writer, or the handler's write into a response it failed).
     */
    @Test fun negative_aStreamedResponseTheClientCutsEndsWithACause() =
        serverTest {
            for (tls in listOf(false, true)) {
                val ended = Ended()
                server(tls, ended, {
                    routing {
                        get("/stream") {
                            call.respondBytesWriter {
                                writeStringUtf8("first")
                                flush()
                                val chunk = ByteArray(16 * 1024)
                                while (true) {
                                    writeFully(chunk)
                                    flush()
                                }
                            }
                        }
                    }
                }) { port ->
                    val c = Conn.open(port, tls)
                    c.send("GET /stream HTTP/1.1\r\nHost: server.test\r\n\r\n")
                    withTimeout(10.seconds) { c.readUntil("first") }
                    c.reset()
                    assertNotNull(withTimeout(10.seconds) { ended.cause.await() }, "tls=$tls: requestEnded without a cause")
                }
            }
        }
}
