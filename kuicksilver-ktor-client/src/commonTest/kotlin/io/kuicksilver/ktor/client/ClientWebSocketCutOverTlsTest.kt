// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocketSession
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.discard
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.ktor.websocket.Frame
import io.kuicksilver.ktor.client.h1.EndBounds
import io.kuicksilver.ktor.client.h1.WebSocketTransportEnd
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.ktor.network.bindTcp
import io.kuicksilver.ktor.network.engineSelector
import io.kuicksilver.native.Ksl
import io.kuicksilver.native.KslConst
import io.kuicksilver.native.KslException
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.seconds

/**
 * RFC 9846 section 6.1: "Each party MUST send a "close_notify" alert before closing its write side of the connection, unless
 * it has already sent some error alert". A client WebSocket over HTTP/1.1 and TLS whose close wait passed inside a frame, to a
 * server that reads: the connection ends with internal_error (TLS 1.2) or close_notify (TLS 1.3, where a client has no alert
 * to send) and a FIN, and the server still finds the frame cut. One whose server takes nothing is reset
 * (`ClientWebSocketCloseOrderTest.negative_anUnwrittenCloseOverTlsIsBoundedByTheCloseWait`).
 */
class ClientWebSocketCutOverTlsTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun negative_aFrameCutOverTls12EndsWithInternalError() = cutInsideAFrame(KslConst.TLS1_2, "alert 80")

    @Test fun negative_aFrameCutOverTls13EndsWithCloseNotify() = cutInsideAFrame(KslConst.TLS1_3, "close_notify")

    /** The server reads nothing of the frame until the engine decided how the cut session's connection ends, then all of it. */
    private fun cutInsideAFrame(
        version: Int,
        word: String,
    ) = clientTest {
        val cut = CompletableDeferred<WebSocketTransportEnd>()
        withRawServer(version, readOn = { cut.await() }) { port, seen ->
            val loopback: suspend (String, Int) -> List<TcpAddress> = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
            testClient(engine = {
                resolverForTest = loopback
                tls { trust = TrustConfig.AnchoredCa(listOf(Certificate(RsaTestCert.root))) }
            }, block = { install(WebSockets) }).use { c ->
                val h1 = (c.engine as KuicksilverEngine).h1
                h1.webSocketCloseWaitMillis = CLOSE_WAIT_MILLIS
                h1.webSocketConnectionForTest = { it.endBoundsForTest = EndBounds(word = 30.seconds) } // for a slow host's server
                h1.webSocketEndForTest = { end, _ -> cut.complete(end) }
                val session = c.webSocketSession("wss://server.test:$port/ws")
                session.outgoing.send(Frame.Binary(true, ByteArray(FRAME)))
                session.call.coroutineContext[Job]!!.cancel() // its Close waits behind the frame, for the close wait at most
                assertEquals(listOf("binary $FRAME", "cut", word, "fin"), withTimeout(30.seconds) { seen.await() })
                assertEquals(WebSocketTransportEnd.Reset, cut.await(), "the session was not cut inside its frame")
            }
        }
    }

    /**
     * Runs [block] with the port of a TLS server held to [version] that answers one WebSocket handshake and reads on after
     * [readOn]: what it saw then, the client's frames ([readClientFrames]), its last word in TLS ("close_notify", "alert N" or
     * "nothing") and how the TCP connection ended ("fin", "reset").
     */
    private suspend fun withRawServer(
        version: Int,
        readOn: suspend () -> Unit,
        block: suspend (Int, CompletableDeferred<List<String>>) -> Unit,
    ) = coroutineScope {
        val selector = engineSelector(Dispatchers.IO)
        val ctx = Ksl.ctxNew(KslConst.SERVER)
        try {
            Ksl.ctxSetIdentity(ctx, listOf(RsaTestCert.leaf), RsaTestCert.key.copyOf())
            Ksl.ctxSetAlpn(ctx, byteArrayOf(8) + "http/1.1".encodeToByteArray())
            Ksl.ctxSetOption(ctx, KslConst.OPT_MIN_VERSION, version)
            Ksl.ctxSetOption(ctx, KslConst.OPT_MAX_VERSION, version)
            Ksl.ctxFreeze(ctx)
            val listener = bindTcp(selector, "127.0.0.1", 0)
            val seen = CompletableDeferred<List<String>>()
            val serving =
                launch(Dispatchers.IO) {
                    listener.accept().use { s ->
                        val ssl = Ksl.sslNew(ctx, KslConst.MODE_TCP)
                        try {
                            seen.complete(RawServer(ssl, s).serve(readOn))
                        } catch (e: Exception) {
                            seen.completeExceptionally(e)
                        } finally {
                            Ksl.sslFree(ssl)
                        }
                    }
                }
            try {
                block((listener.localAddress as InetSocketAddress).port, seen)
            } finally {
                serving.cancelAndJoin()
                listener.close()
            }
        } finally {
            Ksl.ctxFree(ctx)
            selector.close()
        }
    }

    private class RawServer(
        private val ssl: Long,
        socket: Socket,
    ) {
        private val input = socket.openReadChannel()
        private val output = socket.openWriteChannel()
        private val lock = Mutex()

        private suspend fun drain() {
            val buf = ByteArray(16 * 1024)
            while (true) {
                val n = lock.withLock { Ksl.tcpDrain(ssl, buf, 0, buf.size) }
                if (n <= 0) break
                output.writeFully(buf, 0, n)
            }
            output.flush()
        }

        /** False once the transport ended. */
        private suspend fun feed(): Boolean {
            val buf = ByteArray(16 * 1024)
            val n = runCatching { input.readAvailable(buf, 0, buf.size) }.getOrDefault(-1)
            var off = 0
            while (off < n) off += lock.withLock { Ksl.tcpFeed(ssl, buf, off, n - off) }.also { check(it > 0) { "ksl took no input" } }
            return n >= 0
        }

        /** Decrypts into [plain], whose room holds it back; the client's last word. */
        private suspend fun decrypt(plain: ByteChannel): String {
            val buf = ByteArray(16 * 1024)
            while (true) {
                val n =
                    try {
                        lock.withLock { Ksl.tcpRead(ssl, buf, 0, buf.size) }
                    } catch (e: KslException.Internal) {
                        return if (e.alert and 0x100 != 0) "alert ${e.alert and 0xff}" else "a failure: ${e.message}"
                    }
                if (n > 0) {
                    plain.writeFully(buf, 0, n)
                    plain.flush()
                } else if (n == -KslConst.EOF) {
                    return "close_notify"
                } else if (!feed()) {
                    return "nothing"
                }
            }
        }

        suspend fun serve(readOn: suspend () -> Unit): List<String> =
            coroutineScope {
                while (true) {
                    val rc = Ksl.drive(ssl)
                    drain()
                    when (rc) {
                        KslConst.OK -> break
                        KslConst.WANT_SNI -> Ksl.sslSniResume(ssl, 0L, 0)
                        else -> check(feed()) { "the client ended the connection in the handshake" }
                    }
                }
                val plain = ByteChannel()
                val word =
                    async {
                        val said = decrypt(plain)
                        plain.flushAndClose() // the frames' reader sees whether they ended inside one
                        said
                    }
                try {
                    val answer = switchingProtocols(plain.readWebSocketKey()).encodeToByteArray()
                    check(lock.withLock { Ksl.tcpWrite(ssl, answer, 0, answer.size) } == answer.size) { "the 101 is one record" }
                    drain()
                    readOn()
                    val frames = readClientFrames(plain)
                    val said = word.await()
                    val ended = runCatching { input.discard() }.isSuccess && input.closedCause == null
                    frames + said + if (ended) "fin" else "reset"
                } finally {
                    plain.cancel()
                    word.cancel()
                }
            }
    }

    private companion object {
        /** More than the socket buffers and channels to a server that reads nothing take, on every system (Android's: 24 MiB). */
        const val FRAME = 32 shl 20

        /** The end handlers have twice as much in all for the connection's end. */
        const val CLOSE_WAIT_MILLIS = 2_000L
    }
}
