// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.ktor.network.abort
import io.kuicksilver.ktor.network.bindTcp
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.ktor.network.engineSelector
import io.kuicksilver.native.Ksl
import io.kuicksilver.native.KslConst
import io.kuicksilver.native.KslException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeout
import kotlin.time.Duration.Companion.seconds

/**
 * Two of our engines on the two ends of one connection, with TLS held to [version] on both of its halves (a [io.kuicksilver.tls.TlsConfig]
 * cannot be capped at TLS 1.2): raw `ksl` sessions end the client's TLS and open the server's, with the ALPN the client's
 * half chose, and hand the plaintext on. Each half's end is handed on as it came: close_notify and a FIN, an alert, or a
 * reset; [clientSaid] and [serverSaid] tell which one ended the first connection.
 */
internal class TlsVersionRelay private constructor(
    val port: Int,
) {
    private val client = CompletableDeferred<String>()
    private val server = CompletableDeferred<String>()

    /** The last word of the client's engine: "close_notify", "alert N", or "nothing" (a transport that ended without one). */
    suspend fun clientSaid(): String = withTimeout(20.seconds) { client.await() }

    /** The same of the server's engine. */
    suspend fun serverSaid(): String = withTimeout(20.seconds) { server.await() }

    private val marks = MutableStateFlow(0)

    /** Returns once [count] octets of the value [MARK], which no head holds, came from the server's engine. */
    suspend fun awaitMarksOfServer(count: Int) {
        withTimeout(20.seconds) { marks.first { it >= count } }
    }

    /** One half: a raw session over [socket]. */
    private class Half(
        val ssl: Long,
        val socket: Socket,
    ) {
        private val input: ByteReadChannel = socket.openReadChannel()
        private val output: ByteWriteChannel = socket.openWriteChannel()
        private val lock = Mutex()
        private val sending = Mutex()

        suspend fun drain() =
            sending.withLock {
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

        suspend fun handshake() {
            while (true) {
                val rc = lock.withLock { Ksl.drive(ssl) }
                drain()
                when (rc) {
                    KslConst.OK -> return
                    KslConst.WANT_SNI -> lock.withLock { Ksl.sslSniResume(ssl, 0L, 0) }
                    else -> check(feed()) { "the connection ended in the handshake" }
                }
            }
        }

        /** Hands every byte to [other], and shows it to [seen] first; how this half ended. */
        suspend fun pumpTo(
            other: Half,
            seen: (ByteArray, Int) -> Unit = { _, _ -> },
        ): String {
            val plain = ByteArray(16 * 1024)
            while (true) {
                val n =
                    try {
                        lock.withLock { Ksl.tcpRead(ssl, plain, 0, plain.size) }
                    } catch (e: KslException.Internal) {
                        drain()
                        return if (e.alert and 0x100 != 0) "alert ${e.alert and 0xff}" else "a failure: ${e.message}"
                    }
                drain()
                if (n > 0) {
                    seen(plain, n)
                    other.write(plain, n)
                } else if (n == -KslConst.EOF) {
                    return CLOSE_NOTIFY
                } else if (!feed()) {
                    return NOTHING
                }
            }
        }

        private suspend fun write(
            data: ByteArray,
            size: Int,
        ) {
            var off = 0
            while (off < size) {
                val n = lock.withLock { Ksl.tcpWrite(ssl, data, off, size - off) }
                check(n > 0 || n == -KslConst.WANT_WRITE) { "tcpWrite answered $n" }
                if (n > 0) off += n
                drain()
            }
        }

        /** Ends this half with the [word] the other one ended with. */
        suspend fun end(word: String) {
            if (word == CLOSE_NOTIFY || (word.startsWith("alert") && !lock.withLock { Ksl.tcpAbort(ssl) })) {
                runCatching { lock.withLock { Ksl.tcpShutdown(ssl) } }
            }
            if (word == NOTHING) {
                socket.abort()
            } else {
                drain()
                output.flushAndClose()
            }
        }
    }

    companion object {
        /** What a test's payload is made of to be told from everything else ([awaitMarksOfServer]). */
        const val MARK: Byte = -0x5b

        private const val CLOSE_NOTIFY = "close_notify"
        private const val NOTHING = "nothing"

        /** Runs [block] with a relay to the TLS connector on [serverPort]. */
        suspend fun <T> with(
            version: Int,
            serverPort: Int,
            alpn: String,
            block: suspend (TlsVersionRelay) -> T,
        ): T =
            coroutineScope {
                val selector = engineSelector(Dispatchers.IO)
                val contexts = listOf(KslConst.SERVER, KslConst.CLIENT).map { Ksl.ctxNew(it) }
                try {
                    for (ctx in contexts) {
                        Ksl.ctxSetAlpn(ctx, byteArrayOf(alpn.length.toByte()) + alpn.encodeToByteArray())
                        Ksl.ctxSetOption(ctx, KslConst.OPT_MIN_VERSION, version)
                        Ksl.ctxSetOption(ctx, KslConst.OPT_MAX_VERSION, version)
                    }
                    // RSA: HTTP/2 over TLS 1.2 (RFC 9113 section 9.2.2)
                    Ksl.ctxSetIdentity(contexts[0], listOf(RsaTestCert.leaf), RsaTestCert.key.copyOf())
                    Ksl.ctxSetOption(contexts[1], KslConst.OPT_VERIFY_MODE, KslConst.VERIFY_NONE)
                    contexts.forEach(Ksl::ctxFreeze)
                    val listener = bindTcp(selector, "127.0.0.1", 0)
                    try {
                        val relay = TlsVersionRelay((listener.localAddress as InetSocketAddress).port)
                        val accepting =
                            launch {
                                while (true) {
                                    val accepted = listener.accept()
                                    launch {
                                        runCatching {
                                            relay.serve(
                                                contexts,
                                                accepted,
                                                connectTcp(selector, InetSocketAddress("127.0.0.1", serverPort)),
                                            )
                                        }
                                    }
                                }
                            }
                        try {
                            block(relay)
                        } finally {
                            accepting.cancelAndJoin() // its connections are its children: none uses a context after this
                        }
                    } finally {
                        listener.close()
                    }
                } finally {
                    contexts.forEach(Ksl::ctxFree)
                    selector.close()
                }
            }
    }

    private suspend fun serve(
        contexts: List<Long>,
        accepted: Socket,
        dialled: Socket,
    ) {
        val sessions = contexts.map { Ksl.sslNew(it, KslConst.MODE_TCP) }
        try {
            Ksl.sslSet(sessions[1], KslConst.SET_SNI, "server.test".encodeToByteArray())
            coroutineScope {
                val toClient = Half(sessions[0], accepted)
                val toServer = Half(sessions[1], dialled)
                val first = async { toClient.handshake() }
                toServer.handshake()
                first.await()
                launch {
                    val word = toClient.pumpTo(toServer)
                    client.complete(word)
                    runCatching { toServer.end(word) }
                }
                launch {
                    val word = toServer.pumpTo(toClient) { b, n -> marks.update { it + (0 until n).count { i -> b[i] == MARK } } }
                    server.complete(word)
                    runCatching { toClient.end(word) }
                }
            }
        } catch (e: Exception) {
            client.completeExceptionally(e)
            server.completeExceptionally(e)
            throw e
        } finally {
            sessions.forEach(Ksl::sslFree)
            accepted.close()
            dialled.close()
        }
    }
}
