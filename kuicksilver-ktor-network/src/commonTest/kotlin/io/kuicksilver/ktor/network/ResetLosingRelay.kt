// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.ServerSocket
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.tls.TlsConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlin.concurrent.Volatile
import kotlin.coroutines.CoroutineContext

/**
 * A model, not evidence: a loopback TCP relay between a test's client and its server that loses the client's reset.
 * Bytes go through both ways and the client's FIN reaches the server as a FIN, but its reset does not: the server's side
 * stays open and silent until the server sends after the client's last byte, which the relay answers with a reset, as a
 * host answers a segment for a connection it no longer has (RFC 9293 section 3.10.7.1). It loses by construction more
 * than a network would: a real host would also answer the server's ACKs with a reset, and the relay swallows those too.
 * So it shows what a server's byte does when a reset is lost, never that a reset was lost; a hang through it is built in.
 * A client that is still open never makes it reset the server.
 */
internal class ResetLosingRelay private constructor(
    private val selector: SelectorManager,
    private val listener: ServerSocket,
    target: Int,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    val port: Int get() = (listener.localAddress as InetSocketAddress).port

    /** The client's reset that did not reach the server, once the relay saw it. */
    @Volatile var resetLost: Throwable? = null
        private set

    /** Whether the relay reset the server's side because the server sent after the client's reset. */
    @Volatile var answeredWithReset: Boolean = false
        private set

    @Volatile private var clientSide: Socket? = null

    @Volatile private var serverSide: Socket? = null

    init {
        scope.launch {
            val a = listener.accept().also { clientSide = it }
            val b = connectTcp(selector, InetSocketAddress("127.0.0.1", target)).also { serverSide = it }
            val aIn = a.openReadChannel()
            val aOut = a.openWriteChannel(autoFlush = true)
            val bIn = b.openReadChannel()
            val bOut = b.openWriteChannel(autoFlush = true)
            // how the client's stream ended: null for a FIN, its failure for a reset
            val clientEnd = CompletableDeferred<Throwable?>()
            val serverBytes = MutableStateFlow(0L)
            // written by the client pump, read by the watcher: a flow, safely published across threads
            val serverBytesAtLastClientByte = MutableStateFlow(0L)
            launch {
                val buf = ByteArray(64 shl 10)
                val end =
                    runCatching {
                        while (true) {
                            val n = aIn.readAvailable(buf, 0, buf.size)
                            if (n < 0) break
                            serverBytesAtLastClientByte.value = serverBytes.value
                            bOut.writeFully(buf, 0, n)
                            bOut.flush()
                        }
                    }.exceptionOrNull() ?: aIn.closedCause
                if (end == null) runCatching { bOut.flushAndClose() } else resetLost = end
                clientEnd.complete(end)
            }
            launch {
                val buf = ByteArray(64 shl 10)
                while (true) {
                    val n = runCatching { bIn.readAvailable(buf, 0, buf.size) }.getOrDefault(-1)
                    if (n < 0) break
                    serverBytes.value += n
                    runCatching {
                        aOut.writeFully(buf, 0, n)
                        aOut.flush()
                    }
                }
            }
            launch {
                if (clientEnd.await() == null) return@launch
                // the client reset: the server learns it only from the answer to what it sends after the client's last byte
                serverBytes.first { it > serverBytesAtLastClientByte.value }
                answeredWithReset = true
                b.abort()
            }
        }
    }

    /** A TLS client connected through the relay. */
    suspend fun client(
        cfg: TlsConfig,
        context: CoroutineContext,
    ): TlsSocket = connectTcp(selector, InetSocketAddress("127.0.0.1", port)).tls(cfg, context)

    fun close() {
        scope.cancel()
        clientSide?.abort()
        serverSide?.abort()
        listener.close()
        selector.close()
    }

    companion object {
        suspend fun start(target: Int): ResetLosingRelay {
            val selector = SelectorManager(Dispatchers.IO)
            return ResetLosingRelay(selector, bindTcp(selector, "127.0.0.1", 0), target)
        }
    }
}
