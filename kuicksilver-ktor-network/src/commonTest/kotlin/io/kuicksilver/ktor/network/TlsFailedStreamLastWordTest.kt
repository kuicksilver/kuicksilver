// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.io.keptCause
import io.kuicksilver.native.Ksl
import io.kuicksilver.native.KslConst
import io.kuicksilver.native.KslException
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.TestCerts
import io.kuicksilver.tls.TlsVersions
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.seconds

/**
 * What the peer of a [TlsSocket] whose application stream was failed or cancelled reads last. RFC 9846 section 6.1: "Each
 * party MUST send a "close_notify" alert before closing its write side of the connection, unless it has already sent some
 * error alert". A TLS 1.3 server and a TLS 1.2 client send the error alert (internal_error); a TLS 1.3 client and a TLS 1.2
 * server, for which OpenSSL sends none, send close_notify; the transport ends with a FIN behind either. An abort stays a
 * reset. The peer is a raw `ksl` session held to one version.
 */
class TlsFailedStreamLastWordTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** What a raw peer read: [bytes] of plaintext, then [end]. */
    private data class Read(
        val bytes: Int,
        val end: String,
    )

    /** The raw peer: its handshake, then its reads to the end of the transport. It says nothing itself. */
    private suspend fun peer(
        role: Int,
        version: Int,
        socket: Socket,
        got: CompletableDeferred<Unit>,
    ): Read {
        val ctx = Ksl.ctxNew(role)
        var ssl = 0L
        try {
            Ksl.ctxSetAlpn(ctx, byteArrayOf(8) + "http/1.1".encodeToByteArray())
            Ksl.ctxSetOption(ctx, KslConst.OPT_MIN_VERSION, version)
            Ksl.ctxSetOption(ctx, KslConst.OPT_MAX_VERSION, version)
            if (role == KslConst.SERVER) {
                Ksl.ctxSetIdentity(ctx, listOf(TestCerts.server), TestCerts.serverKey.copyOf())
            } else {
                Ksl.ctxSetOption(ctx, KslConst.OPT_VERIFY_MODE, KslConst.VERIFY_NONE)
            }
            Ksl.ctxFreeze(ctx)
            ssl = Ksl.sslNew(ctx, KslConst.MODE_TCP)
            val input = socket.openReadChannel()
            val output = socket.openWriteChannel()
            val buf = ByteArray(16 * 1024)
            var done = false
            var bytes = 0
            var word: String? = null
            while (true) {
                if (word == null) {
                    try {
                        if (!done) done = Ksl.drive(ssl) == KslConst.OK
                        while (done && word == null) {
                            val n = Ksl.tcpRead(ssl, buf, 0, buf.size)
                            if (n == -KslConst.EOF) word = "close_notify"
                            if (n <= 0) break
                            bytes += n
                            got.complete(Unit)
                        }
                    } catch (e: KslException.Internal) {
                        assertEquals(0x100, e.alert and 0x100, "an alert that was received: ${e.message}")
                        word = "alert ${e.alert and 0xff}"
                    }
                    drain(ssl, output)
                }
                val n = runCatching { input.readAvailable(buf, 0, buf.size) }.getOrDefault(-1)
                if (n < 0) return Read(bytes, "${word ?: "nothing"}, ${if (input.closedCause == null) "fin" else "reset"}")
                var off = 0
                while (word == null && off < n) off += Ksl.tcpFeed(ssl, buf, off, n - off).also { check(it > 0) }
            }
        } finally {
            if (ssl != 0L) Ksl.sslFree(ssl)
            Ksl.ctxFree(ctx)
            socket.close()
        }
    }

    private suspend fun drain(
        ssl: Long,
        output: ByteWriteChannel,
    ) {
        val buf = ByteArray(16 * 1024)
        while (true) {
            val n = Ksl.tcpDrain(ssl, buf, 0, buf.size)
            if (n <= 0) break
            output.writeFully(buf, 0, n)
        }
        output.flush()
    }

    private enum class Side { Client, Server }

    /** [cut] ends a [TlsSocket] of [side] whose peer, held to [version], has read [SENT] bytes: what the peer read in all. */
    private suspend fun readAfter(
        selector: SelectorManager,
        side: Side,
        version: Int,
        cut: suspend (TlsSocket, ByteWriteChannel) -> Unit,
    ): Read =
        withTimeout(30.seconds) {
            val listener = bindTcp(selector, "127.0.0.1", 0)
            try {
                val dialled = async { connectTcp(selector, listener.localAddress as InetSocketAddress) }
                val accepted = listener.accept()
                val got = CompletableDeferred<Unit>()
                val peerRole = if (side == Side.Client) KslConst.SERVER else KslConst.CLIENT
                val read = async { peer(peerRole, version, if (side == Side.Client) accepted else dialled.await(), got) }
                val sock =
                    if (side == Side.Client) {
                        dialled.await().tls(clientConfig { versions = TlsVersions.Tls12And13 })
                    } else {
                        accepted.tlsServer(serverConfig { versions = TlsVersions.Tls12And13 })
                    }
                val out = sock.openWriteChannel()
                out.writeFully(ByteArray(SENT))
                out.flush()
                got.await() // a reset drops what the peer has not read
                cut(sock, out)
                read.await().also { sock.socketContext.join() }
            } finally {
                listener.close()
            }
        }

    /** [cut] for both roles and versions: the alert where OpenSSL has one, close_notify elsewhere, a FIN after it. */
    private fun everyRole(cut: suspend (TlsSocket, ByteWriteChannel) -> Unit) =
        runBlocking {
            val selector = engineSelector(Dispatchers.IO)
            try {
                for (side in Side.entries) {
                    for (version in listOf(KslConst.TLS1_2, KslConst.TLS1_3)) {
                        val alert = (side == Side.Server) == (version == KslConst.TLS1_3)
                        assertEquals(
                            Read(SENT, "${if (alert) "alert 80" else "close_notify"}, fin"),
                            readAfter(selector, side, version, cut),
                            "a $side of version ${version.toString(16)}",
                        )
                    }
                }
            } finally {
                selector.close()
            }
        }

    @Test fun negative_aFailedStreamEndsWithAnAlertOrCloseNotify() =
        everyRole { sock, out ->
            out.cancel(IOException("the application's stream failed"))
            sock.close()
        }

    /** A cancellation the application's stream failed with is no end of its own ([keptCause]). */
    @Test fun negative_aCancelledStreamEndsWithAnAlertOrCloseNotify() =
        everyRole { _, out -> out.cancel(keptCause(CancellationException("the call was cancelled"))) }

    /** Its owner closes the socket first, and the stream fails as the pump takes its last bytes. */
    @Test fun negative_aStreamFailingUnderTheCloseEndsWithAnAlertOrCloseNotify() =
        everyRole { sock, out ->
            sock.beforePumpTakesForTest = {
                sock.beforePumpTakesForTest = null
                out.cancel(IOException("the application's stream failed"))
                sock.close()
            }
            runCatching {
                out.writeFully(ByteArray(1))
                out.flush()
            }
        }

    /** An abort asks for a reset: nothing is said, on any version or role. */
    @Test fun negative_anAbortStaysAReset() =
        runBlocking {
            val selector = engineSelector(Dispatchers.IO)
            try {
                for (side in Side.entries) {
                    for (version in listOf(KslConst.TLS1_2, KslConst.TLS1_3)) {
                        val read = readAfter(selector, side, version) { sock, _ -> sock.abort() }
                        assertEquals("nothing, reset", read.end, "a $side of version ${version.toString(16)}")
                    }
                }
            } finally {
                selector.close()
            }
        }

    private companion object {
        /** One record: the peer has all of it once it has any. */
        const val SENT = 1000
    }
}
