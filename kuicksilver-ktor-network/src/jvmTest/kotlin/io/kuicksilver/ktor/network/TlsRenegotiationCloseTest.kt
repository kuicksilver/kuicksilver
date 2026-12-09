// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.TestCerts
import io.kuicksilver.tls.TlsException
import io.kuicksilver.tls.TlsIdentity
import io.kuicksilver.tls.TlsVersions
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.io.ByteArrayInputStream
import java.net.InetAddress
import java.net.Socket
import java.security.KeyStore
import java.security.cert.CertificateFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The close of a TLS 1.2 `h2` connection whose peer attempted a renegotiation (RFC 9113 section 9.2.1: "An endpoint MUST
 * treat a TLS renegotiation as a connection error (Section 5.4.1) of type PROTOCOL_ERROR"; section 5.4.1: "An endpoint that
 * encounters a connection error SHOULD first send a GOAWAY frame"). The session stops reading at the attempt, so what the
 * peer sent after it is unread when the application has written its GOAWAY and closes: the JDK client answers the
 * no_renegotiation warning with a fatal alert of its own. A close over that unread input made the kernel reset the
 * connection, and the reset can erase the GOAWAY before the peer read it (RFC 9112 section 9.6; Windows discards what it
 * has not delivered). The close is staged instead: close_notify and the FIN, then the peer's rest is read and dropped until
 * it closes, then the socket closes.
 *
 * The client is the JDK's (a ksl client starts no renegotiation), layered over a plain socket the test keeps open after
 * the JDK gave up, so the peer's close comes when the test says.
 */
class TlsRenegotiationCloseTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** A JDK client context that trusts [leaf] itself: the test CA for the fixtures' ECDSA leaf, the RSA leaf as its own anchor. */
    private fun jdkContext(leaf: ByteArray): SSLContext {
        val anchor = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(leaf))
        val ks =
            KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null)
                setCertificateEntry("anchor", anchor)
            }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(ks) }
        return SSLContext.getInstance("TLS").apply { init(null, tmf.trustManagers, null) }
    }

    /** How the server's transport ended for the client that renegotiated: the bytes it still sent, and whether a FIN ended them. */
    private class ClientEnd(
        val failure: SSLHandshakeException,
        val rest: Int,
        val fin: Boolean,
        val readFailure: Throwable?,
    )

    /**
     * A JDK TLS 1.2 client to [port] offering [alpn]: "before", a renegotiation ClientHello, then whatever the server sends
     * until its transport ends. The plain socket stays open (the JDK's fatal alert is its last write, unless [flood] bytes
     * follow it) until [mayClose].
     */
    private fun renegotiate(
        port: Int,
        alpn: String,
        anchor: ByteArray,
        mayClose: CompletableDeferred<Unit>,
        flood: Int = 0,
    ): ClientEnd =
        Socket(InetAddress.getLoopbackAddress(), port).use { plain ->
            plain.soTimeout = 20_000
            val s = jdkContext(anchor).socketFactory.createSocket(plain, "server.test", port, false) as SSLSocket
            s.sslParameters =
                s.sslParameters.apply {
                    protocols = arrayOf("TLSv1.2")
                    applicationProtocols = arrayOf(alpn)
                }
            s.startHandshake()
            assertEquals(alpn, s.applicationProtocol)
            s.outputStream.write("before".encodeToByteArray())
            s.outputStream.flush()
            s.startHandshake() // TLS 1.2 established: a renegotiation ClientHello
            val failure = assertFailsWith<SSLHandshakeException> { while (s.inputStream.read() >= 0) continue }
            // the JDK has sent its fatal alert and reads no more; the plain socket is still open in both directions
            var rest = 0
            val buf = ByteArray(16 * 1024)
            // a peer that keeps sending: the write fails once the server closed under it
            runCatching {
                var sent = 0
                while (sent < flood) {
                    plain.getOutputStream().write(buf)
                    sent += buf.size
                }
            }
            val end =
                runCatching {
                    while (true) {
                        val n = plain.getInputStream().read(buf)
                        if (n < 0) break
                        rest += n
                    }
                }
            runBlocking { withTimeout(20.seconds) { mayClose.await() } }
            ClientEnd(failure, rest, end.isSuccess, end.exceptionOrNull())
        }

    /**
     * The server reads to the renegotiation, writes its last bytes (an HTTP/2 server's GOAWAY) and closes: the close ends
     * the write side (close_notify, FIN), then reads and drops the client's rest (one linger, started once the session's
     * pumps ended and close_notify left) until the client closes. The client's transport sees a FIN, never a reset, while
     * its own alert is still on the connection and its side is open.
     */
    @Test fun negative_aCloseAfterARenegotiationOnH2ReadsThePeersRestBeforeTheSocketCloses(): Unit =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                withTimeout(60.seconds) {
                    val listener = bindTcp(selector, "127.0.0.1", 0)
                    try {
                        val port = (listener.localAddress as InetSocketAddress).port
                        val mayClose = CompletableDeferred<Unit>()
                        val client = async(Dispatchers.IO) { renegotiate(port, "h2", RsaTestCert.leaf, mayClose) }
                        val sock =
                            listener.accept().tlsServer(
                                serverConfig {
                                    alpn = listOf("h2")
                                    // RFC 9113 section 9.2.2 gives HTTP/2 over TLS 1.2 only to a deployment with an RSA certificate
                                    identity = TlsIdentity.fromDer(listOf(RsaTestCert.leaf), RsaTestCert.key.copyOf())
                                    versions = TlsVersions.Tls12And13
                                },
                            )
                        // per linger: the session's pumps had ended, close_notify had left, the write side had its FIN
                        val lingers = Channel<List<Boolean>>(Channel.UNLIMITED)
                        sock.lingerStartForTest = { pumpsEnded ->
                            lingers.trySend(listOf(pumpsEnded, sock.tls.closeNotifySent, sock.tls.transportOutputClosed))
                            // the client's side is open for as long as the linger has not started: its close is not what
                            // kept the reset away
                            mayClose.complete(Unit)
                        }
                        // a socket that closed without a linger releases the client too: the test then fails on what it saw
                        sock.socketContext.invokeOnCompletion { mayClose.complete(Unit) }
                        val input = sock.openReadChannel()
                        val out = sock.openWriteChannel()
                        val buf = ByteArray(64)
                        var got = 0
                        val failure =
                            runCatching {
                                while (true) {
                                    val n = input.readAvailable(buf, got, buf.size - got)
                                    if (n < 0) break
                                    got += n
                                }
                                input.closedCause?.let { throw it }
                            }.exceptionOrNull()
                        assertEquals("before", buf.decodeToString(0, got), "the data before the attempt is the application's")
                        val cause = generateSequence(failure) { it.cause }.filterIsInstance<TlsException>().firstOrNull()
                        assertIs<TlsException.Protocol>(cause, "the input failed with $failure, not the renegotiation")
                        assertContains(cause.message.orEmpty(), "renegotiation")
                        assertTrue(sock.tls.inputEndedUnread, "the session stopped reading the transport at the attempt")
                        out.writeFully("goaway".encodeToByteArray())
                        out.flush()
                        sock.close()
                        val end = client.await()
                        assertContains(end.failure.message.orEmpty(), "no_renegotiation")
                        withTimeout(20.seconds) { sock.socketContext.join() }
                        lingers.close()
                        val started = mutableListOf<List<Boolean>>()
                        for (l in lingers) started += l
                        assertEquals(
                            listOf(listOf(true, true, true)),
                            started,
                            "one linger, after the pumps, close_notify and the FIN (the client's transport ended with " +
                                "${end.readFailure ?: "a FIN"} after ${end.rest} bytes)",
                        )
                        assertTrue(end.fin, "the client's transport ended with ${end.readFailure}, not a FIN")
                        // the no_renegotiation warning the JDK may have left unread, the application's last record, close_notify
                        assertTrue(end.rest > 0, "nothing came after the warning")
                    } finally {
                        listener.close()
                    }
                }
            } finally {
                selector.close()
            }
        }

    /**
     * The bounds of that linger. A client that never closes its side gets the FIN at once all the same, and the socket closes
     * once the linger's time is over ([TlsSocket.ALERT_LINGER]); one that floods is read up to the linger's byte bound, then
     * closed under the rest. Neither holds the socket.
     */
    @Test fun negative_aPeerThatStaysOrFloodsAfterARenegotiationOnH2DoesNotHoldTheClose(): Unit =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                for (flood in listOf(0, 1 shl 20)) {
                    withTimeout(60.seconds) {
                        val listener = bindTcp(selector, "127.0.0.1", 0)
                        try {
                            val port = (listener.localAddress as InetSocketAddress).port
                            val mayClose = CompletableDeferred<Unit>()
                            val client = async(Dispatchers.IO) { renegotiate(port, "h2", RsaTestCert.leaf, mayClose, flood) }
                            val sock =
                                listener.accept().tlsServer(
                                    serverConfig {
                                        alpn = listOf("h2")
                                        identity = TlsIdentity.fromDer(listOf(RsaTestCert.leaf), RsaTestCert.key.copyOf())
                                        versions = TlsVersions.Tls12And13
                                    },
                                )
                            val lingers = Channel<Boolean>(Channel.UNLIMITED)
                            sock.lingerStartForTest = { lingers.trySend(it) }
                            // the client closes only after the socket has: the linger ends by its own bounds
                            sock.socketContext.invokeOnCompletion { mayClose.complete(Unit) }
                            val input = sock.openReadChannel()
                            val out = sock.openWriteChannel()
                            val buf = ByteArray(64)
                            runCatching { while (input.readAvailable(buf, 0, buf.size) >= 0) continue }
                            assertTrue(sock.tls.inputEndedUnread, "flood $flood: the session stopped reading at the attempt")
                            out.writeFully("goaway".encodeToByteArray())
                            out.flush()
                            sock.close()
                            withTimeout(20.seconds) { sock.socketContext.join() }
                            val end = client.await()
                            lingers.close()
                            val started = mutableListOf<Boolean>()
                            for (l in lingers) started += l
                            assertEquals(listOf(true), started, "flood $flood: one linger, after the session's pumps ended")
                            // without a flood nothing is unread when the linger's time is over: the close is clean
                            if (flood == 0) assertTrue(end.fin, "the client's transport ended with ${end.readFailure}, not a FIN")
                        } finally {
                            listener.close()
                        }
                    }
                }
            } finally {
                selector.close()
            }
        }

    /**
     * Control: on any other protocol the renegotiation is refused and the session reads on, so its own reader takes the
     * client's fatal alert and the close needs no linger of the transport.
     */
    @Test fun aCloseAfterARenegotiationElsewhereNeedsNoLinger(): Unit =
        runBlocking {
            val selector = SelectorManager(Dispatchers.IO)
            try {
                withTimeout(60.seconds) {
                    val listener = bindTcp(selector, "127.0.0.1", 0)
                    try {
                        val port = (listener.localAddress as InetSocketAddress).port
                        val mayClose = CompletableDeferred<Unit>()
                        val client = async(Dispatchers.IO) { renegotiate(port, "http/1.1", TestCerts.testCa, mayClose) }
                        val sock = listener.accept().tlsServer(serverConfig { versions = TlsVersions.Tls12And13 })
                        val lingers = Channel<Boolean>(Channel.UNLIMITED)
                        sock.lingerStartForTest = { lingers.trySend(it) }
                        val input = sock.openReadChannel()
                        val buf = ByteArray(64)
                        var got = 0
                        // "before", then the client's handshake_failure alert, which the session itself reads
                        val failure =
                            runCatching {
                                while (true) {
                                    val n = input.readAvailable(buf, got, buf.size - got)
                                    if (n < 0) break
                                    got += n
                                }
                                input.closedCause?.let { throw it }
                            }.exceptionOrNull()
                        assertEquals("before", buf.decodeToString(0, got))
                        val alert = generateSequence(failure) { it.cause }.filterIsInstance<TlsException.AlertReceived>().firstOrNull()
                        assertEquals(40, alert?.code, "the session read the client's handshake_failure, not $failure")
                        assertTrue(sock.tls.renegotiationAttempted)
                        assertTrue(!sock.tls.inputEndedUnread, "the session read on")
                        sock.close()
                        mayClose.complete(Unit)
                        val end = client.await()
                        assertContains(end.failure.message.orEmpty(), "no_renegotiation")
                        withTimeout(20.seconds) { sock.socketContext.join() }
                        lingers.close()
                        val started = mutableListOf<Boolean>()
                        for (l in lingers) started += l
                        assertEquals(emptyList(), started, "no linger: nothing is unread")
                    } finally {
                        listener.close()
                    }
                }
            } finally {
                selector.close()
            }
        }
}
