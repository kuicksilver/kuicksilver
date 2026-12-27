// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.Application
import io.ktor.server.application.install
import io.ktor.server.engine.connector
import io.ktor.server.routing.routing
import io.ktor.server.websocket.WebSockets
import io.ktor.server.websocket.webSocket
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.LineEnding
import io.ktor.utils.io.readByte
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.readLine
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.ktor.websocket.Frame
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.http3Request
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.ktor.network.tls
import io.kuicksilver.ktor.network.websocket.PerMessageDeflate
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The server engine's side of the WebSocket opening handshake (RFC 6455 section 4.2) and of the frames after it: a
 * handshake without one valid key or without version 13 is refused with an error status instead of the application's
 * upgrade; the server never masks its frames (section 5.1); a frame over the engine's limit (section 10.4) or text that
 * is not UTF-8 (section 8.1) fails the connection with 1009 or 1007.
 */
class ServerWebSocketHandshakeTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun Application.webSocketEcho(masking: Boolean = false) {
        install(WebSockets) { this.masking = masking }
        routing { webSocket("/ws") { for (frame in incoming) if (frame is Frame.Text) send(frame) } }
    }

    private val key = "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
    private val version = "Sec-WebSocket-Version: 13\r\n"

    /** The response to an upgrade request with [fields] (whole lines) besides Host, Upgrade and Connection. */
    private suspend fun handshake(fields: String): String {
        val (server, port) = tlsServer { webSocketEcho() }
        try {
            return withTimeout(10.seconds) {
                rawHttp(port, "GET /ws HTTP/1.1\r\nHost: server.test\r\nUpgrade: websocket\r\nConnection: Upgrade, close\r\n$fields\r\n")
            }
        } finally {
            server.stop(100, 500)
        }
    }

    private fun refused(
        status: String,
        fields: String,
    ) = serverTest {
        val response = handshake(fields)
        assertTrue(response.startsWith("HTTP/1.1 $status"), response)
        assertTrue(response.contains("\r\nSec-WebSocket-Version: 13\r\n"), response)
    }

    /** RFC 6455 section 4.2.1 item 5: a key is required; the request is answered with 400 Bad Request. */
    @Test fun negative_missingKeyGets400() = refused("400", version)

    @Test fun negative_keyNotSixteenBytesGets400() = refused("400", "Sec-WebSocket-Key: abc\r\n$version")

    /** RFC 6455 section 11.3.1: the key MUST NOT appear more than once in a request. */
    @Test fun negative_twoKeysGet400() = refused("400", "$key${key}$version")

    @Test fun negative_missingVersionGets400() = refused("400", key)

    @Test fun negative_twoVersionFieldsGet400() = refused("400", "$key$version$version")

    /**
     * RFC 6455 section 9.1: a `Sec-WebSocket-Extensions` outside its grammar fails the handshake, also when only the second
     * field is, while an offer the server cannot use is declined (`ServerDeflateTest.invalidOfferDeclined`).
     */
    @Test fun negative_malformedExtensionsGet400() = refused("400", "$key${version}Sec-WebSocket-Extensions: permessage-deflate;\r\n")

    /** A quoted-string without its end is malformed as a whole: what stands inside it is no offer. */
    @Test fun negative_anUnterminatedQuotedExtensionParameterGets400() =
        refused("400", "$key${version}Sec-WebSocket-Extensions: x; a=\",permessage-deflate\r\n")

    @Test fun negative_malformedExtensionsInASecondFieldGet400() =
        refused(
            "400",
            "$key${version}Sec-WebSocket-Extensions: permessage-deflate\r\nSec-WebSocket-Extensions: x; a=\"b, c\"\r\n",
        )

    @Test fun negative_malformedExtensionsGet400H3() =
        h3Refused(Http3Headers.of("sec-websocket-version" to "13", "sec-websocket-extensions" to "permessage-deflate;"))

    /**
     * RFC 6455 sections 11.3.2 and 11.3.4: a list field split over several is "logically the same as a single" one. The
     * extension and the subprotocol the server can use stand in the second fields.
     */
    @Test fun offersInASecondFieldAreRead() =
        serverTest {
            val (server, port) =
                tlsServer {
                    install(WebSockets) { extensions { install(PerMessageDeflate) } }
                    routing { webSocket("/ws", protocol = "chat") { for (frame in incoming) if (frame is Frame.Text) send(frame) } }
                }
            try {
                val fields =
                    "$key${version}Sec-WebSocket-Extensions: x-other\r\nSec-WebSocket-Protocol: superchat\r\n" +
                        "Sec-WebSocket-Extensions: permessage-deflate\r\nSec-WebSocket-Protocol: chat\r\n"
                h1(port, fields = fields) { _, r ->
                    assertEquals("HTTP/1.1 101 Switching Protocols", r.readLine(LineEnding.Lenient))
                    val head = mutableListOf<String>()
                    while (true) head += r.readLine(LineEnding.Lenient)?.takeIf { it.isNotEmpty() } ?: break
                    assertTrue("Sec-WebSocket-Extensions: permessage-deflate" in head.map { it.trimEnd() }, "$head")
                    assertTrue("Sec-WebSocket-Protocol: chat" in head, "$head")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * RFC 6455 section 4.2.2, /version/: a version the server does not understand gets "an appropriate HTTP error code
     * (such as 426 Upgrade Required) and a |Sec-WebSocket-Version| header field"; RFC 9110 section 15.5.22 adds the
     * `Upgrade` field to a 426.
     */
    @Test fun negative_otherVersionGets426() =
        serverTest {
            val response = handshake("${key}Sec-WebSocket-Version: 8\r\n")
            assertTrue(response.startsWith("HTTP/1.1 426"), response)
            assertTrue(response.contains("\r\nSec-WebSocket-Version: 13\r\n"), response)
            assertTrue(response.contains("\r\nUpgrade: websocket\r\n"), response)
        }

    /**
     * OWS is SP and HTAB only (RFC 9110 section 5.6.3): a no-break space (U+00A0, obs-text on the wire) around the
     * version or the key is part of the value, so "\u00a013" is not version 13 and the key is not base64. Before, Kotlin's
     * Unicode `trim()` dropped it and the handshake went through.
     */
    @Test fun negative_unicodeSpaceAroundTheVersionGets426() =
        serverTest {
            val response = handshake("${key}Sec-WebSocket-Version: \u00a013\r\n")
            assertTrue(response.startsWith("HTTP/1.1 426"), response)
        }

    @Test fun negative_unicodeSpaceAroundTheKeyGets400() = refused("400", "Sec-WebSocket-Key: \u2003dGhlIHNhbXBsZSBub25jZQ==\r\n$version")

    /** SP and HTAB around the values are OWS: the handshake goes through. */
    @Test fun owsAroundTheKeyAndVersionIsAccepted() =
        serverTest {
            val (server, port) = tlsServer { webSocketEcho() }
            try {
                h1(port, fields = "Sec-WebSocket-Key: \tdGhlIHNhbXBsZSBub25jZQ== \r\nSec-WebSocket-Version:  13\t\r\n") { _, r ->
                    assertEquals("HTTP/1.1 101 Switching Protocols", r.readLine(LineEnding.Lenient))
                }
            } finally {
                server.stop(100, 500)
            }
        }

    @Test fun validHandshakeIsUpgraded() =
        serverTest {
            val (server, port) = tlsServer { webSocketEcho() }
            try {
                h1(port) { _, r -> assertEquals("HTTP/1.1 101 Switching Protocols", r.readLine(LineEnding.Lenient)) }
            } finally {
                server.stop(100, 500)
            }
        }

    /** RFC 8441 section 5 (RFC 9220): `sec-websocket-version` is used as in RFC 6455; the engine no longer makes it up. */
    @Test fun negative_missingVersionGets400H3() = h3Refused(Http3Headers.of())

    @Test fun negative_otherVersionGets400H3() = h3Refused(Http3Headers.of("sec-websocket-version" to "8"))

    private fun h3Refused(headers: Http3Headers) =
        h3ServerTest {
            val (server, port) = tlsServer { webSocketEcho() }
            val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
            try {
                val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                try {
                    val request = http3Request("CONNECT", "server.test", "/ws") { this.headers = headers }
                    val e = assertFailsWith<Http3Exception.ConnectRejected> { withTimeout(10.seconds) { c.connect(request, "websocket") } }
                    assertEquals(400, e.status)
                } finally {
                    c.close()
                }
            } finally {
                ep.close()
                server.stop(100, 500)
            }
        }

    /** RFC 6455 section 5.1: "A server MUST NOT mask any frames that it sends to the client", whatever Ktor's `masking`. */
    @Test fun negative_serverNeverMasks() =
        serverTest {
            val (server, port) = tlsServer { webSocketEcho(masking = true) }
            try {
                h1(port) { w, r ->
                    upgraded(r)
                    w.writeFully(maskedText("hi"))
                    val b0 = r.readByte().toInt() and 0xff
                    val b1 = r.readByte().toInt() and 0xff
                    assertEquals(0x81, b0)
                    assertEquals(0x02, b1, "no mask bit")
                    assertEquals("hi", r.readByteArray(2).decodeToString())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** The same over HTTP/3 (RFC 9220): the server's frames on the CONNECT stream are never masked. */
    @Test fun negative_serverNeverMasksH3() =
        h3ServerTest {
            val (server, port) = tlsServer { webSocketEcho(masking = true) }
            val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
            try {
                val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                try {
                    val request =
                        http3Request("CONNECT", "server.test", "/ws") { headers = Http3Headers.of("sec-websocket-version" to "13") }
                    val stream = withTimeout(10.seconds) { c.connect(request, "websocket") }
                    stream.output.writeFully(maskedText("hi"))
                    stream.output.flush()
                    withTimeout(10.seconds) {
                        assertEquals(0x81, stream.input.readByte().toInt() and 0xff)
                        assertEquals(0x02, stream.input.readByte().toInt() and 0xff, "no mask bit")
                        assertEquals("hi", stream.input.readByteArray(2).decodeToString())
                    }
                } finally {
                    c.close()
                }
            } finally {
                ep.close()
                server.stop(100, 500)
            }
        }

    /**
     * An extension that answers to the name permessage-deflate with a parameter RFC 7692 does not define: the 101 is out
     * before the engine reads it, and the session cannot be checked, so the client gets a Close with 1011 (RFC 6455
     * section 7.4.1) instead of a connection that ends without a word.
     */
    @Test fun negative_unreadableOwnAnswerClosesWith1011() =
        serverTest {
            val (server, port) =
                tlsServer {
                    install(WebSockets) { extensions { install(OddDeflate) } }
                    routing { webSocket("/ws") { for (frame in incoming) continue } }
                }
            try {
                h1(port, "Sec-WebSocket-Extensions: permessage-deflate\r\n") { _, r ->
                    upgraded(r)
                    assertEquals(1011, closeCode(r))
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** Answers to the name permessage-deflate with `x-odd=1`, which RFC 7692 section 7 does not define. */
    private object OddDeflate : io.ktor.websocket.WebSocketExtensionFactory<Unit, OddDeflateExtension> {
        override val key = io.ktor.util.AttributeKey<OddDeflateExtension>("odd-deflate")
        override val rsv1 = true
        override val rsv2 = false
        override val rsv3 = false

        override fun install(config: Unit.() -> Unit) = OddDeflateExtension()
    }

    private class OddDeflateExtension : io.ktor.websocket.WebSocketExtension<Unit> {
        override val factory = OddDeflate
        override val protocols = listOf(io.ktor.websocket.WebSocketExtensionHeader("permessage-deflate", listOf("x-odd=1")))

        override fun clientNegotiation(negotiatedProtocols: List<io.ktor.websocket.WebSocketExtensionHeader>) = true

        override fun serverNegotiation(requestedProtocols: List<io.ktor.websocket.WebSocketExtensionHeader>) = protocols

        override fun processOutgoingFrame(frame: Frame) = frame

        override fun processIncomingFrame(frame: Frame) = frame
    }

    /** RFC 6455 section 10.4: a 14-byte header claiming 2 GiB is refused with 1009 from its header. */
    @Test fun negative_frameOverTheLimitClosesWith1009() =
        frameFails(
            1009,
            byteArrayOf(0x82.toByte(), 0xff.toByte(), 0, 0, 0, 0, 0x7f, 0xff.toByte(), 0xff.toByte(), 0xf0.toByte(), 1, 2, 3, 4),
        )

    /** The limit is the engine's `webSockets { maxMessageSize }`. */
    @Test fun negative_messageOverTheConfiguredLimitClosesWith1009() =
        frameFails(1009, maskedText("eleven char"), configure = { webSockets { maxMessageSize = 10 } })

    /** RFC 6455 section 8.1: text that is not UTF-8 fails the connection with 1007. */
    @Test fun negative_invalidUtf8ClosesWith1007() = frameFails(1007, masked(0x81, byteArrayOf(0xC0.toByte(), 0xAF.toByte())))

    /**
     * The server's Close with 1009 or 1002 reaches a client that is still sending, and the connection then ends in order: the
     * server ends its side, reads and drops what still comes, and closes (RFC 6455 section 7.1.1; RFC 9112 section 9.6). A
     * close over unread bytes would be a reset, which can take the Close frame with it.
     */
    @Test fun aFailedSessionClosesInOrderUnderAClientThatIsStillSending() = closesInOrderUnderASendingClient(tls = false)

    /** The same over TLS, where the socket's own close reads on after close_notify and the FIN. */
    @Test fun aFailedTlsSessionClosesInOrderUnderAClientThatIsStillSending() = closesInOrderUnderASendingClient(tls = true)

    private fun closesInOrderUnderASendingClient(tls: Boolean) =
        serverTest {
            for ((code, frame) in listOf(1009 to maskedText("eleven char"), 1002 to masked(0x83, ByteArray(0)))) {
                val limit: KuicksilverApplicationEngine.Configuration.() -> Unit = { webSockets { maxMessageSize = 10 } }
                val server =
                    if (tls) {
                        tlsServer(limit) { webSocketEcho() }.first
                    } else {
                        kuicksilverServer(null, configure = {
                            limit()
                            connector {
                                host = "127.0.0.1"
                                port = 0
                            }
                        }) { webSocketEcho() }.also { it.startSuspend(false) }
                    }
                try {
                    val port =
                        server.engine
                            .resolvedConnectors()
                            .first()
                            .port
                    h1(port, tls = tls) { w, r ->
                        upgraded(r)
                        w.writeFully(frame)
                        w.writeFully(ByteArray(8 * 1024 * 1024))
                        w.flush()
                        assertEquals(code, closeCode(r))
                        assertEquals(-1, r.readOrFail(ByteArray(16)), "$code: more than the Close")
                    }
                } finally {
                    server.stop(100, 500)
                }
            }
        }

    private fun frameFails(
        code: Int,
        frame: ByteArray,
        configure: KuicksilverApplicationEngine.Configuration.() -> Unit = {},
    ) = serverTest {
        val (server, port) = tlsServer(configure) { webSocketEcho() }
        try {
            h1(port) { w, r ->
                upgraded(r)
                w.writeFully(frame)
                assertEquals(code, withTimeout(10.seconds) { closeCode(r) })
            }
        } finally {
            server.stop(100, 500)
        }
    }

    private fun maskedText(text: String) = masked(0x81, text.encodeToByteArray())

    private fun masked(
        b0: Int,
        payload: ByteArray,
    ): ByteArray {
        val mask = byteArrayOf(0x37, 0xfa.toByte(), 0x21, 0x3d)
        return byteArrayOf(b0.toByte(), (0x80 or payload.size).toByte()) + mask +
            ByteArray(payload.size) { (payload[it].toInt() xor mask[it % 4].toInt()).toByte() }
    }

    /** A TLS connection to the server that has sent a valid upgrade request; [block] reads the response. */
    private suspend fun h1(
        port: Int,
        extra: String = "",
        fields: String = "$key$version",
        tls: Boolean = true,
        block: suspend (io.ktor.utils.io.ByteWriteChannel, ByteReadChannel) -> Unit,
    ) {
        val selector = SelectorManager(Dispatchers.IO)
        try {
            val tcp = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
            val socket = if (tls) tcp.tls(ServerFixtures.clientTls()) else tcp
            try {
                val w = socket.openWriteChannel(autoFlush = true)
                val r = (socket as? io.kuicksilver.ktor.network.TlsSocket)?.openReadChannel() ?: socket.openReadChannel()
                w.writeStringUtf8(
                    "GET /ws HTTP/1.1\r\nHost: server.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n$fields$extra\r\n",
                )
                withTimeout(10.seconds) { block(w, r) }
            } finally {
                socket.close()
            }
        } finally {
            selector.close()
        }
    }

    private suspend fun upgraded(r: ByteReadChannel) {
        assertEquals("HTTP/1.1 101 Switching Protocols", r.readLine(LineEnding.Lenient))
        while (r.readLine(LineEnding.Lenient)?.isNotEmpty() == true) continue
    }

    private suspend fun closeCode(input: ByteReadChannel): Int {
        val b0 = input.readByte().toInt() and 0xff
        val length = input.readByte().toInt() and 0x7f // a Close frame's payload is at most 125 bytes
        val payload = input.readByteArray(length)
        if (b0 and 0x0f != 0x8 || payload.size < 2) return -1
        return ((payload[0].toInt() and 0xff) shl 8) or (payload[1].toInt() and 0xff)
    }
}
