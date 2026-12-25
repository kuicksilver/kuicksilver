// Copyright 2014-2026 JetBrains s.r.o and contributors. Use of this source code is governed by the Apache 2.0 license.
// Modifications Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
// Vendored from Ktor 3.6.0 ktor-client/ktor-client-tests/common/test/io/ktor/client/tests/WebSocketTest.kt, adapted to the Kuicksilver engine.
package io.kuicksilver.ktor.client.contract

import io.ktor.client.*
import io.ktor.client.plugins.*
import io.ktor.client.plugins.api.*
import io.ktor.client.plugins.websocket.*
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.serialization.*
import io.ktor.util.*
import io.ktor.util.reflect.*
import io.ktor.utils.io.charsets.*
import io.ktor.websocket.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlin.test.*
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

internal val ENGINES_WITHOUT_WS = listOf("Android", "Apache", "Apache5", "DarwinLegacy")
internal val ENGINES_NOT_SUPPORTING_MAX_FRAME_SIZE = listOf("OkHttp", "Js", "Java", "WinHttp")

// TODO: KTOR-9328 Options `maxFrameSize` and `masking` are silently ignored on some engines
internal val ENGINES_NOT_SUPPORTING_MAX_FRAME_SIZE_SILENTLY = listOf("Java", "WinHttp")

private const val TEST_SIZE: Int = 100

class WebSocketTest : ClientLoader(except(ENGINES_WITHOUT_WS)) {
    data class Data(
        val stringValue: String,
    )

    private val customContentConverter =
        object : WebsocketContentConverter {
            override suspend fun serialize(
                charset: Charset,
                typeInfo: TypeInfo,
                value: Any?,
            ): Frame {
                if (value !is Data) return Frame.Text("")
                return Frame.Text("[${value.stringValue}]")
            }

            override suspend fun deserialize(
                charset: Charset,
                typeInfo: TypeInfo,
                content: Frame,
            ): Any {
                if (typeInfo.type != Data::class) {
                    return Data("")
                }
                if (content !is Frame.Text) {
                    return Data("")
                }
                return Data(content.readText().removeSurrounding("[", "]"))
            }

            override fun isApplicable(frame: Frame): Boolean = frame is Frame.Text
        }

    @Test
    fun testExceptionIfWebsocketIsNotInstalled(): Unit =
        runBlocking {
            HttpClient().use { client ->
                // closed, as Ktor's own copy of this test leaves it open
                assertFailsWith<IllegalStateException> {
                    client.webSocketSession()
                }.let {
                    assertContains(it.message!!, WebSockets.key.name)
                }
                assertFailsWith<IllegalStateException> {
                    client.webSocket {}
                }.let {
                    assertContains(it.message!!, WebSockets.key.name)
                }
            }
        }

    @Test
    fun testWebsocketSession() =
        clientTests {
            config {
                install(WebSockets)
            }

            test { client ->
                val session = client.webSocketSession("$TEST_WEBSOCKET_SERVER/websockets/echo")
                session.send("test")
                val response = session.incoming.receive() as Frame.Text
                assertEquals("test", response.readText())
                session.close()
            }
        }

    @Test
    fun testParallelWebsocketSessions() =
        clientTests {
            config {
                install(WebSockets)
            }

            test { client ->
                coroutineScope {
                    launch {
                        val session = client.webSocketSession("$TEST_WEBSOCKET_SERVER/websockets/echo")
                        repeat(100) {
                            session.send("test 1 $it")
                            val response = session.incoming.receive() as Frame.Text
                            assertEquals("test 1 $it", response.readText())
                        }
                        session.close()
                    }
                    launch {
                        val session = client.webSocketSession("$TEST_WEBSOCKET_SERVER/websockets/echo")
                        repeat(100) {
                            session.send("test 2 $it")
                            val response = session.incoming.receive() as Frame.Text
                            assertEquals("test 2 $it", response.readText())
                        }
                        session.close()
                    }
                }
            }
        }

    // Kuicksilver-h3 excluded: defaultRequest sets host and port only, so the URL stays ws:// (cleartext) while the h3 port speaks TLS
    @Test
    fun testWebsocketWithDefaultRequest() =
        clientTests(except("Js", "Kuicksilver-h3")) {
            config {
                install(WebSockets)
                defaultRequest {
                    val url = Url(TEST_WEBSOCKET_SERVER)
                    host = url.host
                    port = url.port
                }
            }

            test { client ->
                client.webSocket("/websockets/echo") {
                    send("test")
                    val response = incoming.receive() as Frame.Text
                    assertEquals("test", response.readText())
                }
            }
        }

    @Test
    fun testWebsocketSessionWithError() =
        clientTests {
            config {
                install(WebSockets)
            }

            test { client ->
                assertFails { client.webSocketSession("wss://testabcde.com/ws") }
            }
        }

    @Test
    fun testExceptionWss() =
        clientTests(except("Js")) {
            config {
                install(WebSockets)
            }

            test { client ->
                assertFailsWith<IllegalStateException> {
                    client.wss("$TEST_WEBSOCKET_SERVER/websockets/echo") { error("THIS IS AN ERROR !!!!") }
                }.let {
                    assertEquals("THIS IS AN ERROR !!!!", it.message)
                }
            }
        }

    @Test
    fun testWebSocketSerialization() =
        clientTests {
            config {
                WebSockets {
                    contentConverter = customContentConverter
                }
            }

            test { client ->
                client.webSocket("$TEST_WEBSOCKET_SERVER/websockets/echo") {
                    repeat(TEST_SIZE) {
                        val originalData = Data("hello")
                        sendSerialized(originalData)
                        val actual = receiveDeserialized<Data>()
                        assertTrue { actual == originalData }
                    }
                }
            }
        }

    @Test
    fun testWebSocketSerializationWithExplicitTypeInfo() =
        clientTests {
            config {
                WebSockets {
                    contentConverter = customContentConverter
                }
            }

            test { client ->
                client.webSocket("$TEST_WEBSOCKET_SERVER/websockets/echo") {
                    repeat(TEST_SIZE) {
                        val originalData = Data("hello")
                        sendSerialized(originalData, typeInfo<Data>())
                        val actual = receiveDeserialized<Data>(typeInfo<Data>())
                        assertTrue { actual == originalData }
                    }
                }
            }
        }

    @Test
    fun testSerializationWithNoConverter() =
        clientTests {
            config {
                WebSockets {
                }
            }

            test { client ->
                client.webSocket("$TEST_WEBSOCKET_SERVER/websockets/echo") {
                    assertFailsWith<WebsocketConverterNotFoundException>("No converter was found for websocket") {
                        sendSerialized(Data("hello"))
                    }

                    outgoing.send(Frame.Text("[hello]"))

                    assertFailsWith<WebsocketConverterNotFoundException>("No converter was found for websocket") {
                        receiveDeserialized<Data>()
                    }
                }
            }
        }

    @Test
    fun testTimeoutCapabilityIsSetIgnoringRequestTimeout() =
        clientTests {
            var requestTimeouts: HttpTimeoutConfig? = null
            val timeoutsInterceptor =
                createClientPlugin("TimeoutsInterceptor") {
                    on(Send) { request ->
                        requestTimeouts = request.getCapabilityOrNull(HttpTimeoutCapability)
                        proceed(request)
                    }
                }

            config {
                install(WebSockets)

                install(HttpTimeout) {
                    requestTimeoutMillis = 10
                    connectTimeoutMillis = 1001
                    socketTimeoutMillis = 1002
                }

                install(timeoutsInterceptor)
            }

            test { client ->
                client.webSocket("$TEST_WEBSOCKET_SERVER/websockets/echo") {
                    delay(20)

                    send("test")
                    val result = incoming.receive() as Frame.Text
                    assertEquals("test", result.readText())
                }

                val timeouts = assertNotNull(requestTimeouts, "Timeouts capability should be installed")
                assertNull(timeouts.requestTimeoutMillis, "Request timeout should be ignored")
                assertEquals(1001, timeouts.connectTimeoutMillis, "Connect timeout should be set")
                assertEquals(1002, timeouts.socketTimeoutMillis, "Socket timeout should be set")
            }
        }

    @Test
    fun testCountPong() =
        clientTests(except("Js")) {
            config {
                install(WebSockets)
            }

            test { client ->
                client.webSocket("$TEST_WEBSOCKET_SERVER/websockets/count-pong") {
                    delay(100)
                    send("count pong")
                    val countOfPongFrame = incoming.receive() as Frame.Text
                    assertEquals("1", countOfPongFrame.readText())
                }
            }
        }

    @Test
    fun testCancellingScope() =
        clientTests(except("Curl")) {
            config {
                install(WebSockets)
            }

            test { client ->
                val session = client.webSocketSession("$TEST_WEBSOCKET_SERVER/websockets/echo")
                session.send("test")
                val result = session.incoming.receive() as Frame.Text
                assertEquals("test", result.readText())

                client.coroutineContext[Job]!!.cancel("test", IllegalStateException("test"))
                assertNotNull(session.closeReason.await())
            }
        }

    @Test
    fun testWebsocketRequiringSubProtocolWithSubProtocol() =
        clientTests {
            config {
                install(WebSockets)
            }

            test { client ->
                client.webSocket(
                    "$TEST_WEBSOCKET_SERVER/websockets/sub-protocol",
                    request = {
                        header(HttpHeaders.SecWebSocketProtocol, "test-protocol")
                    },
                ) {
                    send(Frame.Text("test"))
                    val result = incoming.receive() as Frame.Text
                    assertEquals("test", result.readText())
                }
            }
        }

    @Test
    fun testWebsocketRequiringSubProtocolWithoutSubProtocol() =
        clientTests {
            config {
                install(WebSockets)
            }

            test { client ->
                assertFailsWith<Exception> {
                    client.webSocket("$TEST_WEBSOCKET_SERVER/websockets/sub-protocol") {
                        send(Frame.Text("test"))
                    }
                }
            }
        }

    @Test
    fun testResponseContainsSecWebsocketProtocolHeader() =
        clientTests {
            config {
                install(WebSockets)
            }

            test { client ->
                val session =
                    client.webSocketSession("$TEST_WEBSOCKET_SERVER/websockets/sub-protocol") {
                        header(HttpHeaders.SecWebSocketProtocol, "test-protocol")
                    }

                try {
                    assertEquals(session.call.response.headers[HttpHeaders.SecWebSocketProtocol], "test-protocol")
                } finally {
                    session.close()
                }
            }
        }

    /**
     * Ktor's test sends 1000 frames, reads nothing and checks nothing. Here the session's incoming channel (Ktor's, above the
     * engine's own) is bounded, the frames are read once it has overflowed, and each echo is compared: none is lost.
     */
    @Test
    fun testIncomingOverflow() =
        clientTests {
            val capacity = 8
            lateinit var taken: MutableStateFlow<Int>
            config {
                taken = MutableStateFlow(0)
                install(WebSockets) {
                    channels { incoming = bounded(capacity) }
                    extensions { install(countingIncoming(taken)) }
                }
            }

            test { client ->
                client.webSocket("$TEST_WEBSOCKET_SERVER/websockets/echo") {
                    repeat(1000) {
                        send("test $it")
                    }
                    // the frame after the ones the channel holds was taken from the wire: it waits for room
                    withTimeout(20.seconds) { taken.first { it > capacity } }
                    assertTrue(taken.value < 1000, "the session took every frame before one was read")
                    repeat(1000) {
                        assertEquals("test $it", (incoming.receive() as Frame.Text).readText())
                    }
                }
            }
        }

    /** An extension that offers nothing to the server and counts in [taken] the frames the session took from the wire. */
    private fun countingIncoming(taken: MutableStateFlow<Int>) =
        object : WebSocketExtensionFactory<Unit, WebSocketExtension<Unit>> {
            override val key = AttributeKey<WebSocketExtension<Unit>>("CountingIncoming")
            override val rsv1 = false
            override val rsv2 = false
            override val rsv3 = false

            override fun install(config: Unit.() -> Unit): WebSocketExtension<Unit> {
                val factory = this
                return object : WebSocketExtension<Unit> {
                    override val factory = factory
                    override val protocols = emptyList<WebSocketExtensionHeader>()

                    override fun clientNegotiation(negotiatedProtocols: List<WebSocketExtensionHeader>) = true

                    override fun serverNegotiation(requestedProtocols: List<WebSocketExtensionHeader>) =
                        emptyList<WebSocketExtensionHeader>()

                    override fun processOutgoingFrame(frame: Frame) = frame

                    override fun processIncomingFrame(frame: Frame): Frame {
                        taken.update { it + 1 }
                        return frame
                    }
                }
            }
        }

    @Test
    @Ignore // TODO KTOR-7088
    fun testImmediateReceiveAfterConnect() =
        clientTests(except("Darwin", "WinHttp")) {
            config {
                install(WebSockets)
            }

            test { client ->
                coroutineScope {
                    val defs =
                        (1..100).map {
                            async {
                                client.webSocket("$TEST_WEBSOCKET_SERVER/websockets/headers") {
                                    val frame = withTimeoutOrNull(1.seconds) { incoming.receive() }
                                    assertNotNull(frame)
                                    assertIs<Frame.Text>(frame)
                                }
                            }
                        }
                    defs.awaitAll()
                }
            }
        }

    // excluded: testAuthenticationWithValidRefreshToken — needs ktor-client-auth, not a dependency of this project

    // excluded: testAuthenticationWithValidInitialToken — needs ktor-client-auth, not a dependency of this project

    // excluded: testAuthenticationWithInvalidToken — needs ktor-client-auth, not a dependency of this project

    @Test
    fun testParallelSessions() =
        clientTests {
            config {
                install(WebSockets)
            }

            test { client ->
                val websocketInitialized = Job()

                launch {
                    client.webSocket("$TEST_WEBSOCKET_SERVER/websockets/echo") {
                        websocketInitialized.complete()
                        delay(20.milliseconds)
                    }
                }

                websocketInitialized.join()

                val response = client.get(TEST_SERVER)
                assertEquals(200, response.status.value)
            }
        }

    @Test
    fun testHttpDuringWebSocketConnection() =
        clientTests {
            config {
                install(WebSockets)
            }

            test { client ->
                client.webSocket("$TEST_WEBSOCKET_SERVER/websockets/echo") {
                    val response = client.get("$TEST_SERVER/content/hello")
                    send(response.bodyAsText())

                    val frame = incoming.receive() as Frame.Text
                    assertEquals("hello", frame.readText())
                }
            }
        }

    @Test
    fun testEmptyFrame() =
        clientTests {
            config {
                install(WebSockets)
            }

            test { client ->
                client.webSocket("$TEST_WEBSOCKET_SERVER/websockets/echo") {
                    send(Frame.Text(""))

                    val actual = incoming.receive()

                    assertTrue(actual is Frame.Text)
                    assertEquals("", actual.readText())
                }
            }
        }

    @Test
    fun testReceiveLargeFrame() =
        clientTests {
            config {
                install(WebSockets)
            }

            test { client ->
                val payloadSize = 24000
                client.webSocket("$TEST_WEBSOCKET_SERVER/websockets/text?size=$payloadSize") {
                    val frame = incoming.receive()

                    assertTrue(frame is Frame.Text, "Expected Frame.Text but got ${frame.frameType}")
                    assertTrue(frame.fin, "Expected fin=true but got fin=false")

                    val text = frame.readText()
                    assertEquals(payloadSize, text.length, "Unexpected payload size")
                }
            }
        }

    @Test
    fun testMaxFrameSizeSupported() =
        clientTests(except(ENGINES_NOT_SUPPORTING_MAX_FRAME_SIZE)) {
            config {
                install(WebSockets) {
                    maxFrameSize = 10
                }
            }

            val shortMessage = "abc"
            val longMessage = "def".repeat(500)
            test { client ->
                assertFailsWith<FrameTooBigException> {
                    client.webSocket("$TEST_WEBSOCKET_SERVER/websockets/echo") {
                        send(shortMessage)
                        assertEquals(shortMessage, (incoming.receive() as Frame.Text).readText())
                        send(longMessage)
                        incoming.receive() // This should throw FrameTooBigException
                    }
                }
            }
        }

    @Test
    fun testMaxFrameSizeNotSupported() =
        clientTests(
            only(ENGINES_NOT_SUPPORTING_MAX_FRAME_SIZE - ENGINES_NOT_SUPPORTING_MAX_FRAME_SIZE_SILENTLY),
        ) {
            config {
                install(WebSockets) {
                    maxFrameSize = 10
                }
            }

            test { client ->
                val exception =
                    assertFailsWith<WebSocketException> {
                        client.webSocket("$TEST_WEBSOCKET_SERVER/websockets/echo") {
                            fail("Unreachable")
                        }
                    }
                assertContains(exception.message!!, "Max frame size switch is not supported")
            }
        }

    // excluded: testWebSocketHeaders — needs kotlinx-serialization; over HTTP/3 (RFC 9220) the handshake has no Connection/Upgrade/Sec-WebSocket-Key headers to compare

    @Test
    fun testHttpRequestAfterWebSocketClose() =
        clientTests {
            config {
                install(WebSockets)
            }

            test { client ->
                client.webSocket("$TEST_WEBSOCKET_SERVER/websockets/echo") {
                    send(Frame.Text("Hello"))
                    incoming.receive()
                }

                val response = client.get(TEST_SERVER)
                assertEquals(200, response.status.value)
            }
        }
}
