// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.engineinterop

import io.ktor.client.HttpClient
import io.ktor.client.plugins.websocket.DefaultClientWebSocketSession
import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.plugins.websocket.webSocketSession
import io.ktor.websocket.CloseReason
import io.ktor.websocket.Frame
import io.ktor.websocket.close
import io.ktor.websocket.readBytes
import io.ktor.websocket.readText
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.TestInstance
import java.util.UUID
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * WebSockets over HTTP/1.1 (RFC 6455) between one Ktor client engine and one Ktor server engine, one of them Kuicksilver's:
 * text, binary and fragmented messages both ways, Ping and Pong, close codes both ways, and permessage-deflate (RFC 7692)
 * where the client engine negotiates extensions. Each subclass is one pair.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
internal abstract class WebSocketPairSuite(
    private val serverEngine: ServerEngine,
    private val clientEngine: ClientEngine,
    private val tls: Boolean,
) {
    protected lateinit var server: RunningServer
    protected lateinit var client: HttpClient

    @BeforeAll fun startPair() {
        server = startServer(serverEngine, tls = tls)
        client = ktorClient(clientEngine, http2 = false)
    }

    /**
     * The client first, and its end awaited (a client engine's cleanup waits for its sessions' closing handshakes) before
     * the server stops: a server stopped under a closing session left it without the server's Close or FIN, and ours then
     * waited out its close wait (the leak sentinel saw 4990 ms against Netty, whose event loop also refused the upgrade's
     * close listener: "Failed to submit a listener notification task").
     */
    @AfterAll fun stopPair() {
        runBlocking { closeAndJoin(client) }
        server.close()
    }

    protected suspend fun <T> session(
        path: String,
        c: HttpClient = client,
        s: RunningServer = server,
        block: suspend DefaultClientWebSocketSession.() -> T,
    ): T {
        val session = c.webSocketSession(s.wsUrl(path))
        try {
            return session.block()
        } finally {
            session.close()
            // the closing handshake is over (the server's Close came) before the test goes on
            withTimeout(10.seconds) { session.closeReason.await() }
        }
    }

    /** The next data frame's text (a message may arrive in fragments: they are joined until FIN, RFC 6455 section 5.4). */
    protected suspend fun DefaultClientWebSocketSession.receiveMessage(): String {
        val out = StringBuilder()
        while (true) {
            val f = withTimeout(10.seconds) { incoming.receive() }
            if (f !is Frame.Text) continue
            out.append(f.readText())
            if (f.fin) return out.toString()
        }
    }

    @Test fun textEcho() =
        interopTest {
            session("/ws/echo") {
                send(Frame.Text("hello, ✓ — привет"))
                assertEquals("hello, ✓ — привет", receiveMessage())
            }
        }

    /** A 256 KiB binary message (64-bit payload length, RFC 6455 section 5.2) and an empty one. */
    @Test fun binaryEcho() =
        interopTest {
            val data = Random(4).nextBytes(256 * 1024)
            session("/ws/echo") {
                send(Frame.Binary(true, data))
                val back = withTimeout(10.seconds) { incoming.receive() }
                assertTrue(back is Frame.Binary)
                val bytes = ArrayList<Byte>()
                var frame: Frame = back
                while (true) {
                    bytes.addAll(frame.readBytes().toList())
                    if (frame.fin) break
                    frame = withTimeout(10.seconds) { incoming.receive() }
                }
                assertContentEquals(data, bytes.toByteArray())
                send(Frame.Binary(true, ByteArray(0)))
                assertEquals(0, (withTimeout(10.seconds) { incoming.receive() } as Frame.Binary).readBytes().size)
            }
        }

    /**
     * The client sends one text message in three fragments (RFC 6455 section 5.4): the server reads one message of the
     * whole length, whatever fragments its engine hands the application.
     */
    @Test open fun clientFragmentedMessage() =
        interopTest {
            session("/ws/assemble") {
                send(Frame.Text(false, "a".repeat(1000).encodeToByteArray()))
                send(Frame.Text(false, "b".repeat(1000).encodeToByteArray()))
                send(Frame.Text(true, "c".repeat(1000).encodeToByteArray()))
                val answer = receiveMessage().split(":")
                assertEquals("3000", answer[0], "the length the server reassembled: $answer")
            }
        }

    /** The server sends one message in three fragments: the client reads "fragmented". */
    @Test fun serverFragmentedMessage() =
        interopTest {
            session("/ws/fragments") { assertEquals("fragmented", receiveMessage()) }
        }

    /** RFC 6455 section 5.5.2: "Upon receipt of a Ping frame, an endpoint MUST send a Pong frame in response", with the Ping's data (5.5.3). */
    @Test fun serverPingGetsPong() =
        interopTest {
            session("/ws/ping?n=7") { assertEquals("pong:ping-7", receiveMessage()) }
        }

    /** RFC 6455 section 7.4: the server's close code and reason reach the client unchanged. */
    @Test fun serverCloseCodeAndReason() =
        interopTest {
            val s = client.webSocketSession(server.wsUrl("/ws/close?code=4001&reason=server%20bye"))
            val reason = withTimeout(10.seconds) { s.closeReason.await() }
            assertEquals(CloseReason(4001, "server bye"), reason)
        }

    /** The client's close code and reason reach the server's application unchanged. */
    @Test open fun clientCloseCodeAndReason() =
        interopTest {
            val id = UUID.randomUUID().toString()
            val s = client.webSocketSession(server.wsUrl("/ws/client-close/$id"))
            s.close(CloseReason(4002, "client bye"))
            val reason = withTimeout(10.seconds) { server.probe.closeOf(id).await() }
            assertEquals(CloseReason(4002, "client bye"), reason)
        }

    /**
     * The closing order between the two engines (RFC 6455 sections 5.5.1 and 7.1.1): the server closes the TCP connection
     * right after the closing handshake and the client follows it. A client that waits for the server's close (ours: T2,
     * 5 s) finishes its close well within that wait only when the server closed first. Ours stops waiting for the server
     * once it is closed, so its connection's release (its listener's `connectionReleased`) is awaited with the client
     * still open; `client.close()` waits for the session's transport to end. With the client's Close first and with the
     * server's.
     */
    @Test fun closingEndsWithTheServerClosingFirst() =
        interopTest {
            for (clientFirst in listOf(true, false)) {
                val released = kotlinx.coroutines.CompletableDeferred<Unit>()
                val listener =
                    object : io.kuicksilver.ktor.client.KuicksilverEventListener() {
                        override fun connectionReleased(
                            request: io.ktor.client.request.HttpRequestData,
                            protocol: io.ktor.http.HttpProtocolVersion,
                            kept: Boolean,
                        ) {
                            released.complete(Unit)
                        }
                    }
                val c = ktorClient(clientEngine, http2 = false, listener = listener)
                val started =
                    kotlin.time.TimeSource.Monotonic
                        .markNow()
                if (clientFirst) {
                    val s = c.webSocketSession(server.wsUrl("/ws/echo"))
                    s.close(CloseReason(1000, "bye"))
                } else {
                    val s = c.webSocketSession(server.wsUrl("/ws/close?code=1000&reason=bye"))
                    withTimeout(10.seconds) { s.closeReason.await() }
                }
                if (clientEngine == ClientEngine.Kuicksilver) withTimeout(10.seconds) { released.await() }
                c.close()
                withTimeout(10.seconds) { c.coroutineContext[kotlinx.coroutines.Job]!!.join() }
                val took = started.elapsedNow()
                assertTrue(took < 3.seconds, "the close took $took (client first: $clientFirst)")
            }
        }

    /**
     * permessage-deflate (RFC 7692): a client engine that negotiates extensions offers it and the server accepts it
     * (section 5: the answer's Sec-WebSocket-Extensions names it); compressible and small messages go both ways, one after
     * the other in the same window (context takeover, section 7.1.1). Ours is PerMessageDeflate, Ktor's engines use Ktor's
     * WebSocketDeflateExtension.
     */
    @Test fun permessageDeflate() =
        interopTest {
            if (!clientEngine.wsExtensions) return@interopTest
            startServer(serverEngine, tls = tls, deflate = true).use { s ->
                val c = ktorClient(clientEngine, http2 = false, deflate = true)
                try {
                    session("/ws/echo", c, s) {
                        val negotiated = call.response.headers["Sec-WebSocket-Extensions"]
                        assertNotNull(negotiated)
                        assertTrue(negotiated.startsWith("permessage-deflate"), negotiated)
                        val big = "compressible text ".repeat(4000)
                        repeat(3) {
                            send(Frame.Text(big))
                            assertEquals(big, receiveMessage())
                            send(Frame.Text("small $it"))
                            assertEquals("small $it", receiveMessage())
                        }
                    }
                } finally {
                    closeAndJoin(c) // before the server stops (stopPair)
                }
            }
        }
}

/** Closes [c] and waits for its engine's end (Ktor closes it once the client's work is over; ours then cleans up). */
internal suspend fun closeAndJoin(c: HttpClient) {
    c.close()
    withTimeout(10.seconds) { c.engine.coroutineContext[kotlinx.coroutines.Job]!!.join() }
}

/** Our client, Ktor Netty server, wss:// (HTTP/1.1 over TLS). */
internal class ClientToNettyWebSocketTest : WebSocketPairSuite(ServerEngine.Netty, ClientEngine.Kuicksilver, tls = true)

/** Our client, Ktor CIO server, ws://. */
internal class ClientToCioWebSocketTest : WebSocketPairSuite(ServerEngine.Cio, ClientEngine.Kuicksilver, tls = false)

/** Ktor CIO client, our server, ws://. */
internal class CioToServerWebSocketTest : WebSocketPairSuite(ServerEngine.Kuicksilver, ClientEngine.Cio, tls = false)

/** Ktor OkHttp client, our server, wss://. */
internal class OkHttpToServerWebSocketTest : WebSocketPairSuite(ServerEngine.Kuicksilver, ClientEngine.OkHttp, tls = true) {
    /**
     * OkHttp's WebSocket has no fragments in its API and Ktor's OkHttp engine sends each Frame as a message of its own,
     * FIN set, whatever the frame's `fin` says: the server reads the first fragment as a whole message of 1000 characters
     * (one frame). Not an error on either side, but a fragmented message cannot be sent through that engine.
     *
     * Only the first fragment is sent: the server answers it as a whole message (it would wait for the rest, and the
     * answer would never come, had the frame gone out without FIN) and then ends the session, so a second fragment sent
     * after that raced the server's Close and failed with "WebSocket session closed" on a slow host.
     */
    @Test override fun clientFragmentedMessage() =
        interopTest {
            session("/ws/assemble") {
                send(Frame.Text(false, "a".repeat(1000).encodeToByteArray()))
                assertEquals("1000:1:aaaaaaaaaaaaaaaa", receiveMessage())
            }
        }
}

/** Ktor Java client, our server, wss://. */
internal class JavaToServerWebSocketTest : WebSocketPairSuite(ServerEngine.Kuicksilver, ClientEngine.Java, tls = true) {
    /**
     * The call stays alive until the server has the reason: Ktor 3.6.1's Java engine (JavaHttpWebSocket) sends
     * INTERNAL_ERROR "Client failed" instead when the call's context is cancelled before the user's Close went out.
     */
    @Test override fun clientCloseCodeAndReason() =
        interopTest {
            val id = UUID.randomUUID().toString()
            var reason: CloseReason? = null
            client.webSocket(server.wsUrl("/ws/client-close/$id")) {
                close(CloseReason(4002, "client bye"))
                reason = withTimeout(10.seconds) { server.probe.closeOf(id).await() }
            }
            assertEquals(CloseReason(4002, "client bye"), reason)
        }
}
