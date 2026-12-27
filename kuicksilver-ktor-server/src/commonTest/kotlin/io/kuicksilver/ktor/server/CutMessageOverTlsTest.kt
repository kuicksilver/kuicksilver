// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.DelicateKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.client.HttpClient
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.request.preparePost
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.Headers
import io.ktor.http.HttpHeaders
import io.ktor.http.content.OutgoingContent
import io.ktor.http.websocket.websocketServerAccept
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.Application
import io.ktor.server.application.install
import io.ktor.server.request.header
import io.ktor.server.request.receiveChannel
import io.ktor.server.response.respond
import io.ktor.server.response.respondBytesWriter
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.cancel
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import io.ktor.websocket.DefaultWebSocketSession
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.ktor.network.engineSelector
import io.kuicksilver.ktor.network.tls
import io.kuicksilver.native.KslConst
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.TlsIdentity
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.TlsVersions
import io.kuicksilver.tls.TrustConfig
import io.kuicksilver.tls.VerifyResult
import io.kuicksilver.tls.tlsConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Job
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import kotlin.coroutines.CoroutineContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import io.ktor.server.websocket.WebSockets as ServerWebSockets
import io.ktor.server.websocket.webSocket as serverWebSocket
import io.kuicksilver.ktor.client.Kuicksilver as KuicksilverClient

/** Half a WebSocket frame's payload, in octets. */
private const val HALF = 50

/**
 * A message the application cut, between our two engines over TLS 1.3 and TLS 1.2: the side that cut it ends TLS with an error
 * alert or, where OpenSSL has none to send (a TLS 1.3 client, a TLS 1.2 server), with close_notify (RFC 9846 section 6.1), and
 * its peer reports the message as failed after either: by its own framing (a chunked body without its last chunk, one shorter
 * than its Content-Length, RFC 9112 section 8; a reset HTTP/2 stream; half a WebSocket frame), not by the end of TLS.
 */
class CutMessageOverTlsTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val versions = listOf(KslConst.TLS1_2, KslConst.TLS1_3)

    /** For the relay's certificate, which names server.test and has no anchor. */
    private val anyChain = TrustConfig.ExpectedName("server.test", TrustConfig.Custom { chain, _, _ -> VerifyResult.Accepted(chain) })

    private fun client(h2: Boolean) =
        HttpClient(KuicksilverClient) {
            expectSuccess = false
            install(WebSockets)
            engine {
                tls { trust = anyChain }
                http2 { enabled = h2 }
                http3 { enabled = false }
            }
        }

    /** [block] with a client whose requests to the given address reach [module]'s server over TLS of each version. */
    private fun overEachVersion(
        h2: Boolean = false,
        module: Application.() -> Unit,
        block: suspend (HttpClient, String, TlsVersionRelay, Int) -> Unit,
    ) = serverTest {
        for (version in versions) {
            val (server, port) =
                tlsServer(
                    configure = {
                        http3 { enabled = false }
                    },
                    connector = {
                        allowMisdirectedHosts = true // the client dials the relay's address, which the certificate does not name
                        tls {
                            versions = TlsVersions.Tls12And13
                            identity = TlsIdentity.fromDer(listOf(RsaTestCert.leaf), RsaTestCert.key.copyOf())
                        }
                    },
                    log = CapturedLog(),
                    module = module,
                )
            try {
                TlsVersionRelay.with(version, port, if (h2) "h2" else "http/1.1") { relay ->
                    client(h2).use { block(it, "https://127.0.0.1:${relay.port}", relay, version) }
                }
            } finally {
                server.stop(100, 500)
            }
        }
    }

    /** The failure of a read of [this] to its end; null when it ended whole. */
    private suspend fun ByteReadChannel.failureAtItsEnd(): Throwable? =
        runCatching { withTimeout(20.seconds) { while (readOrFail(ByteArray(1024)) >= 0) continue } }.exceptionOrNull()

    private fun cutResponse(
        length: Long?,
        h2: Boolean = false,
    ) {
        val read = List(versions.size) { CompletableDeferred<Unit>() }
        var calls = 0
        overEachVersion(h2, {
            routing {
                post("/") {
                    val seen = read[calls++]
                    call.respondBytesWriter(contentLength = length) {
                        writeFully(ByteArray(100))
                        flush()
                        seen.await()
                        throw IOException("the handler failed")
                    }
                }
            }
        }) { client, url, relay, version ->
            client.preparePost(url).execute { response ->
                assertEquals(200, response.status.value)
                val body = response.bodyAsChannel()
                body.readOrFail(ByteArray(1))
                read[versions.indexOf(version)].complete(Unit)
                val failure = body.failureAtItsEnd()
                assertNotNull(failure, "a cut response read as whole over ${version.toString(16)}")
            }
            if (!h2) assertEquals(if (version == KslConst.TLS1_3) "alert 80" else "close_notify", relay.serverSaid())
        }
    }

    @Test fun negative_aCutChunkedResponseFailsAtTheClient() = cutResponse(length = null)

    @Test fun negative_aResponseCutShortOfItsLengthFailsAtTheClient() = cutResponse(length = 1000)

    @Test fun negative_aCutHttp2ResponseFailsAtTheClient() = cutResponse(length = null, h2 = true)

    /** The request's body: 100 bytes, then [cut] once the server has read some of them. */
    private class CutBody(
        override val contentLength: Long?,
        private val cut: suspend () -> Nothing,
    ) : OutgoingContent.WriteChannelContent() {
        override suspend fun writeTo(channel: ByteWriteChannel) {
            channel.writeFully(ByteArray(100))
            channel.flush()
            cut()
        }
    }

    private fun cutRequest(
        length: Long?,
        h2: Boolean = false,
        cancelled: Boolean = false,
    ) {
        val began = List(versions.size) { CompletableDeferred<Unit>() }
        val ended = List(versions.size) { CompletableDeferred<Throwable?>() }
        var calls = 0
        overEachVersion(h2, {
            routing {
                post("/") {
                    val n = calls++
                    val body = call.receiveChannel()
                    body.readOrFail(ByteArray(1))
                    began[n].complete(Unit)
                    ended[n].complete(body.failureAtItsEnd())
                    call.respondText("read")
                }
            }
        }) { client, url, relay, version ->
            val n = versions.indexOf(version)
            val body =
                CutBody(length) {
                    began[n].await()
                    if (cancelled) awaitCancellation()
                    throw IOException("the body's source failed")
                }
            coroutineScope {
                val call: Job = launch { runCatching { client.preparePost(url) { setBody(body) }.execute { } } }
                withTimeout(20.seconds) { began[n].await() }
                if (cancelled) call.cancelAndJoin()
                assertNotNull(withTimeout(20.seconds) { ended[n].await() }, "a cut request read as whole over ${version.toString(16)}")
                withTimeout(20.seconds) { call.join() }
            }
            if (!h2) assertEquals(if (version == KslConst.TLS1_2) "alert 80" else "close_notify", relay.clientSaid())
        }
    }

    @Test fun negative_aCutChunkedRequestFailsAtTheServer() = cutRequest(length = null)

    @Test fun negative_aRequestCutShortOfItsLengthFailsAtTheServer() = cutRequest(length = 1000)

    @Test fun negative_aCancelledRequestFailsAtTheServer() = cutRequest(length = null, cancelled = true)

    @Test fun negative_aCutHttp2RequestFailsAtTheServer() = cutRequest(length = null, h2 = true)

    /**
     * A handler that answers a WebSocket's handshake, writes half a frame and fails once [arrived] returned: what the engine has not
     * sent by then would be dropped, on a slow host the answer to the handshake too.
     */
    private class HalfAFrame(
        private val key: String,
        private val arrived: suspend () -> Unit,
    ) : OutgoingContent.ProtocolUpgrade() {
        override val headers: Headers =
            Headers.build {
                append(HttpHeaders.Upgrade, "websocket")
                append(HttpHeaders.Connection, "Upgrade")
                append(HttpHeaders.SecWebSocketAccept, websocketServerAccept(key))
            }

        override suspend fun upgrade(
            input: ByteReadChannel,
            output: ByteWriteChannel,
            engineContext: CoroutineContext,
            userContext: CoroutineContext,
        ): Job {
            // a final binary frame of 100 bytes
            output.writeFully(byteArrayOf(0x82.toByte(), 100) + ByteArray(HALF) { TlsVersionRelay.MARK })
            output.flush()
            arrived()
            throw IOException("the session failed inside its frame")
        }
    }

    @Test fun negative_aWebSocketCutInsideAFrameFailsAtTheClient() {
        val relays = versions.associateWith { CompletableDeferred<TlsVersionRelay>() }
        var calls = 0
        overEachVersion(module = {
            routing {
                get("/ws") {
                    val relay = relays.getValue(versions[calls++]).await()
                    val key = assertNotNull(call.request.header(HttpHeaders.SecWebSocketKey))
                    call.respond(HalfAFrame(key) { relay.awaitMarksOfServer(HALF) })
                }
            }
        }) { client, url, relay, version ->
            relays.getValue(version).complete(relay)
            val session = CompletableDeferred<Job>()
            val failure =
                runCatching {
                    client.webSocket(url.replace("https", "wss") + "/ws") {
                        session.complete(coroutineContext.job)
                        withTimeout(20.seconds) { assertCut(version) }
                        throw IOException("the session was cut") // it ends as the application's failure
                    }
                }.exceptionOrNull()
            if (failure !is IOException) throw assertNotNull(failure)
            assertTrue(session.isCompleted, "the call failed before its session: ${failure.stackTraceToString()}")
            val job = session.await()
            // its close wait, before the client's close
            assertNotNull(
                withTimeoutOrNull(20.seconds) { job.join() },
                "the session did not end: $job, its children ${job.children.toList()}, the client's ${client.coroutineContext.job.children.toList()}",
            )
            assertEquals(if (version == KslConst.TLS1_3) "alert 80" else "close_notify", relay.serverSaid())
        }
    }

    /** [this] ends without a frame and without the peer's Close (RFC 6455 section 7.1.5: 1006, or no reason at all). */
    private suspend fun DefaultWebSocketSession.assertCut(version: Int) {
        val frame = runCatching { incoming.receiveCatching().getOrNull() }.getOrNull()
        assertNull(frame, "half a frame was delivered over ${version.toString(16)}")
        val code = runCatching { closeReason.await() }.getOrNull()?.code
        assertTrue(code == null || code == CLOSED_ABNORMALLY, "the session ended in order over ${version.toString(16)}: $code")
    }

    @Test fun negative_aWebSocketCutInsideAFrameFailsAtTheServer() {
        val ended = List(versions.size) { CompletableDeferred<Result<Unit>>() }
        var calls = 0
        overEachVersion(module = {
            install(ServerWebSockets)
            routing {
                serverWebSocket("/ws") {
                    val n = calls++
                    ended[n].complete(runCatching { assertCut(versions[n]) })
                }
            }
        }) { _, _, relay, version ->
            val selector = engineSelector(Dispatchers.IO)
            try {
                val config =
                    tlsConfig(TlsRole.Client) {
                        alpn = listOf("http/1.1")
                        serverName = "server.test"
                        trust = anyChain
                        versions = TlsVersions.Tls12And13
                    }
                val socket = connectTcp(selector, InetSocketAddress("127.0.0.1", relay.port)).tls(config)
                try {
                    val output = socket.openWriteChannel()
                    val input = socket.openReadChannel()
                    output.writeStringUtf8(
                        "GET /ws HTTP/1.1\r\nHost: server.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                            "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
                    )
                    // a final masked binary frame of 100 bytes, half of it
                    output.writeFully(byteArrayOf(0x82.toByte(), (0x80 or 100).toByte(), 1, 2, 3, 4) + ByteArray(50))
                    output.flush()
                    input.readOrFail(ByteArray(1)) // the 101: the session runs
                    output.cancel(IOException("the application cut its frame"))
                    withTimeout(20.seconds) { ended[versions.indexOf(version)].await() }.getOrThrow()
                    assertEquals(if (version == KslConst.TLS1_2) "alert 80" else "close_notify", relay.clientSaid())
                } finally {
                    socket.close()
                }
            } finally {
                selector.close()
            }
        }
    }

    private companion object {
        const val CLOSED_ABNORMALLY: Short = 1006
    }
}
