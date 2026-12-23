// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.http.HttpProtocolVersion
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.engine.connector
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.network.TlsSocket
import io.kuicksilver.ktor.network.abort
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.ktor.network.tls
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration.Companion.seconds

/**
 * `tcp { maxConnections }` and `tcp { maxConnectionsPerIp }` bound the handlers with their connections: a handler that has
 * answered works on when its client is gone, and until it ends its connection keeps its slot and its place in the address
 * count, although the socket is released. Real sockets, HTTP/1.1 (cleartext and TLS) and HTTP/2.
 */
class ServerTcpSlotTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private enum class Wire { Http1, Http1Tls, Http2 }

    /** What happened on the server, in order. */
    private val events = MutableStateFlow(emptyList<String>())

    private fun note(event: String) = events.update { it + event }

    private suspend fun awaitEvent(event: String) = withTimeout(10.seconds) { events.first { event in it } }

    private val goOn = CompletableDeferred<Unit>()

    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun server(
        wire: Wire,
        limits: TcpLimitsConfig.() -> Unit,
        block: suspend (Server, Int) -> Unit,
    ) {
        val listener =
            object : KuicksilverServerEventListener() {
                override fun connectionClosed(
                    protocol: HttpProtocolVersion,
                    remote: InetSocketAddress?,
                ) = note("closed")
            }
        val server =
            kuicksilverServer(null, configure = {
                http3 { enabled = false }
                tcp(limits)
                observability { eventListener = listener }
                if (wire == Wire.Http1) {
                    connector {
                        host = "127.0.0.1"
                        port = 0
                    }
                } else {
                    tlsConnector {
                        tls { identity = ServerFixtures.identity() }
                        host = "127.0.0.1"
                        port = 0
                    }
                }
            }) {
                routing {
                    get("/work") {
                        call.respondText("done")
                        note("working")
                        try {
                            goOn.await()
                        } finally {
                            note("worked")
                        }
                    }
                    get("/next") {
                        note("next")
                        call.respondText("done")
                    }
                }
            }
        server.startSuspend(false)
        try {
            block(
                server,
                server.engine
                    .resolvedConnectors()
                    .first()
                    .port,
            )
        } finally {
            server.stop(0, 500)
        }
    }

    /**
     * Sends a GET for [path] on a connection of its own, reads the answer in full, and leaves without a word: from `/work`
     * once its handler is past its answer, since one whose client goes before the answer has ended is cancelled.
     */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    private suspend fun request(
        wire: Wire,
        port: Int,
        path: String,
    ) {
        if (wire == Wire.Http2) {
            RawH2Client.connect(port).use { raw ->
                raw.preface()
                raw.headers(1, RawH2Client.get(path))
                assertNotNull(raw.await(within = 20.seconds) { it.stream == 1 && it.endStream }, "no answer to $path")
                if (path == "/work") awaitEvent("working")
            }
            return
        }
        val selector = SelectorManager(Dispatchers.IO)
        var socket: Socket? = null
        try {
            socket = connectTcp(selector, InetSocketAddress("127.0.0.1", port))
            if (wire == Wire.Http1Tls) socket = socket.tls(ServerFixtures.clientTls())
            val output = socket.openWriteChannel(autoFlush = true)
            val input = (socket as? TlsSocket)?.openReadChannel() ?: socket.openReadChannel()
            output.writeStringUtf8("GET $path HTTP/1.1\r\nHost: server.test\r\n\r\n")
            val answer = StringBuilder()
            val b = ByteArray(8192)
            while ("done" !in answer) {
                val n = input.readOrFail(b)
                if (n < 0) fail("the connection ended before the answer to $path: $answer")
                answer.append(b.decodeToString(0, n))
            }
            if (path == "/work") awaitEvent("working")
        } finally {
            socket?.abort()
            withContext(NonCancellable) { socket?.socketContext?.join() } // released before the selector goes
            selector.close()
        }
    }

    /** With one slot, the next connection is served only once the handler of the one before it has ended. */
    @Test fun negative_aHandlerThatOutlivesItsSocketKeepsTheSlot() =
        serverTest { for (wire in Wire.entries) ServerTcpSlotTest().theSlotIsKept(wire) }

    private suspend fun theSlotIsKept(wire: Wire) =
        server(wire, { maxConnections = 1 }) { server, port ->
            request(wire, port, "/work")
            awaitEvent("working")
            withTimeout(10.seconds) { server.engine.openTcpSockets.first { it == 0 } }
            val limits = server.engine.tcpLimitsForProbe.single()
            assertEquals(1, limits.connections, "$wire: the slot was given back under a running handler")
            coroutineScope {
                val next = async(Dispatchers.IO) { request(wire, port, "/next") }
                goOn.complete(Unit)
                next.await()
            }
            assertEquals(listOf("working", "worked", "closed", "next"), events.value.take(4), "$wire")
            server.engine.awaitTcpConnections(0)
        }

    /** The same for the count of one address: it is refused while the handler runs, and served after it. */
    @Test fun negative_aHandlerThatOutlivesItsSocketKeepsTheAddressCount() =
        serverTest { for (wire in Wire.entries) ServerTcpSlotTest().theAddressCountIsKept(wire) }

    private suspend fun theAddressCountIsKept(wire: Wire) =
        server(wire, { maxConnectionsPerIp = 1 }) { server, port ->
            request(wire, port, "/work")
            awaitEvent("working")
            withTimeout(10.seconds) { server.engine.openTcpSockets.first { it == 0 } }
            assertTrue(runCatching { request(wire, port, "/next") }.isFailure, "$wire: served over the limit")
            withTimeout(10.seconds) { server.engine.refusedPerIp.first { it == 1L } }
            goOn.complete(Unit)
            server.engine.awaitTcpConnections(0)
            request(wire, port, "/next")
        }

    /** A stop past its grace period cancels the handler, and nothing keeps the slot. */
    @Test fun aStopGivesTheSlotBack() = serverTest { for (wire in Wire.entries) ServerTcpSlotTest().theStopGivesItBack(wire) }

    private suspend fun theStopGivesItBack(wire: Wire) {
        lateinit var limits: TcpLimits
        server(wire, { maxConnections = 1 }) { server, port ->
            request(wire, port, "/work")
            awaitEvent("working")
            limits = server.engine.tcpLimitsForProbe.single()
        }
        withTimeout(10.seconds) { limits.held.first { it == 0 } }
        assertTrue("worked" in events.value, "$wire")
    }
}
