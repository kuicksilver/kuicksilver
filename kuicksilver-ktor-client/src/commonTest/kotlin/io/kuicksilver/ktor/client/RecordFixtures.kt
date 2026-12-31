// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.application.install
import io.ktor.server.engine.embeddedServer
import io.ktor.server.request.receiveText
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.put
import io.ktor.server.routing.routing
import io.ktor.websocket.readText
import io.kuicksilver.ktor.server.webTransport
import io.kuicksilver.quic.AdmissionDecision
import io.kuicksilver.quic.ConnectionAdmission
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.tls.EchServerKeys
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.concurrent.atomics.update
import io.ktor.server.websocket.webSocket as serverWebSocket
import io.kuicksilver.ktor.server.Kuicksilver as KuicksilverServer

// Servers for the tests of HTTPS records and ECH (ClientEchTest, ConnectionPlanTest).

/** The server names the server's ClientHellos carried, in order. */
internal class Names {
    private val lock = Mutex()
    private val seen = ArrayList<String?>()

    suspend fun add(name: String?) = lock.withLock { seen += name }

    suspend fun all(): List<String?> = lock.withLock { seen.toList() }

    suspend fun clear() = lock.withLock { seen.clear() }
}

/**
 * The QUIC sockets of one client ([open] is its `endpointIoForTest`), and an [admission] that lets a server take these only.
 * Every test process of the machine gets its ports from one sequence, so a server can come up on a port that another process
 * still sends an Initial to; one to an address has no server name and reads as this client's leak of it. A stranger is told by
 * its port, never by what it sent: whatever this client sends is recorded.
 */
@OptIn(ExperimentalAtomicApi::class)
internal class OwnSockets {
    private val ports = AtomicReference(emptySet<Int>())

    /** Completes with the first Initial that was not this client's. */
    val stranger = CompletableDeferred<InetSocketAddress>()

    suspend fun open(local: InetSocketAddress): DatagramIo =
        DatagramIo.open(local).also { io -> ports.update { it + io.localAddress.port } }

    val admission =
        ConnectionAdmission { a ->
            if (a.remote.port in ports.load()) {
                ConnectionAdmission.default().admit(a)
            } else {
                stranger.complete(a.remote)
                AdmissionDecision.Drop
            }
        }
}

/** A Kuicksilver server (TLS and HTTP/3 on one port) with [keys], answering "ok" and counting the requests in [hits]. */
@OptIn(ExperimentalAtomicApi::class)
internal suspend fun echServer(
    keys: EchServerKeys?,
    names: Names,
    hits: AtomicInt = AtomicInt(0),
    onHello: suspend (String?) -> Unit = {},
    earlyData: Boolean = false,
    webTransport: Boolean = false,
    // an echo WebSocket at /ws; overHttp3 false: SETTINGS without enable_connect_protocol (RFC 9220)
    webSocket: Boolean = false,
    overHttp3: Boolean = true,
    // the origin field and the :authority host of each WebTransport CONNECT
    wtSeen: (origin: String?, authority: String) -> Unit = { _, _ -> },
    // the responses over TCP announce this server's HTTP/3
    altSvc: Boolean = true,
    // what the server proves itself with; the default covers the origin's name and the public_name
    identity: () -> io.kuicksilver.tls.TlsIdentity = ClientFixtures::identity,
    // which QUIC clients it takes ([OwnSockets])
    admission: ConnectionAdmission = ConnectionAdmission.default(),
): Pair<TestServer, Int> {
    val server =
        embeddedServer(KuicksilverServer, configure = {
            http3 {
                this.altSvc = altSvc
                endpoint { this.admission = admission }
                earlyData { enabled = earlyData }
                if (webTransport) this.webTransport { enabled = true }
            }
            webSockets { this.overHttp3 = overHttp3 }
            tlsConnector {
                tls { this.identity = identity() }
                host = "127.0.0.1"
                port = 0
                tls { echKeys = keys }
                tls {
                    sniSelector = { hello ->
                        names.add(hello.serverName)
                        onHello(hello.serverName)
                        // the one certificate covers the inner name and the public_name (RFC 9849 section 6.1.7)
                        io.kuicksilver.tls.ServerTlsOverride(identity())
                    }
                }
            }
        }) {
            if (webSocket) install(io.ktor.server.websocket.WebSockets)
            routing {
                get("/") {
                    hits.incrementAndFetch()
                    call.respondText("ok")
                }
                // the request methods of ConnectionPlanTest's rows that are not idempotent or not replayable
                post("/") {
                    call.receiveText()
                    hits.incrementAndFetch()
                    call.respondText("ok")
                }
                put("/") {
                    call.receiveText()
                    hits.incrementAndFetch()
                    call.respondText("ok")
                }
                if (webTransport) {
                    webTransport("/wt", checkOrigin = { origin, call ->
                        wtSeen(origin, call.request.local.serverHost)
                        true
                    }) { session -> session.closed.await() }
                }
                if (webSocket) {
                    serverWebSocket("/ws") {
                        for (f in incoming) {
                            if (f is io.ktor.websocket.Frame.Text) {
                                send(
                                    io.ktor.websocket.Frame
                                        .Text(f.readText()),
                                )
                            }
                        }
                    }
                }
            }
        }
    server.startSuspend(false)
    return server to
        server.engine
            .resolvedConnectors()
            .first()
            .port
}

/**
 * A bare QUIC server on loopback offering [alpn], with the test certificate; nothing serves its connections. With
 * [acceptEarlyData] it issues session tickets (a QUIC server issues them only when it accepts 0-RTT).
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal suspend fun quicServer(
    alpn: String,
    admission: io.kuicksilver.quic.ConnectionAdmission =
        io.kuicksilver.quic.ConnectionAdmission
            .default(),
    acceptEarlyData: Boolean = false,
    port: Int = 0,
): io.kuicksilver.quic.QuicEndpoint =
    io.kuicksilver.quic.QuicEndpoint.bind(
        InetSocketAddress("127.0.0.1", port),
        io.kuicksilver.quic.QuicEndpointConfig
            .Builder()
            .apply {
                server =
                    io.kuicksilver.quic.QuicServerConfig
                        .Builder(
                            io.kuicksilver.tls.tlsConfig(io.kuicksilver.tls.TlsRole.Server) {
                                this.alpn = kotlin.collections.listOf(alpn)
                                identity = ClientFixtures.identity()
                            },
                        ).apply { this.acceptEarlyData = acceptEarlyData }
                        .build()
                this.admission = admission
            }.build(),
    )
