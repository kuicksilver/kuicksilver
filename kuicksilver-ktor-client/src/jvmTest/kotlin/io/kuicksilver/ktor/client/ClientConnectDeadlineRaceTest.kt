// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.server.application.install
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.server.websocket.webSocket
import io.ktor.websocket.close
import io.kuicksilver.ktor.client.dns.SvcbRecord
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.native.KslLoader
import io.kuicksilver.testkit.SteppedTestScope
import io.kuicksilver.testkit.steppedTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.seconds

/**
 * What a request got as its connect timeout fires is kept: HTTPS records read then, the upgrade decided from them, a
 * connection obtained, the WebSocket's addresses, an HTTP/3 connection made. The timeout lands on another thread after the
 * step returned, before the timeout's scope completed; before, the request failed or went on without what it had. Each
 * hook is the engine's (per instance) and holds the step's thread until the connect timeout cancelled it
 * ([asDeadlineFires]). The clock stands still from then on: what the request still does needs none of its connect time.
 */
class ClientConnectDeadlineRaceTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun race(attempt: suspend SteppedTestScope.(hold: suspend () -> Unit) -> Unit) =
        steppedTest { asDeadlineFires(CONNECT_TIMEOUT) { hold -> attempt(hold) }.getOrThrow() }

    private fun engine(c: HttpClient) = c.engine as KuicksilverEngine

    private fun rec(
        owner: String,
        port: Int?,
        vararg alpn: String,
    ) = SvcbRecord(1, ".", alpn.toList(), false, port, emptyList(), emptyList(), 300, owner)

    /** RFC 9460 section 9.5: an upgrade decided from records read as the connect timeout fires is the 307. */
    @Test fun negative_anUpgradeDecidedAsTheConnectTimeoutFiresIsThe307() =
        race { hold ->
            Tripwire().use { origin ->
                testClient(Http3Discovery.Auto, engine = {
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                    seamsForTest = seams
                    connectTimeout = CONNECT_TIMEOUT
                    network { httpsRecords = HttpsRecordsForTest { n -> listOf(rec(n, null, "h2")) } }
                }, block = { followRedirects = false }).use { c ->
                    engine(c).httpsResolvedForTest = hold
                    // before: not upgraded, the request went to the plain origin
                    assertEquals(307, c.get("http://server.test:${origin.port}/").status.value)
                    assertEquals(0, origin.hits.get(), "the plain origin was not asked")
                }
            }
        }

    /** HTTPS records read as the connect timeout fires are the resolution: the request goes to the endpoint they name. */
    @Test fun negative_recordsReadAsTheConnectTimeoutFiresAreTheResolution() =
        race { hold ->
            val (server, port) = testServer(configure = { http3 { enabled = false } }) { routing { get("/") { call.respondText("ok") } } }
            try {
                Tripwire().use { origin ->
                    testClient(Http3Discovery.Auto, engine = {
                        resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                        seamsForTest = seams
                        connectTimeout = CONNECT_TIMEOUT
                        // the origin's own port is a tripwire; the record's endpoint is the server
                        network { httpsRecords = HttpsRecordsForTest { n -> listOf(rec(n, port, "http/1.1")) } }
                    }).use { c ->
                        engine(c).httpsResolvedForTest = hold
                        assertEquals("ok", c.get("https://server.test:${origin.port}/").bodyAsText())
                        assertEquals(0, origin.hits.get(), "the origin's own port was not tried")
                    }
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /** An HTTP/1.1 connection obtained as the connect timeout fires is the request's, not a ConnectTimeoutException. */
    @Test fun negative_aConnectionObtainedAsTheConnectTimeoutFiresIsUsed() =
        race { hold ->
            val (server, port) = testServer(plain = true) { routing { get("/") { call.respondText("ok") } } }
            try {
                testClient(engine = {
                    seamsForTest = seams
                    connectTimeout = CONNECT_TIMEOUT
                }).use { c ->
                    engine(c).h1.obtainedForTest = hold
                    assertEquals("ok", c.get("http://127.0.0.1:$port/").bodyAsText())
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /**
     * A WebSocket's addresses resolved as the connect timeout fires are its addresses: it goes on to the connection the pool
     * holds, not a ConnectTimeoutException. That connection is an earlier request's HTTP/2 connection, whose server allows
     * Extended CONNECT (RFC 8441): taken at once, it needs nothing of the timeout, all of which the resolution used. An
     * HTTP/1.1 WebSocket would not do: its route (`ws://`) never holds an idle connection, so it dials, and a dial within
     * the 1 ms left succeeded only where loopback connects that fast (macOS, not Linux or Windows).
     */
    @Test fun negative_aWebSocketsAddressesResolvedAsTheConnectTimeoutFiresAreUsed() =
        race { hold ->
            val (server, port) =
                testServer(configure = {
                    http2 { enabled = true }
                    http3 { enabled = false }
                }) {
                    install(io.ktor.server.websocket.WebSockets)
                    routing {
                        get("/") { call.respondText("ok") }
                        webSocket("/ws") { close() }
                    }
                }
            try {
                testClient(engine = {
                    seamsForTest = seams
                    connectTimeout = CONNECT_TIMEOUT
                    resolverForTest = { _, p -> listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), p)) }
                }, block = { install(WebSockets) }).use { c ->
                    // the pooled connection is taken without suspending only while it is not quiet long enough for a health
                    // PING (h2HealthAfterIdleMillis, 10 s, which the connect timeout passes): it is off here, a suspending
                    // PING would need time the resolution left none of
                    engine(c).h1.h2HealthAfterIdleMillis = Long.MAX_VALUE
                    // an HTTP/2 connection in the pool, its SETTINGS (Extended CONNECT allowed) received
                    assertEquals(HttpProtocolVersion.HTTP_2_0, c.get("https://server.test:$port/").version)
                    engine(c).h1.remoteHostsForTest = hold
                    c.webSocket("wss://server.test:$port/ws") {
                        assertEquals(HttpProtocolVersion.HTTP_2_0, call.response.version, "on the pooled HTTP/2 connection")
                    }
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }

    /** An HTTP/3 connection the race made as the connect timeout fires is the connection, not closed and failed. */
    @Test fun negative_anH3ConnectionMadeAsTheConnectTimeoutFiresIsUsed() {
        if (!quicServerExpected) return skipTest("no QUIC server is declared for this platform (quicServerExpected)")
        race { hold ->
            val (server, port) = testServer { routing { get("/") { call.respondText("v=${call.request.local.version}") } } }
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    seamsForTest = seams
                    connectTimeout = CONNECT_TIMEOUT
                }).use { c ->
                    engine(c).h3.setupMadeForTest = hold
                    val r = c.get("https://127.0.0.1:$port/")
                    assertEquals(HttpProtocolVersion.HTTP_3_0, r.version)
                }
            } finally {
                server.stopSuspend(0, 0)
            }
        }
    }

    private companion object {
        val CONNECT_TIMEOUT = 10.seconds
    }
}
