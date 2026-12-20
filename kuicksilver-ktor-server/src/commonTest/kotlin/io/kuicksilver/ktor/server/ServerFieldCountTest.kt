// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.Application
import io.ktor.server.request.header
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.runtime.H2ClientConnection
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.http3Request
import io.kuicksilver.ktor.network.connectTcp
import io.kuicksilver.ktor.network.tls
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.coroutineScope
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration

/**
 * One field-line limit on every protocol: an HTTP/2 or HTTP/3 request whose header section has more fields than
 * `http2 { maxFieldLines }` / `http3 { maxFieldLines }` (100 by default, as `http1 { maxFieldLines }`) gets 431 on its
 * stream before the application sees it (RFC 9113 section 10.5.1, RFC 9114 section 4.2.2, RFC 9110 section 5.4), and the
 * connection serves the next request. Split `cookie` fields count as the one field they are joined into.
 */
class ServerFieldCountTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private var calls = 0

    private val routes: Application.() -> Unit = {
        routing {
            get("/") {
                calls++
                call.respondText("cookie=${call.request.header("cookie")?.length ?: -1}")
            }
        }
    }

    private fun fields(n: Int): List<Pair<String, String>> = (0 until n).map { "x-f$it" to "v" }

    /** The statuses of one GET per entry of [requests] on one HTTP/2 connection, which must still serve them all. */
    private suspend fun h2Statuses(
        port: Int,
        requests: List<List<Pair<String, String>>>,
    ): List<Int> {
        val selector = SelectorManager(Dispatchers.IO)
        try {
            val t = connectTcp(selector, InetSocketAddress("127.0.0.1", port)).tls(ServerFixtures.clientTls(alpn = listOf("h2")))
            assertEquals("h2", t.negotiatedAlpn)
            return coroutineScope {
                val c =
                    H2ClientConnection.start(
                        t.openReadChannel(),
                        t.openWriteChannel(),
                        Http2Settings.Default,
                        this,
                        Duration.INFINITE,
                        { t.close() },
                    )
                val out =
                    requests.map { f ->
                        assertTrue(c.tryReserve())
                        val st = c.open("GET", "https", "server.test", "/", f, endStream = true)
                        try {
                            st.response().status
                        } finally {
                            st.release()
                        }
                    }
                assertTrue(c.isUsable, "the connection still serves requests")
                c.abort(kotlinx.io.IOException("done"))
                out
            }
        } finally {
            selector.close()
        }
    }

    @Test fun negative_h2HeaderSectionOverTheFieldLimitGets431() =
        serverTest {
            val (server, port) = h2TlsServer(module = routes)
            try {
                // 100 fields are served, 101 are not; the 200 after the 431 shows the connection goes on
                assertEquals(listOf(200, 431, 200), h2Statuses(port, listOf(fields(100), fields(101), fields(3))))
                assertEquals(2, calls, "the application saw a refused request")
            } finally {
                server.stopSuspend(0, 1000)
            }
        }

    @Test fun negative_h2ConfiguredLimitAndCookieCrumbsCountAsOne() =
        serverTest {
            val (server, port) = h2TlsServer(configure = { http2 { maxFieldLines = 5 } }, module = routes)
            try {
                // 4 fields and 200 cookie crumbs are 5 lines (the crumbs are one cookie field); 6 fields are refused
                val crumbs = fields(4) + (0 until 200).map { "cookie" to "c$it=1" }
                assertEquals(listOf(200, 431), h2Statuses(port, listOf(crumbs, fields(6))))
                assertEquals(1, calls)
            } finally {
                server.stopSuspend(0, 1000)
            }
        }

    @Test fun negative_h3HeaderSectionOverTheFieldLimitGets431() =
        h3ServerTest {
            val (server, port) = tlsServer(configure = { http3 { maxFieldLines = 5 } }, module = routes)
            try {
                val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                try {
                    val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                    try {
                        suspend fun status(f: List<Pair<String, String>>): Int {
                            val r = c.request(http3Request("GET", "server.test", "/") { headers = Http3Headers(f) })
                            r.body.readFullBody()
                            return r.status
                        }
                        assertEquals(200, status(fields(5)), "at the limit")
                        val refused = c.request(http3Request("GET", "server.test", "/") { headers = Http3Headers(fields(6)) })
                        assertEquals(431, refused.status)
                        assertTrue(refused.headers["date"] != null, "RFC 9110 section 6.6.1: Date on a 4xx")
                        refused.body.readFullBody()
                        assertEquals(200, status(fields(4) + (0 until 200).map { "cookie" to "c$it=1" }), "crumbs are one field")
                        assertEquals(2, calls, "the application saw a refused request")
                    } finally {
                        c.close()
                    }
                } finally {
                    ep.close()
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** The count itself: pseudo-header fields are the caller's to leave out; cookie crumbs are one line, wherever they are. */
    @Test fun fieldLineCountCountsCookieCrumbsOnce() {
        assertEquals(0, fieldLineCount(emptyList()))
        assertEquals(1, fieldLineCount(listOf("cookie" to "a=1")))
        assertEquals(1, fieldLineCount(listOf("cookie" to "a=1", "cookie" to "b=2")))
        assertEquals(3, fieldLineCount(listOf("cookie" to "a=1", "a" to "1", "cookie" to "b=2", "b" to "2")))
        assertEquals(2, fieldLineCount(listOf("a" to "1", "a" to "2")), "repeated names are lines of their own")
    }
}
