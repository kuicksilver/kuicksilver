// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.ipLiteral
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** 0-RTT and the address race (RFC 8305) of a name whose first address never answers QUIC, as on a host without IPv6. */
class ClientEarlyDataAddressTest {
    private val loopback6 = TcpAddress(ByteArray(16).also { it[15] = 1 }, 0)
    private val loopback4 = TcpAddress(byteArrayOf(127, 0, 0, 1), 0)

    /**
     * A server on 127.0.0.1 and a socket that swallows everything on ::1 at the same port, a name that has both addresses,
     * and an `H3Only` client with 0-RTT whose first connection got a ticket and is closed. [tried] is every address a
     * connection attempt went to, in order.
     */
    private fun resumedBehindASilentAddress(block: suspend (HttpClient, String, tried: MutableList<String>) -> Unit) =
        h3Test {
            if (!ipv6LoopbackAvailable()) return@h3Test skipTest("no IPv6 loopback")
            val (server, silent, port) =
                bindOnSamePort(
                    { p ->
                        testServer(port = p, configure = { http3 { earlyData { enabled = true } } }) {
                            routing { get("/") { call.respondText("ok") } }
                        }.let { (s, bound) -> s to bound }
                    },
                    { it.stop(100, 500) },
                    { p -> DatagramIo.open(InetSocketAddress("::1", p)).let { it to it.localAddress.port } },
                    { it.close() },
                )
            val tried = ArrayList<String>()
            try {
                testClient(Http3Discovery.H3Only, engine = {
                    connectTimeout = 5.seconds
                    http3 { earlyData { enabled = true } }
                    familyResolverForTest = { _, v6 -> listOf(if (v6) loopback6 else loopback4) }
                }).use { c ->
                    val pool = (c.engine as KuicksilverEngine).h3
                    pool.endpointChosenForTest = { remote, _ -> tried += remote.ipLiteral() }
                    val url = "https://server.test:$port/"
                    repeat(2) { assertEquals("ok", c.get(url).bodyAsText()) } // the ticket arrives meanwhile
                    assertEquals(listOf("::1", "127.0.0.1"), tried)
                    assertTrue(pool.ticketsForTest() > 0, "no ticket to resume with")
                    pool.dropConnectionsForTest().forEach { it.close() }
                    tried.clear()
                    block(c, url, tried)
                }
            } finally {
                silent.close()
                server.stop(100, 500)
            }
        }

    /** The resumed connection goes to the address the first one completed its handshake with, and its request goes early. */
    @Test fun aResumedConnectionGoesToTheAddressThatAnswered() =
        resumedBehindASilentAddress { c, url, tried ->
            val r = c.get(url)
            assertEquals(HttpProtocolVersion.HTTP_3_0, r.version)
            assertEquals("ok", r.bodyAsText())
            assertEquals(listOf("127.0.0.1"), tried)
            val conn = (c.engine as KuicksilverEngine).h3.connectionsForTest().single()
            conn.quic.awaitHandshake()
            assertEquals(true, conn.quic.earlyDataAccepted, "resumed with 0-RTT")
        }

    /**
     * What was learned on one network says nothing about the next (RFC 8305 section 4, MUST NOT): the addresses race again,
     * and the resumed connection to the first one, which never answers, holds no request although it could send 0-RTT.
     */
    @Test fun negative_aNewNetworkTrustsNoAddressBeforeItAnswered() =
        resumedBehindASilentAddress { c, url, tried ->
            val pool = (c.engine as KuicksilverEngine).h3
            pool.clearResumptionBackoff(null) // what the engine calls on a network change
            assertEquals("ok", c.get(url).bodyAsText())
            assertEquals(listOf("::1", "127.0.0.1"), tried)
            assertTrue(
                pool
                    .connectionsForTest()
                    .single()
                    .quic.isHandshakeComplete,
                "handed out before its handshake",
            )
        }

    /**
     * An address that answered and then went silent costs the requests of one setup: its 0-RTT connection fails at the
     * connect timeout, and the next setup races the addresses again instead of trusting it.
     */
    @Test fun negative_anAddressThatStoppedAnsweringIsRacedAgain() =
        resumedBehindASilentAddress { c, url, tried ->
            val pool = (c.engine as KuicksilverEngine).h3
            pool.trustForTest(loopback6.withPort(url.substringAfterLast(':').removeSuffix("/").toInt()))
            assertFails { c.get(url) }
            assertEquals(listOf("::1"), tried, "the address that answered goes early, alone")
            tried.clear()
            assertEquals("ok", c.get(url).bodyAsText())
            assertEquals(listOf("::1", "127.0.0.1"), tried)
        }

    /** Repeated reconnects keep going to the address that answers, early each time. */
    @Test fun everyReconnectGoesEarly() =
        resumedBehindASilentAddress { c, url, tried ->
            val pool = (c.engine as KuicksilverEngine).h3
            repeat(3) {
                repeat(2) { assertEquals("ok", c.get(url).bodyAsText()) }
                val conn = pool.connectionsForTest().single()
                conn.quic.awaitHandshake()
                assertEquals(true, conn.quic.earlyDataAccepted, "reconnect $it")
                pool.dropConnectionsForTest().forEach { it.close() }
            }
            assertEquals(List(3) { "127.0.0.1" }, tried)
        }

    /** A call cancelled while its resumed attempt waits for the silent address's handshake leaves no connection behind. */
    @Test fun negative_aCallCancelledDuringTheRaceLeavesNoConnection() =
        resumedBehindASilentAddress { c, url, tried ->
            val pool = (c.engine as KuicksilverEngine).h3
            pool.clearResumptionBackoff(null)
            val attempted = CompletableDeferred<Unit>()
            pool.endpointChosenForTest = { remote, _ ->
                tried += remote.ipLiteral()
                attempted.complete(Unit)
            }
            coroutineScope {
                val call = launch { c.get(url) }
                attempted.await()
                call.cancelAndJoin()
            }
            assertEquals(emptyList(), pool.connectionsForTest())
            assertEquals("ok", c.get(url).bodyAsText()) // the next call sets up its own
        }
}
