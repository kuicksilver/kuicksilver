// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.http3.runtime

import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.http3.acceptWebTransport
import io.kuicksilver.http3.connectUdp
import io.kuicksilver.http3.connectudp.proxySettings
import io.kuicksilver.http3.connectudp.template
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.useScoped
import io.kuicksilver.http3.webTransport
import io.kuicksilver.http3.webtransport.wtOn
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.async
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * RFC 9204 section 7.1.3: a field line marked never-indexed keeps the 'N' bit through the calls that add fields of their own
 * to the caller's section (CONNECT-UDP, WebTransport), named by the caller or received so from a peer.
 */
class NeverIndexedForwardingTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val named = Http3Headers.of("x-token" to "s3cret", "x-plain" to "1").withNeverIndexed("X-Token")
    private val received = Http3Headers.of("x-token" to "s3cret", "x-plain" to "1").withReceivedNeverIndexed(listOf("x-token" to "s3cret"))
    private val marked = listOf("x-token" to "s3cret")

    private suspend fun connectUdpRequest(headers: Http3Headers): Http3ServerRequest =
        H3Pair.open(serverSettings = proxySettings).useScoped { p ->
            val request =
                async {
                    p.server.acceptRequest().also { it.acceptConnect(Http3Headers.of("capsule-protocol" to "?1")) }
                }
            val tunnel = p.client.connectUdp(template, "192.0.2.50", 5000, headers)
            request.await().also { tunnel.stream.stream.reset(0x10c) }
        }

    @Test fun connectUdpKeepsTheMarks() =
        h3Test {
            for (h in listOf(named, received)) {
                val r = connectUdpRequest(h)
                assertEquals(marked, r.headers.neverIndexed)
                assertEquals("1", r.headers["x-plain"])
                assertEquals(listOf("?1"), r.headers.getAll("capsule-protocol"))
            }
            assertEquals(emptyList(), connectUdpRequest(Http3Headers.of("x-token" to "s3cret")).headers.neverIndexed)
        }

    @Test fun webTransportKeepsTheMarksOnRequestAndResponse() =
        h3Test {
            for (h in listOf(named, received)) {
                H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                    val accepted =
                        async {
                            val r = p.server.acceptRequest()
                            r.acceptWebTransport(h, protocol = "chat")
                            r
                        }
                    val session =
                        p.client.webTransport(
                            http3Request("CONNECT", "server.test", "/wt") { headers = h },
                            protocols = listOf("chat"),
                        )
                    assertEquals(marked, accepted.await().headers.neverIndexed)
                    assertEquals(marked, session.headers.neverIndexed)
                    assertEquals("chat", session.protocol)
                }
            }
        }
}
