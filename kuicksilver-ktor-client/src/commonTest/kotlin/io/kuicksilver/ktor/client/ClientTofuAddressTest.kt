// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.HostName
import io.kuicksilver.tls.SpkiSha256
import io.kuicksilver.tls.TofuStore
import io.kuicksilver.tls.TrustConfig
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** An IPv6 address is one host to `TrustConfig.Tofu`, however a URL spells it. */
class ClientTofuAddressTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private class MapStore : TofuStore {
        val m = HashMap<String, SpkiSha256>()

        override suspend fun get(name: String) = m[name]

        override suspend fun put(
            name: String,
            pin: SpkiSha256,
        ) {
            m[name] = pin
        }
    }

    private val spellings = listOf("[::1]", "[0:0:0:0:0:0:0:1]", "[0:0::1]", "[::0001]", "[::0.0.0.1]", "[0:00:0:000:0:0:0:1]")

    @Test fun negative_aTofuKeyHoldsForEverySpellingOfAnAddress() =
        clientTest {
            if (!ipv6LoopbackAvailable()) {
                println("negative_aTofuKeyHoldsForEverySpellingOfAnAddress skipped: needs an IPv6 loopback")
                return@clientTest
            }
            val (server, port) = testServer(host = "::1") { routing { get("/") { call.respondText("in") } } }
            try {
                for (storedAs in listOf("::1", "0:0:0:0:0:0:0:1")) {
                    val store = MapStore().apply { m[storedAs] = SpkiSha256(ByteArray(32) { 7 }) }
                    testClient(null, engine = {
                        proxies { resolver = ProxyResolvers.None }
                        tls { trust = TrustConfig.Tofu(store) }
                    }).use { c ->
                        for (host in spellings) {
                            val r = runCatching { c.get("https://$host:$port/").bodyAsText() }
                            assertTrue(r.isFailure, "$host with another key stored for $storedAs: $r")
                            assertTrue("PinMismatch(host=::1" in r.exceptionOrNull()!!.stackTraceToString(), "$host: $r")
                        }
                    }
                    assertEquals(setOf(storedAs), store.m.keys)
                }
                val fresh = MapStore()
                testClient(null, engine = {
                    proxies { resolver = ProxyResolvers.None }
                    tls { trust = TrustConfig.Tofu(fresh) }
                }).use { c -> for (host in spellings) assertEquals("in", c.get("https://$host:$port/").bodyAsText(), host) }
                assertEquals(setOf("::1"), fresh.m.keys)
            } finally {
                server.stop(100, 500)
            }
        }

    /** The same over HTTP/3, where one connection serves the address in every spelling. */
    @Test fun negative_http3KnowsAnAddressByOneName() =
        h3Test {
            if (!ipv6LoopbackAvailable()) {
                println("negative_http3KnowsAnAddressByOneName skipped: needs an IPv6 loopback")
                return@h3Test
            }
            val (server, port) = testServer(host = "::1") { routing { get("/") { call.respondText("v=${call.request.local.version}") } } }
            try {
                // the irregular spelling is found only as the URL has it: the target keeps the URL's for the TLS layer
                for (storedAs in listOf("::1", "0:0:0:0:0:0:0:1", "0:00:0:000:0:0:0:1")) {
                    val store = MapStore().apply { m[storedAs] = SpkiSha256(ByteArray(32) { 7 }) }
                    testClient(Http3Discovery.H3Only, engine = {
                        proxies { resolver = ProxyResolvers.None }
                        tls { trust = TrustConfig.Tofu(store) }
                    }).use { c ->
                        val r = runCatching { c.get("https://[0:00:0:000:0:0:0:1]:$port/").bodyAsText() }
                        assertTrue(r.isFailure, "another key stored for $storedAs: $r")
                    }
                    assertEquals(setOf(storedAs), store.m.keys)
                }
                val store = MapStore()
                testClient(Http3Discovery.H3Only, engine = {
                    proxies { resolver = ProxyResolvers.None }
                    tls { trust = TrustConfig.Tofu(store) }
                }).use { c ->
                    assertEquals("v=HTTP/3", c.get("https://[0:0::1]:$port/").bodyAsText())
                    val engine = c.engine as KuicksilverEngine
                    for (host in spellings) assertTrue(engine.hasH3Connection(io.ktor.http.Url("https://$host:$port/")), host)
                    assertEquals(setOf("::1"), store.m.keys)
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** The two modules' text for an address is the same: the store's name, an origin's key and a pin's host agree. */
    @Test fun negative_theTlsLayerWritesAnAddressAsTheOriginsDo() {
        val random = Random(5952)
        repeat(5_000) {
            // many zero bytes: runs of zero groups, mapped and embedded addresses
            val ip = ByteArray(16) { if (random.nextInt(3) != 0) 0 else random.nextInt(256).toByte() }
            if (it % 10 == 0) for (i in 0 until 12) ip[i] = if (i < 10) 0 else -1
            val text = TcpAddress(ip, 0).hostText
            val long =
                ip
                    .toList()
                    .chunked(
                        2,
                    ).joinToString(":") { (a, b) -> (((a.toInt() and 0xff) shl 8) or (b.toInt() and 0xff)).toString(16) }
            assertEquals(text, HostName.normalize("[$long]").value)
            assertEquals(text, HostName.normalize(text).value)
        }
    }
}
