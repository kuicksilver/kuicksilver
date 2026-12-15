// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.http.HttpProtocolVersion
import io.ktor.network.selector.SelectorManager
import io.ktor.server.engine.connector
import io.ktor.server.engine.embeddedServer
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import io.kuicksilver.ktor.client.Kuicksilver as KuicksilverClient

/**
 * `http3 { altSvcPort, altSvcMaxAge }`: what the engine's own Alt-Svc says (RFC 7838 section 3: `h3=":<port>"; ma=<seconds>`),
 * with the engine's gating kept; and `http3 { required }`: a start that would go on without HTTP/3 fails.
 */
class ServerHttp3OptionsTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val get = "GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n"

    private fun h2Client() =
        HttpClient(KuicksilverClient) {
            expectSuccess = false
            engine {
                tls { trust = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa))) }
                http3 { enabled = false }
            }
        }

    /** Behind a port mapping (8443 inside, 443 outside) the advertised port is the outside one, on HTTP/1.1 and HTTP/2 alike. */
    @Test fun altSvcAdvertisesTheConfiguredPortAndMaxAge() =
        h3ServerTest {
            val (server, port) =
                tlsServer(configure = {
                    http3 {
                        altSvcPort = 443
                        altSvcMaxAge = 1.hours
                    }
                }) { routing { get("/") { call.respondText("ok") } } }
            try {
                val h1 = rawHttp(port, get)
                assertTrue(h1.contains("Alt-Svc: h3=\":443\"; ma=3600\r\n"), h1)
                h2Client().use { c ->
                    val r = withTimeout(10.seconds) { c.get("https://127.0.0.1:$port/") }
                    assertEquals(HttpProtocolVersion.HTTP_2_0, r.version)
                    assertEquals("h3=\":443\"; ma=3600", r.headers["Alt-Svc"])
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** Each alone: the port without the age keeps a day, the age without the port keeps the connector's port. */
    @Test fun altSvcPortAndMaxAgeAreIndependent() =
        h3ServerTest {
            val (a, portA) = tlsServer(configure = { http3 { altSvcPort = 8443 } }) { routing { get("/") { call.respondText("ok") } } }
            try {
                assertTrue(rawHttp(portA, get).contains("Alt-Svc: h3=\":8443\"; ma=86400\r\n"))
            } finally {
                a.stop(100, 500)
            }
            val (b, portB) =
                tlsServer(
                    configure = { http3 { altSvcMaxAge = 5.minutes } },
                ) { routing { get("/") { call.respondText("ok") } } }
            try {
                assertTrue(rawHttp(portB, get).contains("Alt-Svc: h3=\":$portB\"; ma=300\r\n"))
            } finally {
                b.stop(100, 500)
            }
        }

    /** The gating stays the engine's: no Alt-Svc where HTTP/3 is not served, with `altSvc = false`, or on a plain connector, whatever the port option says. */
    @Test fun negative_aConfiguredAltSvcPortDoesNotAdvertiseWhatIsNotServed() =
        serverTest {
            val (notServed, p1) =
                tlsServer(configure = {
                    http3 { altSvcPort = 443 }
                    http3Bind = { _, _, _ -> throw UnsupportedOperationException("no QUIC server on this platform") }
                }, log = CapturedLog()) { routing { get("/") { call.respondText("ok") } } }
            try {
                assertTrue(!rawHttp(p1, get).contains("Alt-Svc"), "advertised although HTTP/3 is not served")
            } finally {
                notServed.stop(100, 500)
            }
            if (!quicServerSupported()) {
                return@serverTest io.kuicksilver.ktor.server.contract
                    .skipTest("no QUIC server on this platform")
            }
            val (off, p2) =
                tlsServer(configure = {
                    http3 {
                        altSvc = false
                        altSvcPort = 443
                    }
                }) { routing { get("/") { call.respondText("ok") } } }
            try {
                assertTrue(!rawHttp(p2, get).contains("Alt-Svc"), "advertised with altSvc = false")
            } finally {
                off.stop(100, 500)
            }
        }

    @Test fun negative_altSvcOptionsOutOfRangeAreRefused() {
        fun config(block: KuicksilverApplicationEngine.Configuration.() -> Unit) = KuicksilverApplicationEngine.Configuration().apply(block)
        for (bad in listOf(0, -1, 65_536, Int.MAX_VALUE)) {
            assertFailsWith<IllegalArgumentException>("altSvcPort = $bad") { config { http3 { altSvcPort = bad } } }
        }
        assertEquals(65_535, config { http3 { altSvcPort = 65_535 } }.http3.altSvcPort)
        assertEquals(1, config { http3 { altSvcPort = 1 } }.http3.altSvcPort)
        for (bad in listOf(
            kotlin.time.Duration.ZERO,
            (-1).seconds,
            kotlin.time.Duration.INFINITE,
            1500.let {
                kotlin.time.Duration.parse("1.5s")
            },
        )) {
            assertFailsWith<IllegalArgumentException>("altSvcMaxAge = $bad") { config { http3 { altSvcMaxAge = bad } } }
        }
        assertEquals(1.seconds, config { http3 { altSvcMaxAge = 1.seconds } }.http3.altSvcMaxAge)
    }

    /**
     * `http3 { required }`: where HTTP/3 cannot be served (here: no QUIC server on the platform, and a UDP socket without
     * Don't Fragment) the start fails with the reason, and the TCP port it had bound is free again. Without the option the
     * same server starts with a warning and serves HTTP/1.1 and HTTP/2 (`ServerH3DisabledTest`).
     */
    @Test fun negative_requiredFailsTheStartWhenHttp3CannotBeServed() =
        serverTest {
            val reasons: List<() -> Throwable> =
                listOf(
                    { UnsupportedOperationException("no QUIC server on this platform") },
                    {
                        io.kuicksilver.quic.QuicException
                            .DontFragmentUnavailable(null, "test: no DF")
                    },
                )
            for (reason in reasons) {
                var tcpPort = 0
                val failure =
                    assertFails {
                        tlsServer(configure = {
                            http3 { required = true }
                            http3Bind = { a, _, _ ->
                                tcpPort = a.port
                                throw reason()
                            }
                        }, log = CapturedLog()) { routing { get("/") { call.respondText("ok") } } }.first.stop(100, 500)
                    }
                val all = generateSequence(failure) { it.cause }.toList()
                assertTrue(all.any { "http3 { required }" in (it.message ?: "") }, "the failure names the option: $all")
                assertTrue(all.any { reason()::class.isInstance(it) }, "and carries the reason: $all")
                // the UDP side is bound after the TCP one: the hook ran, so a TCP port was bound
                assertTrue(tcpPort != 0, "the HTTP/3 bind was never tried")
                // the TCP socket bound before the UDP side failed was closed with the failed start
                val selector = SelectorManager(Dispatchers.IO)
                try {
                    io.kuicksilver.ktor.network
                        .bindTcp(selector, "127.0.0.1", tcpPort)
                        .close()
                } finally {
                    selector.close()
                }
            }
        }

    /** With `port = 0`, a pair that never comes free fails the start too, after the budget. */
    @Test fun negative_requiredFailsTheStartWhenNoPortPairIsFree() =
        serverTest {
            val failure =
                assertFails {
                    tlsServer(configure = {
                        http3 { required = true }
                        http3Bind = { a, _, _ -> throw kotlinx.io.IOException("UDP ${a.port}: Address already in use") }
                    }, log = CapturedLog()) { routing { get("/") { call.respondText("ok") } } }.first.stop(100, 500)
                }
            assertTrue(generateSequence(failure) { it.cause }.any { "http3 { required }" in (it.message ?: "") }, "$failure")
        }

    /** A configuration that can never serve HTTP/3 is refused before anything binds. */
    @Test fun negative_requiredWithoutAnHttp3ListenerIsAConfigurationError() =
        serverTest {
            val disabled =
                assertFails {
                    tlsServer(configure = {
                        http3 {
                            enabled = false
                            required = true
                        }
                    }) { routing { get("/") { call.respondText("ok") } } }.first.stop(100, 500)
                }
            assertTrue(
                generateSequence(disabled) { it.cause }.any { it is IllegalArgumentException && "enabled" in (it.message ?: "") },
                "$disabled",
            )
            val plainOnly =
                assertFails {
                    val server =
                        embeddedServer(Kuicksilver, configure = {
                            connector {
                                host = "127.0.0.1"
                                port = 0
                            }
                            http3 { required = true }
                        }) { routing { get("/") { call.respondText("ok") } } }
                    server.startSuspend(false)
                    server.stop(100, 500)
                }
            assertTrue(
                generateSequence(plainOnly) { it.cause }.any {
                    it is IllegalArgumentException &&
                        "TLS connector" in (it.message ?: "")
                },
                "$plainOnly",
            )
        }

    /** Where HTTP/3 is served, `required` changes nothing. */
    @Test fun requiredStartsWhereHttp3IsServed() =
        h3ServerTest {
            val (server, port) = tlsServer(configure = { http3 { required = true } }) { routing { get("/") { call.respondText("ok") } } }
            try {
                assertTrue(
                    server.engine.http3Status
                        .single()
                        .served,
                )
                assertTrue(rawHttp(port, get).contains("Alt-Svc: h3=\":$port\"; ma=86400"))
            } finally {
                server.stop(100, 500)
            }
        }
}
