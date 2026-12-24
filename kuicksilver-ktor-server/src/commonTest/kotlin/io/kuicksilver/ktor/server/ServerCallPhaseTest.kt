// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.server.application.ApplicationCallPipeline
import io.ktor.server.application.call
import io.ktor.server.response.ApplicationSendPipeline
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.http3Request
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** The engine's phase for a call (h1/H1CallPhase.kt) stands in for Ktor's own, whatever it ends with. */
class ServerCallPhaseTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * An exception of the handler whose error response fails too (here an interceptor of the application throws for every
     * response) leaves the phase with an exception, and Ktor's last resort answers 500. The application's pipeline has run once by
     * then and does not run again (its Setup and Monitoring interceptors, that is: routing leaves an answered call alone) in
     * Ktor's own phase behind this one.
     */
    @Test fun negative_aCallWhoseErrorResponseFailsRunsTheApplicationOnce() =
        serverTest {
            val runs = MutableStateFlow(0)
            val (server, port) =
                tlsServer(log = CapturedLog()) {
                    sendPipeline.intercept(ApplicationSendPipeline.Transform) { throw IllegalStateException("no response works") }
                    intercept(ApplicationCallPipeline.Monitoring) { runs.update { it + 1 } }
                    routing { get("/") { call.respondText("never") } }
                }
            try {
                val answer = rawHttp(port, "GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n")
                assertTrue(answer.startsWith("HTTP/1.1 500"), answer)
                RawH2Client.connect(port).use { raw ->
                    raw.preface()
                    raw.headers(1, RawH2Client.get())
                    assertNotNull(raw.await { it.stream == 1 && it.endStream })
                }
                if (quicServerExpected) {
                    val ep = Http3Endpoint.bind(InetSocketAddress("127.0.0.1", 0))
                    try {
                        val c = ep.connect(InetSocketAddress("127.0.0.1", port), ServerFixtures.clientTls(alpn = listOf("h3")))
                        assertEquals(500, withTimeout(10.seconds) { c.request(http3Request("GET", "server.test", "/")) }.status)
                        c.close()
                    } finally {
                        ep.close()
                    }
                }
            } finally {
                server.stop(1000, 5000) // the calls are over: what an answer left behind it has run
            }
            assertEquals(if (quicServerExpected) 3 else 2, runs.value, "one run for each request")
        }
}
