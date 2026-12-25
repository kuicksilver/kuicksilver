// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.ktor.server.receivedEarly
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/** 0-RTT between the Kuicksilver engines when both opt in (ADR-0015). */
@OptIn(ExperimentalKuicksilverApi::class)
class ClientEarlyDataTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun reconnectResumesWith0Rtt() =
        clientTest {
            val (server, port) =
                testServer(configure = { http3 { earlyData { enabled = true } } }) {
                    routing {
                        get("/") { call.respondText("get early=${call.request.receivedEarly}") }
                        post("/") { call.respondText("post early=${call.request.receivedEarly}") }
                    }
                }
            try {
                testClient(Http3Discovery.H3Only, engine = { http3 { earlyData { enabled = true } } }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val first = c.get("https://127.0.0.1:$port/")
                    assertEquals(HttpProtocolVersion.HTTP_3_0, first.version)
                    assertEquals("get early=false", first.bodyAsText())
                    assertEquals("get early=false", c.get("https://127.0.0.1:$port/").bodyAsText()) // the ticket arrived meanwhile
                    assertEquals(
                        null,
                        engine.h3
                            .connectionsForTest()
                            .single()
                            .quic.earlyDataAccepted,
                        "a full handshake",
                    )
                    engine.h3.dropConnectionsForTest().forEach { it.close() }
                    val again = c.get("https://127.0.0.1:$port/").bodyAsText()
                    assertTrue(again == "get early=true" || again == "get early=false", again) // early only when it beat the handshake
                    val conn = engine.h3.connectionsForTest().single()
                    conn.quic.awaitHandshake()
                    assertEquals(true, conn.quic.earlyDataAccepted, "the reconnect resumed with 0-RTT")
                    assertEquals("post early=false", c.post("https://127.0.0.1:$port/").bodyAsText(), "a POST never runs early")
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * HTTP/3 works and a ticket is kept (TCP accepts nothing yet: a connection waits in the backlog, and HTTP/3 wins the
     * race), then QUIC is blocked on the path and HTTP/1.1 is served on TCP; it accepts connections only once the client's
     * first QUIC datagram was dropped, so the HTTP/3 setup has been under way first. Runs [phase2] with the URL, the client
     * and its engine. The TCP port is bound with the relay's UDP port, before the ticket names it: binding it only for
     * phase 2 failed with "Address already in use" whenever another process held that TCP port.
     */
    private suspend fun ticketThenUdpBlocked(
        connectTimeout: kotlin.time.Duration,
        networkId: () -> String?,
        onBlocked: () -> Unit = {},
        engine: KuicksilverEngineConfig.() -> Unit = {},
        listener: KuicksilverEventListener? = null,
        phase2: suspend (String, io.ktor.client.HttpClient, KuicksilverEngine) -> Unit,
    ) = kotlinx.coroutines.coroutineScope {
        val ep = h3Origin(earlyData = true)
        try {
            udpRelay(ep.localAddress.port, tcpTwin = true) { port, relay ->
                val url = "https://127.0.0.1:$port/"
                testClient(Http3Discovery.Preferred, engine = {
                    this.connectTimeout = connectTimeout
                    listener?.let { observability { eventListener = it } }
                    http3 {
                        earlyData { enabled = true }
                    }
                    network { this.networkId = networkId }
                    engine()
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    assertEquals(HttpProtocolVersion.HTTP_3_0, c.get(url).version)
                    assertEquals(HttpProtocolVersion.HTTP_3_0, c.get(url).version)
                    withTimeoutOrNull(30.seconds) { while (engine.h3.ticketsForTest() == 0) kotlinx.coroutines.yield() }
                        ?: kotlin.test.fail("no session ticket within 30 s")
                    engine.h3.dropConnectionsForTest().forEach { it.close() }
                    relay.blocked = true
                    onBlocked()
                    tlsH1WithSilentUdp(silentUdp = false, listener = relay.tcp, acceptAfter = relay.dropped, handler = { _, input, output ->
                        while (readRequest(input).isNotEmpty()) {
                            output.writeStringUtf8("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nh1")
                        }
                    }) { phase2(url, c, engine) }
                }
            }
        } finally {
            ep.close()
        }
    }

    /**
     * QUIC blocked on a network where it worked: the 0-RTT GET goes out at once (QUIC is known to work here), but the
     * connect timeout bounds the setup, and the request falls back to HTTP/1.1 then, not after the 30 s handshake timeout.
     */
    @Test fun udpBlockedWith0RttFallsBackWithinConnectTimeout() =
        h3Test {
            ticketThenUdpBlocked(3.seconds, { null }) { url, c, _ ->
                val t0 = TimeSource.Monotonic.markNow()
                val r = c.get(url)
                assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                assertEquals("h1", r.bodyAsText())
                assertTrue(t0.elapsedNow() < 15.seconds, "fell back after ${t0.elapsedNow()}")
            }
        }

    /**
     * Point 1 of the stall field report: QUIC worked on this network, so the 0-RTT connection wins the race at once and the
     * GET goes early, into a path that now drops UDP from the start. With the default 10 s connect timeout the call used to
     * wait for it; stall detection sees that nothing at all came back for `stallMinSilence` after a probe timeout and
     * the call goes over TCP within seconds (`FallbackReason.QuicStalled`).
     */
    @Test fun udpBlockedWith0RttStallsOverToTcpInSeconds() =
        h3Test {
            ticketThenUdpBlocked(10.seconds, { null }, engine = { http3 { stall { minSilence = 1.seconds } } }) { url, c, _ ->
                val t0 = TimeSource.Monotonic.markNow()
                val r = c.get(url)
                val took = t0.elapsedNow()
                assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                assertEquals("h1", r.bodyAsText())
                assertTrue(took < 7.seconds, "fell back after $took")
                assertEquals(FallbackReason.QuicStalled, r.kuicksilverDiagnostics?.fallback)
            }
        }

    /**
     * A 0-RTT connection stalled before its handshake, and stays open while the engine finds out whether TCP works (held
     * here). A close does not wait for that handshake, nor for the finding out. (`abandonAfter` is far off: it would close
     * the connection by itself, and end the wait this is about.)
     */
    @Test fun negative_aCloseDoesNotWaitForTheHandshakeOfAStalled0RttConnection() =
        h3Test {
            val far: KuicksilverEngineConfig.() -> Unit = {
                http3 {
                    stall {
                        minSilence = 1.seconds
                        abandonAfter = 60.seconds
                    }
                }
            }
            ticketThenUdpBlocked(60.seconds, { null }, engine = far) { url, c, engine ->
                val judging = kotlinx.coroutines.CompletableDeferred<Unit>()
                engine.stallTcpForTest = {
                    judging.complete(Unit)
                    kotlinx.coroutines.awaitCancellation()
                }
                assertEquals(HttpProtocolVersion.HTTP_1_1, c.get(url).version)
                kotlinx.coroutines.withTimeout(15.seconds) { judging.await() }
                c.close()
                kotlinx.coroutines.withTimeout(10.seconds) { engine.cleanup.join() }
            }
        }

    /**
     * Review finding 3: the stall rule before the handshake scales with the RTT. A 0-RTT GET on a path whose replies take
     * 1.5 s: the first PTO (from the 333 ms initial RTT) fires before any reply, but the rule waits for two of them, and
     * the reply comes first. The request stays on HTTP/3.
     */
    @Test fun aSlowHandshakeOnA0RttConnectionIsNoStall() =
        h3Test {
            val (server, port) =
                testServer(configure = { http3 { earlyData { enabled = true } } }) {
                    routing { get("/") { call.respondText("ok") } }
                }
            val ios = FaultyIos()
            try {
                testClient(Http3Discovery.Preferred, engine = {
                    http3 {
                        earlyData { enabled = true }
                        expert { raceHeadStart = RaceHeadStart.NoRace }
                        stall { minSilence = 1.seconds }
                        endpointIoForTest = { local -> ios.open(local) }
                    }
                }).use { c ->
                    val engine = c.engine as KuicksilverEngine
                    val url = "https://127.0.0.1:$port/"
                    assertEquals(HttpProtocolVersion.HTTP_3_0, c.get(url).version)
                    assertEquals(HttpProtocolVersion.HTTP_3_0, c.get(url).version) // the ticket arrived meanwhile
                    engine.h3.dropConnectionsForTest().forEach { it.close() }
                    ios.delayReceived(1500.milliseconds)
                    val r = c.get(url)
                    assertEquals(HttpProtocolVersion.HTTP_3_0, r.version, "${r.kuicksilverDiagnostics}")
                    assertEquals("ok", r.bodyAsText())
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * On a loaded macOS runner [earlyConnectionDoesNotWinTheRaceOnAnUnconfirmedNetwork] took 1531 ms to close. A 0-RTT
     * connection is in the pool before its handshake completes (its setup returns at once), and on a path that answers
     * nothing the engine's orderly close waited the whole ORDERLY_CLOSE_TIMEOUT (1 s) for acknowledgments that could not
     * come, then up to a probe timeout (at most 250 ms) for the close's repeat. Such a connection is still being set up,
     * and the close does not wait for it. Forced without timing: the early GET holds the connection (so it is filed in
     * the pool), every datagram is dropped (so its handshake cannot complete), and the close's settle hook would see it.
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    @Test
    fun negative_aCloseDoesNotWaitForA0RttConnectionStillInItsHandshake() =
        h3Test {
            val (server, port) =
                testServer(configure = { http3 { earlyData { enabled = true } } }) {
                    routing { get("/") { call.respondText("ok") } }
                }
            val ios = FaultyIos()
            try {
                val c =
                    testClient(Http3Discovery.H3Only, engine = {
                        http3 {
                            earlyData { enabled = true }
                            endpointIoForTest = { local -> ios.open(local) }
                        }
                    })
                val engine = c.engine as KuicksilverEngine
                val pool = engine.h3
                try {
                    val url = "https://127.0.0.1:$port/"
                    assertEquals(HttpProtocolVersion.HTTP_3_0, c.get(url).version)
                    assertEquals(HttpProtocolVersion.HTTP_3_0, c.get(url).version) // the ticket arrived meanwhile
                    pool.dropConnectionsForTest().forEach { it.close() }
                    ios.cut()
                    val held = kotlinx.coroutines.CompletableDeferred<Unit>()
                    pool.afterAcquireForTest = { held.complete(Unit) }
                    val waitedFor =
                        kotlin.concurrent.atomics
                            .AtomicReference(emptyList<Boolean>())
                    pool.settleStartedForTest = { conn ->
                        val complete = conn.quic.isHandshakeComplete
                        while (true) {
                            val l = waitedFor.load()
                            if (waitedFor.compareAndSet(l, l + complete)) break
                        }
                    }
                    kotlinx.coroutines.coroutineScope {
                        val call = launch { runCatching { c.get(url) } }
                        held.await()
                        pool.afterAcquireForTest = null
                        val early = pool.connectionsForTest().single()
                        assertFalse(early.quic.isHandshakeComplete, "the 0-RTT connection is still in its handshake")
                        call.cancel()
                        call.join()
                        assertFalse(early.quic.closed.isCompleted, "the connection is still open when the client closes")
                    }
                    c.close()
                    assertNotNull(withTimeoutOrNull(10.seconds) { engine.cleanup.join() }, "the engine's cleanup ended")
                    assertEquals(emptyList(), waitedFor.load(), "the close waited for a connection still in its handshake")
                } finally {
                    c.close()
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /**
     * Attack: a POST waits for the handshake on the 0-RTT connection and is never sent; the stall found during that wait
     * leaves it provably unsent (RFC 8470 section 4), so it goes over TCP too, within seconds, though it is not idempotent.
     */
    @Test fun postWaitingForAStalledHandshakeFallsBackInSeconds() =
        h3Test {
            ticketThenUdpBlocked(10.seconds, { null }, engine = { http3 { stall { minSilence = 1.seconds } } }) { url, c, _ ->
                val t0 = TimeSource.Monotonic.markNow()
                val r = c.post(url) { setBody("x") }
                val took = t0.elapsedNow()
                assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                assertEquals("h1", r.bodyAsText())
                assertTrue(took < 7.seconds, "fell back after $took")
                assertEquals(FallbackReason.QuicStalled, r.kuicksilverDiagnostics?.fallback)
            }
        }

    /**
     * A 0-RTT start whose handshake then fails (QUIC blocked after the ticket): the connection was handed out before its
     * handshake, and the failure is still reported as a failed QUIC setup of the call that started it, with how far it got.
     */
    @Test fun aHandshakeThatFailsAfterA0RttStartIsReported() =
        h3Test {
            val failed = kotlinx.coroutines.CompletableDeferred<ConnectFailure>()
            val listener =
                object : KuicksilverEventListener() {
                    override fun connectFailed(
                        request: io.ktor.client.request.HttpRequestData,
                        failure: ConnectFailure,
                    ) {
                        if (failure.transport == Transport.Quic) failed.complete(failure)
                    }
                }
            ticketThenUdpBlocked(3.seconds, { null }, listener = listener) { url, c, _ ->
                assertEquals(HttpProtocolVersion.HTTP_1_1, c.get(url).version)
                val f = kotlinx.coroutines.withTimeout(15.seconds) { failed.await() }
                assertEquals(ConnectStage.QuicHandshake, f.stage)
                assertEquals(QuicHandshakeProgress.NoPacketReceived, f.quicProgress)
                assertTrue(f.cause is io.kuicksilver.quic.QuicException.ConnectionLost.Timeout, "${f.cause}")
            }
        }

    /**
     * A POST cannot go in 0-RTT: it waits for the handshake before any stream is opened, so a handshake that fails leaves it
     * provably unsent and it goes over HTTP/1.1 (as when the connection could not be set up at all).
     */
    @Test fun postWaitingForAFailedHandshakeFallsBack() =
        h3Test {
            ticketThenUdpBlocked(3.seconds, { null }) { url, c, _ ->
                val t0 = TimeSource.Monotonic.markNow()
                val r = c.post(url) { setBody("x") }
                assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                assertEquals("h1", r.bodyAsText())
                assertTrue(t0.elapsedNow() < 15.seconds, "fell back after ${t0.elapsedNow()}")
            }
        }

    /**
     * On a network where QUIC was never seen working, a 0-RTT connection does not win the race before the handshake
     * completes (as Chromium requires confirmation there): HTTP/1.1 wins at once, and QUIC is not recorded as working on
     * that network. Stall detection is off: it would take a GET sent on the 0-RTT connection to HTTP/1.1 too.
     */
    @Test fun earlyConnectionDoesNotWinTheRaceOnAnUnconfirmedNetwork() =
        h3Test {
            var network = "A"
            // the races on B: who won, and why HTTP/3 lost when it failed
            val races = java.util.concurrent.CopyOnWriteArrayList<Pair<HttpProtocolVersion, Throwable?>>()
            val listener =
                object : KuicksilverEventListener() {
                    override fun raceEnded(
                        request: io.ktor.client.request.HttpRequestData,
                        winner: HttpProtocolVersion,
                        headStart: kotlin.time.Duration,
                        h3Failure: Throwable?,
                    ) {
                        if (network == "B") races += winner to h3Failure
                    }
                }
            ticketThenUdpBlocked(
                20.seconds,
                { network },
                onBlocked = { network = "B" },
                engine = { http3 { stall { enabled = false } } },
                listener = listener,
            ) { url, c, engine ->
                val t0 = TimeSource.Monotonic.markNow()
                val r = c.get(url)
                assertEquals(listOf<Pair<HttpProtocolVersion, Throwable?>>(HttpProtocolVersion.HTTP_1_1 to null), races.toList())
                assertEquals(FallbackReason.H3NotReady, r.kuicksilverDiagnostics?.fallback)
                assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                assertEquals("h1", r.bodyAsText())
                assertTrue(t0.elapsedNow() < 10.seconds, "HTTP/1.1 waited ${t0.elapsedNow()}")
                assertFalse(engine.brokenAltSvc.quicConfirmedOn("B"), "QUIC confirmed on B without a handshake")
            }
        }

    /**
     * The QUIC setup that lost the race keeps going in the background, to fill the pool for the next request or to mark
     * the alternative broken. Once the client is closed nothing can use it: close() cancels it, and the engine ends at
     * once instead of after the setup's own bound (the 20 s connect timeout here). The request that HTTP/1.1 answered was
     * already over; requests still running are left to finish, as Ktor's close() promises.
     */
    @Test fun closeCancelsAQuicSetupThatLostTheRace() =
        h3Test {
            var network = "A"
            ticketThenUdpBlocked(20.seconds, { network }, onBlocked = { network = "B" }) { url, c, engine ->
                val r = c.get(url)
                assertEquals(HttpProtocolVersion.HTTP_1_1, r.version)
                assertEquals("h1", r.bodyAsText())
                c.close()
                // an event, not a wait: the cleanup ends once the engine's background work did; the bound only turns the old
                // behaviour (the setup running on to its 20 s connect timeout) into a failure
                assertNotNull(
                    withTimeoutOrNull(5.seconds) { engine.cleanup.join() },
                    "the closed engine still waits for the losing QUIC setup",
                )
            }
        }
}
