// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.server.application.install
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.websocket.close
import io.kuicksilver.http2.runtime.Http2Exception
import io.kuicksilver.ktor.server.webTransport
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicException
import io.kuicksilver.tls.ClientAuth
import io.kuicksilver.tls.TlsException
import kotlinx.coroutines.async
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import io.ktor.server.websocket.webSocket as serverWebSocket

/**
 * A server that requires a client certificate the client did not configure ends the handshake with certificate_required
 * (116; TLS 1.3, RFC 9846 section 4.5.1.3). Over TLS 1.3 the client's handshake completes on its side before the server
 * checks the certificate, so the client may have its connection, and its request under way, when the alert comes: the
 * call must name the alert whatever the timing, on every protocol, not "the connection is going away" (the GOAWAY the
 * HTTP/2 client sends as the transport fails) or another vague end. Each case runs several times to cover both orders.
 */
@OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
class ClientMissingCertificateTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val alert = "TLS alert received from the peer: certificate_required (116)"

    @Test fun negative_overHttp11TheCallNamesTheAlert() =
        clientTest {
            withServer(http2 = false) { port ->
                repeat(ROUNDS) { round ->
                    val e = assertFails { testClient().use { it.get("https://127.0.0.1:$port/") } }
                    val received = generateSequence(e) { it.cause }.filterIsInstance<TlsException.AlertReceived>().firstOrNull()
                    assertNotNull(received, "round $round: $e")
                    assertEquals(alert, received.message, "round $round: $e")
                    assertTrue(e.message.orEmpty().contains("certificate_required (116)"), "round $round: $e")
                }
            }
        }

    /**
     * Over HTTP/2 the call fails with the lost connection, the alert as its cause, and is not repeated: the request was
     * not processed (RFC 9113 section 8.7), but a new connection would only meet the same alert after a full handshake.
     */
    @Test fun negative_overHttp2TheCallNamesTheAlert() =
        clientTest {
            withServer(http2 = true) { port ->
                repeat(ROUNDS) { round ->
                    val retries = kotlin.concurrent.atomics.AtomicInt(0)
                    val e =
                        assertFails {
                            testClient(engine = {
                                observability {
                                    eventListener =
                                        object : KuicksilverEventListener() {
                                            override fun retry(
                                                request: io.ktor.client.request.HttpRequestData,
                                                attempt: Int,
                                                cause: Throwable,
                                            ) {
                                                retries.addAndFetch(1)
                                            }
                                        }
                                }
                            }).use { it.get("https://127.0.0.1:$port/") }
                        }
                    assertIs<Http2Exception.ConnectionClosed>(e, "round $round: $e")
                    assertEquals("the connection was lost: $alert", e.message, "round $round")
                    assertIs<TlsException.AlertReceived>(generateSequence<Throwable>(e) { it.cause }.last(), "round $round: $e")
                    assertEquals(0, retries.load(), "round $round: a call lost to a TLS alert is not repeated")
                }
            }
        }

    @Test fun negative_overHttp3TheCallNamesTheAlert() =
        h3Test {
            withServer(http2 = true) { port ->
                repeat(ROUNDS) { round ->
                    val e = assertFails { testClient(Http3Discovery.H3Only).use { it.get("https://127.0.0.1:$port/") } }
                    assertIs<QuicException.ConnectionLost.TransportClosed>(e, "round $round: $e")
                    assertEquals(0x0174L, e.code, "round $round: CRYPTO_ERROR 0x0100 + 116")
                    val received = assertIs<TlsException.AlertReceived>(e.cause, "round $round: $e")
                    assertEquals(alert, received.message, "round $round")
                }
            }
        }

    /**
     * Preferred mode (docs/guide/engine-tls.md, mutual TLS): HTTP/3 fails with the alert, the call goes on over TCP and fails
     * there as over TCP, with no suppressed exceptions (the TCP setup did not fail), whatever the order: the alert ends the
     * new HTTP/2 connection after the request got its stream, or before
     * ([io.kuicksilver.ktor.client.h1.H1Pool.afterH2StartForTest] waits for the connection's end, as a slow host does).
     *
     * HTTP/3 fails in the race (`raceEnded` names HTTP/2, with the alert or before HTTP/3 answered), or after it won: over
     * TLS 1.3 the client's side of the QUIC handshake completes before the server checks the certificate (RFC 9001 section
     * 4.1.1), so HTTP/3's setup may win the race before its alert arrives, and its request then fails with the alert and
     * falls back (`fallback` gets the TransportClosed). The second order holds the TCP side until the alert ended its
     * connection, which leaves HTTP/3 that much more time: a slow host (the Windows runner) saw HTTP/3 win there.
     * Either way the server processed nothing HTTP/3 sent (RFC 9001 section 5.7).
     */
    @Test fun negative_preferredFailsAsOverTcpWhicheverOrder() =
        h3Test {
            withServer(http2 = true) { port ->
                for (lostBeforeStream in listOf(false, true)) {
                    repeat(ROUNDS / 2) { round ->
                        val at = "lostBeforeStream=$lostBeforeStream, round $round"
                        val races =
                            kotlin.concurrent.atomics.AtomicReference(
                                emptyList<Pair<io.ktor.http.HttpProtocolVersion, Throwable?>>(),
                            )
                        val fallbacks = kotlin.concurrent.atomics.AtomicReference(emptyList<Throwable>())
                        val e =
                            assertFails {
                                testClient(Http3Discovery.Preferred, engine = {
                                    observability {
                                        eventListener =
                                            object : KuicksilverEventListener() {
                                                override fun raceEnded(
                                                    request: io.ktor.client.request.HttpRequestData,
                                                    winner: io.ktor.http.HttpProtocolVersion,
                                                    headStart: kotlin.time.Duration,
                                                    h3Failure: Throwable?,
                                                ) {
                                                    while (true) {
                                                        val l = races.load()
                                                        if (races.compareAndSet(l, l + (winner to h3Failure))) break
                                                    }
                                                }

                                                override fun fallback(
                                                    request: io.ktor.client.request.HttpRequestData,
                                                    cause: Throwable,
                                                ) {
                                                    while (true) {
                                                        val l = fallbacks.load()
                                                        if (fallbacks.compareAndSet(l, l + cause)) break
                                                    }
                                                }
                                            }
                                    }
                                }).use { c ->
                                    if (lostBeforeStream) {
                                        (c.engine as KuicksilverEngine).h1.afterH2StartForTest = { client, _ -> client.awaitClosed() }
                                    }
                                    c.get("https://127.0.0.1:$port/")
                                }
                            }
                        assertIs<Http2Exception.ConnectionClosed>(e, "$at: $e")
                        assertEquals("the connection was lost: $alert", e.message, at)
                        assertIs<TlsException.AlertReceived>(generateSequence<Throwable>(e) { it.cause }.last(), "$at: $e")
                        assertEquals(emptyList(), e.suppressedExceptions.filter { it !is FailureDiagnostics }, "$at: $e")
                        val (winner, h3Failure) = races.load().singleOrNull() ?: kotlin.test.fail("$at: one raceEnded, got ${races.load()}")

                        // the alert as HTTP/3 reports it: CRYPTO_ERROR 0x0100 + 116
                        fun Throwable?.isTheAlert() = this is QuicException.ConnectionLost.TransportClosed && code == 0x0174L
                        if (winner == io.ktor.http.HttpProtocolVersion.HTTP_3_0) {
                            // HTTP/3's side of the handshake completed before its alert came: its request failed with the
                            // alert and fell back, once
                            assertEquals(null, h3Failure, at)
                            val fell = fallbacks.load().singleOrNull() ?: kotlin.test.fail("$at: one fallback, got ${fallbacks.load()}")
                            assertTrue(fell.isTheAlert(), "$at: the fallback's cause $fell")
                        } else {
                            assertEquals(io.ktor.http.HttpProtocolVersion.HTTP_2_0, winner, at)
                            // HTTP/3 had failed with the alert, or had not answered yet
                            assertTrue(h3Failure == null || h3Failure.isTheAlert(), "$at: $h3Failure")
                            assertEquals(emptyList(), fallbacks.load(), "$at: the call ran over TCP from the race on")
                        }
                    }
                }
            }
        }

    /** What a failed call said through the event listener, in order. */
    private class Said : KuicksilverEventListener() {
        val events = kotlin.concurrent.atomics.AtomicReference(emptyList<String>())

        private fun add(e: String) {
            while (true) {
                val l = events.load()
                if (events.compareAndSet(l, l + e)) break
            }
        }

        override fun protocolSelected(
            request: io.ktor.client.request.HttpRequestData,
            protocol: io.ktor.http.HttpProtocolVersion,
            reason: ProtocolReason,
        ) = add("protocolSelected $protocol $reason")

        override fun connectionAcquired(
            request: io.ktor.client.request.HttpRequestData,
            protocol: io.ktor.http.HttpProtocolVersion,
            reused: Boolean,
        ) = add("connectionAcquired $protocol reused=$reused")

        override fun connectionReleased(
            request: io.ktor.client.request.HttpRequestData,
            protocol: io.ktor.http.HttpProtocolVersion,
            kept: Boolean,
        ) = add("connectionReleased $protocol kept=$kept")
    }

    /**
     * The call's events and diagnostics do not hang on the order either, over TCP alone and in Preferred mode: whether the
     * alert ends the new HTTP/2 connection after the request got its stream or before, the call says protocolSelected
     * HTTP/2, connectionAcquired and connectionReleased once each, and its diagnostics name the same reason and an HTTP/2
     * connection.
     */
    @Test fun negative_theCallSaysTheSameWhicheverOrder() =
        h3Test {
            withServer(http2 = true) { port ->
                for (discovery in listOf<Http3Discovery?>(null, Http3Discovery.Preferred)) {
                    val seen =
                        listOf(false, true).map { lostBeforeStream ->
                            val at = "discovery=$discovery, lostBeforeStream=$lostBeforeStream"
                            val said = Said()
                            val e =
                                assertFails {
                                    testClient(discovery, engine = { observability { eventListener = said } }).use { c ->
                                        // HTTP/3 never sets up (its setup waits for good): the TCP side decides the race, so
                                        // what is compared is the TCP side's order alone
                                        if (discovery != null) {
                                            (c.engine as KuicksilverEngine).h3.beforeSetupForTest =
                                                { kotlinx.coroutines.awaitCancellation() }
                                        }
                                        if (lostBeforeStream) {
                                            (c.engine as KuicksilverEngine).h1.afterH2StartForTest = { client, _ -> client.awaitClosed() }
                                        }
                                        c.get("https://127.0.0.1:$port/")
                                    }
                                }
                            assertEquals("the connection was lost: $alert", e.message, "$at: $e")
                            val d =
                                e.suppressedExceptions
                                    .filterIsInstance<FailureDiagnostics>()
                                    .single()
                                    .diagnostics
                            val connection = assertIs<TcpConnectionSnapshot>(d.connection, "$at: $d")
                            assertEquals(io.ktor.http.HttpProtocolVersion.HTTP_2_0, connection.protocol, at)
                            assertEquals("h2", connection.alpn, at)
                            val events = said.events.load()
                            assertEquals(1, events.count { it.startsWith("protocolSelected HTTP/2.0") }, "$at: $events")
                            assertEquals(1, events.count { it.startsWith("connectionAcquired HTTP/2.0") }, "$at: $events")
                            assertEquals(1, events.count { it.startsWith("connectionReleased HTTP/2.0") }, "$at: $events")
                            Triple(events.filter { it.startsWith("protocolSelected") }, d.reason, d.transport)
                        }
                    assertEquals(seen[0], seen[1], "discovery=$discovery: after the stream, then before it")
                }
            }
        }

    /**
     * An endpoint of the origin's HTTPS records (RFC 9460 section 3) whose server refuses this client in the handshake: the
     * call fails with that refusal, as on the origin itself and whatever the order, and does not go on to the origin (it
     * would only refuse the client again after a full handshake), here with the alert before the request got its stream.
     */
    @Test fun negative_aRecordsEndpointThatRefusesTheClientFailsTheCall() =
        clientTest {
            withServer(http2 = true) { refusing ->
                val originRequests = kotlin.concurrent.atomics.AtomicInt(0)
                val (origin, port) =
                    testServer(configure = { http3 { enabled = false } }) {
                        routing {
                            get("/") {
                                originRequests.addAndFetch(1)
                                call.respondText("origin")
                            }
                        }
                    }
                try {
                    val name = "_$port._https.server.test"
                    val record =
                        io.kuicksilver.ktor.client.dns
                            .SvcbRecord(1, "svc.server.test", listOf("h2"), false, refusing, emptyList(), emptyList(), 300, name)
                    val e =
                        assertFails {
                            testClient(Http3Discovery.Auto, engine = {
                                resolverForTest = { _, p ->
                                    listOf(
                                        io.kuicksilver.ktor.network
                                            .TcpAddress(byteArrayOf(127, 0, 0, 1), p),
                                    )
                                }
                                network { httpsRecords = HttpsRecordsForTest { if (it == name) listOf(record) else emptyList() } }
                            }).use { c ->
                                (c.engine as KuicksilverEngine).h1.afterH2StartForTest = { client, _ -> client.awaitClosed() }
                                c.get("https://server.test:$port/")
                            }
                        }
                    assertIs<Http2Exception.ConnectionClosed>(e, "$e")
                    assertEquals("the connection was lost: $alert", e.message)
                    assertEquals(0, originRequests.load(), "the origin was not tried after the refusal")
                } finally {
                    origin.stopSuspend(0, 0)
                }
            }
        }

    /**
     * The same rule for an endpoint of the HTTPS records reached over QUIC alone (`no-default-alpn`): its server's refusal
     * of this client fails the call with the alert, and the origin is not tried.
     */
    @Test fun negative_aQuicOnlyRecordsEndpointThatRefusesTheClientFailsTheCall() =
        h3Test {
            withServer(http2 = true) { refusing ->
                val originRequests = kotlin.concurrent.atomics.AtomicInt(0)
                val (origin, port) =
                    testServer(configure = { http3 { enabled = false } }) {
                        routing {
                            get("/") {
                                originRequests.addAndFetch(1)
                                call.respondText("origin")
                            }
                        }
                    }
                try {
                    val name = "_$port._https.server.test"
                    val record =
                        io.kuicksilver.ktor.client.dns
                            .SvcbRecord(1, "svc.server.test", listOf("h3"), true, refusing, emptyList(), emptyList(), 300, name)
                    testClient(Http3Discovery.Auto, engine = {
                        resolverForTest = { _, p ->
                            listOf(
                                io.kuicksilver.ktor.network
                                    .TcpAddress(byteArrayOf(127, 0, 0, 1), p),
                            )
                        }
                        network { httpsRecords = HttpsRecordsForTest { if (it == name) listOf(record) else emptyList() } }
                    }).use { c ->
                        val e = assertFails { c.get("https://server.test:$port/") }
                        val received = generateSequence(e) { it.cause }.filterIsInstance<TlsException.AlertReceived>().firstOrNull()
                        assertEquals(alert, received?.message, "$e")
                    }
                    assertEquals(0, originRequests.load(), "the origin was not tried after the refusal")
                } finally {
                    origin.stopSuspend(0, 0)
                }
            }
        }

    /**
     * The same rule when the refusal comes after this side's handshake completed: a QUIC client is done once it sent its
     * Finished, and the server's certificate_required arrives about one round trip later, under the request
     * (`H3FailureFacts.refusedUnconfirmed`). The call fails with the alert all the same and does not go on to the origin.
     * Here every datagram the client receives is held 150 ms, so the alert lands after the handshake; on loopback without
     * the delay it lands before, and the connect-phase rule above answers.
     */
    @Test fun negative_aLateRefusalOfAQuicOnlyRecordsEndpointFailsTheCall() =
        h3Test {
            withServer(http2 = true) { refusing ->
                val originRequests = kotlin.concurrent.atomics.AtomicInt(0)
                val (origin, port) =
                    testServer(configure = { http3 { enabled = false } }) {
                        routing {
                            get("/") {
                                originRequests.addAndFetch(1)
                                call.respondText("origin")
                            }
                        }
                    }
                try {
                    val name = "_$port._https.server.test"
                    val record =
                        io.kuicksilver.ktor.client.dns
                            .SvcbRecord(1, "svc.server.test", listOf("h3"), true, refusing, emptyList(), emptyList(), 300, name)
                    val ios = FaultyIos().apply { delayReceived(150.milliseconds) }
                    val late = kotlin.concurrent.atomics.AtomicInt(0)
                    testClient(Http3Discovery.Auto, engine = {
                        resolverForTest = { _, p ->
                            listOf(
                                io.kuicksilver.ktor.network
                                    .TcpAddress(byteArrayOf(127, 0, 0, 1), p),
                            )
                        }
                        connectTimeout = 10.seconds
                        http3 { endpointIoForTest = { local -> ios.open(local) } }
                        network { httpsRecords = HttpsRecordsForTest { if (it == name) listOf(record) else emptyList() } }
                    }).use { c ->
                        (c.engine as KuicksilverEngine).h3AloneHandshakeDoneForTest = { late.addAndFetch(1) }
                        val e = assertFails { c.get("https://server.test:$port/") }
                        val received = generateSequence(e) { it.cause }.filterIsInstance<TlsException.AlertReceived>().firstOrNull()
                        assertEquals(alert, received?.message, "$e")
                    }
                    assertTrue(late.load() > 0, "the alert came before the handshake completed: the late path was not taken")
                    assertEquals(0, originRequests.load(), "the origin was not tried after the refusal")
                } finally {
                    origin.stopSuspend(0, 0)
                }
            }
        }

    /**
     * The same rule for a WebTransport session through the HTTPS records: an endpoint whose server refuses this client in
     * the handshake fails the session with that refusal, and the origin, which would refuse it the same way after a full
     * handshake, is not tried. Before, the refusal counted as an unreachable endpoint and the session went on to the origin.
     */
    @Test fun negative_aRecordsEndpointThatRefusesTheClientFailsTheSession() =
        h3Test {
            withServer(http2 = true) { refusing ->
                val originSessions = kotlin.concurrent.atomics.AtomicInt(0)
                val (origin, port) =
                    testServer(configure = { http3 { webTransport { enabled = true } } }) {
                        routing {
                            webTransport("/wt") { session ->
                                originSessions.addAndFetch(1)
                                session.closed.await()
                            }
                        }
                    }
                try {
                    val name = "_$port._https.server.test"
                    val record =
                        io.kuicksilver.ktor.client.dns
                            .SvcbRecord(1, "svc.server.test", listOf("h3"), true, refusing, emptyList(), emptyList(), 300, name)
                    testClient(Http3Discovery.Auto, engine = {
                        resolverForTest = { _, p ->
                            listOf(
                                io.kuicksilver.ktor.network
                                    .TcpAddress(byteArrayOf(127, 0, 0, 1), p),
                            )
                        }
                        network { httpsRecords = HttpsRecordsForTest { if (it == name) listOf(record) else emptyList() } }
                    }).use { c ->
                        repeat(ROUNDS) { round ->
                            val e = assertFails { c.webTransport("https://server.test:$port/wt").close(0, "") }
                            val received =
                                generateSequence(e) { it.cause }.filterIsInstance<TlsException.AlertReceived>().firstOrNull()
                            assertEquals(alert, received?.message, "round $round: $e")
                        }
                    }
                    assertEquals(0, originSessions.load(), "the origin was not tried after the refusal")
                } finally {
                    origin.stopSuspend(0, 0)
                }
            }
        }

    /**
     * [negative_aRecordsEndpointThatRefusesTheClientFailsTheSession] in the order a slow host can take (CI run 50399913365,
     * macosArm64): this side's handshake completed, and the server's certificate_required ended the connection before the
     * session was counted on it. The pool looked again, met the same late refusal on each new connection, and gave up with
     * "ended before the request could use it" without the alert, which the session took for an unreachable endpoint and
     * went on to the origin. The alert is held ([ReceiveGate]) until the connection reaches the count, every look.
     */
    @Test fun negative_aRefusalThatEndsTheConnectionBeforeTheSessionUsesItFailsTheSession() =
        h3Test {
            lateRefusal(step = null) { held -> assertEquals(1, held, "the refusal is the answer at the first look") }
        }

    /** The same when the late refusal ends the connection after the session was counted on it, before its CONNECT. */
    @Test fun negative_aRefusalThatEndsTheConnectionBeforeTheConnectFailsTheSession() =
        h3Test {
            lateRefusal(step = "connection") { held -> assertTrue(held >= 1, "the late path was taken") }
        }

    /**
     * The request path's side of [negative_aRefusalThatEndsTheConnectionBeforeTheSessionUsesItFailsTheSession]: a records
     * endpoint over QUIC alone ([KuicksilverEngine.h3Alone]) whose connection the late refusal ended before the request was
     * counted on it fails the call with the alert, and the origin over TCP is not tried.
     */
    @Test fun negative_aRefusalThatEndsTheConnectionBeforeTheRequestUsesItFailsTheCall() =
        h3Test {
            withServer(http2 = true) { refusing ->
                val originRequests = kotlin.concurrent.atomics.AtomicInt(0)
                val (origin, port) =
                    testServer(configure = { http3 { enabled = false } }) {
                        routing {
                            get("/") {
                                originRequests.addAndFetch(1)
                                call.respondText("origin")
                            }
                        }
                    }
                try {
                    val gate = ReceiveGate()
                    val held = kotlin.concurrent.atomics.AtomicInt(0)
                    recordsClient(port, refusing, gate).use { c ->
                        holdAtSetup(c, gate, refusing, held)
                        val e = assertFails { c.get("https://server.test:$port/") }
                        val received = generateSequence(e) { it.cause }.filterIsInstance<TlsException.AlertReceived>().firstOrNull()
                        assertEquals(alert, received?.message, "$e")
                    }
                    assertEquals(1, held.load(), "the setup's connection only: the refusal is the answer, no new handshake")
                    assertEquals(0, originRequests.load(), "the origin was not tried after the refusal")
                } finally {
                    origin.stopSuspend(0, 0)
                }
            }
        }

    /**
     * The same when the late refusal ends the pool's main connection after it was counted for the session and before the
     * session took it: the refusal is the answer there, not an extra connection whose new handshake would meet it again.
     */
    @Test fun negative_aRefusalThatEndsTheMainConnectionBeforeTheSessionTakesItFailsTheSession() =
        h3Test {
            lateRefusal(step = "main") { held -> assertEquals(1, held, "one handshake, the refused one") }
        }

    /**
     * A caller cancelled while the refused connection ends under its session's setup gets its cancellation, not the
     * refusal: the refusal is the answer of a session still wanted.
     */
    @Test fun aSessionCancelledAsTheRefusalEndsItsConnectionIsCancelled() =
        h3Test {
            lateRefusal(step = "connection", cancel = true) { held -> assertEquals(1, held, "the late path was taken") }
        }

    /**
     * A WebSocket to a records endpoint over QUIC alone ([KuicksilverEngine.h3Alone], row W2) whose server refuses this
     * client after its handshake: the server sends no SETTINGS then, and the connection's end came first. Before, that
     * read as an endpoint without Extended CONNECT (row XC: the next one), and the WebSocket went to the origin over TCP.
     */
    @Test fun negative_aLateRefusalOfAWebSocketsQuicOnlyEndpointFailsTheCall() =
        h3Test {
            withServer(http2 = true) { refusing ->
                val originSessions = kotlin.concurrent.atomics.AtomicInt(0)
                val (origin, port) =
                    testServer(configure = { http3 { enabled = false } }) {
                        install(io.ktor.server.websocket.WebSockets)
                        routing {
                            serverWebSocket("/ws") {
                                originSessions.addAndFetch(1)
                                for (f in incoming) continue
                            }
                        }
                    }
                try {
                    val gate = ReceiveGate()
                    val held = kotlin.concurrent.atomics.AtomicInt(0)
                    recordsClient(port, refusing, gate, webSockets = true).use { c ->
                        holdAtSetup(c, gate, refusing, held)
                        val e =
                            assertFails { c.webSocket("wss://server.test:$port/ws") { close() } }
                        val received = generateSequence(e) { it.cause }.filterIsInstance<TlsException.AlertReceived>().firstOrNull()
                        assertEquals(alert, received?.message, "$e")
                    }
                    assertEquals(1, held.load(), "the late path was taken, once")
                    assertEquals(0, originSessions.load(), "the origin was not tried after the refusal")
                } finally {
                    origin.stopSuspend(0, 0)
                }
            }
        }

    /**
     * The other side of the late rule: a records endpoint over QUIC alone whose server refuses this client's certificate
     * after the handshake with an alert that names no credential (handshake_failure, 40: a server with generic alerts,
     * `TlsConfig.Builder.Expert.genericAlerts`) is about that server alone (RFC 9460 section 3): the pool looks again as
     * for any connection that ended before the request used it, and the call goes on to the origin, which serves it.
     */
    @Test fun aLateNonCredentialAlertOfAQuicOnlyEndpointFallsToTheOrigin() =
        h3Test {
            val generic = quicOnlyServer(generic = true)
            val (origin, port) =
                testServer(configure = { http3 { enabled = false } }) { routing { get("/") { call.respondText("origin") } } }
            try {
                val refusing = generic.localAddress.port
                val gate = ReceiveGate()
                val held = kotlin.concurrent.atomics.AtomicInt(0)
                recordsClient(port, refusing, gate, clientIdentity = true).use { c ->
                    holdAtSetup(c, gate, refusing, held, alertCode = 40)
                    assertEquals("origin", c.get("https://server.test:$port/").bodyAsText())
                }
                // the setup h3Alone made, then each look of the request's (H3Pool.MAX_ACQUIRE_LOOKS)
                assertEquals(1 + 4, held.load(), "every look met the alert, and none took it for the call's answer")
            } finally {
                origin.stopSuspend(0, 0)
                generic.close()
            }
        }

    /**
     * A dual records endpoint (`h3` and `h2`) whose QUIC server refuses this client and whose TCP port takes no
     * connection: both setups of the race fail, TCP's with a transient refusal, and the call fails with the QUIC side's
     * refusal (row CC), not as a failed endpoint; the origin is not tried. The QUIC refusal is the one its handshake met,
     * held ([ReceiveGate]) and then thrown by the attempt as a refusal in the handshake is.
     */
    @Test fun negative_aDualEndpointWhoseQuicSideRefusesAndTcpSideIsClosedFailsTheCall() =
        h3Test {
            dualRefusal { c, gate, refusing, held ->
                (c.engine as KuicksilverEngine).h3.attemptConnectedForTest = { conn ->
                    holdUntilEnded(gate, conn, refusing, held)
                    throw conn.quic.closed.await()
                }
            }
        }

    /**
     * The other side: a dual endpoint whose QUIC side fails with an alert about that server alone (handshake_failure) and
     * whose TCP port takes no connection failed as an endpoint (RFC 9460 section 3): the origin serves the call.
     */
    @Test fun aDualEndpointWhoseQuicSideFailsWithAnotherAlertAndTcpSideIsClosedFallsToTheOrigin() =
        h3Test {
            dualRefusal(generic = true) { c, gate, refusing, held ->
                (c.engine as KuicksilverEngine).h3.attemptConnectedForTest = { conn ->
                    holdUntilEnded(gate, conn, refusing, held, alertCode = 40)
                    throw conn.quic.closed.await()
                }
            }
        }

    /**
     * The late form of [aDualEndpointWhoseQuicSideFailsWithAnotherAlertAndTcpSideIsClosedFallsToTheOrigin]: the QUIC
     * connection won the race and the alert ended it before the request used it; the pool looks again (1 + 4 handshakes,
     * H3Pool.MAX_ACQUIRE_LOOKS), the fallback finds no TCP listener, and the origin serves the call.
     */
    @Test fun aDualEndpointWhoseQuicSideFailsLateWithAnotherAlertAndTcpSideIsClosedFallsToTheOrigin() =
        h3Test {
            dualRefusal(generic = true, handshakes = 1 + 4) { c, gate, refusing, held ->
                holdAtSetup(c, gate, refusing, held, alertCode = 40)
            }
        }

    /**
     * The form of [aDualEndpointWhoseQuicSideFailsLateWithAnotherAlertAndTcpSideIsClosedFallsToTheOrigin] whose alert ends
     * the connection after the call took it, before its exchange ([H3Pool.afterAcquireForTest]): the exchange's failure
     * carries handshake_failure (40) to the fallback, which finds no TCP listener; an alert about that server alone is no
     * refusal of the client (row CC), so the endpoint failed and the origin serves the call.
     */
    @Test fun aDualEndpointWhoseQuicSideFailsWithAnotherAlertBeforeTheExchangeAndTcpSideIsClosedFallsToTheOrigin() =
        h3Test {
            dualRefusal(generic = true) { c, gate, refusing, held ->
                val pool = (c.engine as KuicksilverEngine).h3
                val last = kotlin.concurrent.atomics.AtomicReference<io.kuicksilver.http3.Http3Connection?>(null)
                pool.attemptConnectedForTest = { conn -> last.store(conn) }
                pool.afterAcquireForTest = {
                    last.load()?.let { holdUntilEnded(gate, it, refusing, held, alertCode = 40) } ?: gate.release()
                }
            }
        }

    /**
     * The same when the QUIC side's handshake completed on this side, its connection won the race, and the refusal ended
     * it before the request used it: the race's fallback to the endpoint's TCP side finds no listener there, and the call
     * fails with the QUIC refusal, not as a failed endpoint.
     */
    @Test fun negative_aDualEndpointWhoseQuicSideRefusesLateAndTcpSideIsClosedFailsTheCall() =
        h3Test {
            dualRefusal { c, gate, refusing, held -> holdAtSetup(c, gate, refusing, held) }
        }

    /**
     * A GET through a dual records endpoint whose QUIC side is [quicOnlyServer] (refusing this client) and whose TCP side
     * has no listener on the same port number; [hold] places the refusal. The call fails with certificate_required, after
     * one refused handshake, and the origin is not tried; with [generic] the origin serves it.
     */
    private suspend fun dualRefusal(
        // the QUIC server's alert is handshake_failure (40), about that server alone: the call goes on to the origin
        generic: Boolean = false,
        // the refused handshakes the call makes
        handshakes: Int = 1,
        hold: suspend (io.ktor.client.HttpClient, ReceiveGate, Int, kotlin.concurrent.atomics.AtomicInt) -> Unit,
    ) {
        val refusingServer = quicOnlyServer(generic = generic)
        val originRequests = kotlin.concurrent.atomics.AtomicInt(0)
        val (origin, port) =
            testServer(configure = { http3 { enabled = false } }) {
                routing {
                    get("/") {
                        originRequests.addAndFetch(1)
                        call.respondText("origin")
                    }
                }
            }
        try {
            val refusing = refusingServer.localAddress.port
            val gate = ReceiveGate()
            val held = kotlin.concurrent.atomics.AtomicInt(0)
            recordsClient(port, refusing, gate, alpn = listOf("h3", "h2"), clientIdentity = generic).use { c ->
                hold(c, gate, refusing, held)
                if (generic) {
                    assertEquals("origin", c.get("https://server.test:$port/").bodyAsText())
                } else {
                    val e = assertFails { c.get("https://server.test:$port/") }
                    val received = generateSequence(e) { it.cause }.filterIsInstance<TlsException.AlertReceived>().firstOrNull()
                    assertEquals(alert, received?.message, "$e")
                }
            }
            assertEquals(handshakes, held.load(), "the refused handshakes")
            assertEquals(if (generic) 1 else 0, originRequests.load(), "the origin is tried only after another alert")
        } finally {
            origin.stopSuspend(0, 0)
            refusingServer.close()
        }
    }

    /**
     * A bare HTTP/3 server on loopback (UDP alone: nothing listens on TCP at its port number) that requires a client
     * certificate: a client without one gets certificate_required (116). With [generic], it trusts a root that did not
     * sign the client's certificate and sends every verification failure as handshake_failure (40,
     * `TlsConfig.Builder.Expert.genericAlerts`) instead of unknown_ca.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun quicOnlyServer(generic: Boolean): io.kuicksilver.http3.Http3Endpoint =
        quicOnlyServerBound(generic).also { server ->
            // the tests rely on nothing taking TCP at this port number: a listener another test left there would serve
            // the endpoint's TCP side, so it fails here, plainly, and not as a wrong answer later
            val port = server.localAddress.port
            val selector =
                io.ktor.network.selector
                    .SelectorManager()
            try {
                val taken =
                    runCatching {
                        io.ktor.network.sockets
                            .aSocket(selector)
                            .tcp()
                            .connect("127.0.0.1", port)
                            .close()
                    }.isSuccess
                if (taken) {
                    server.close()
                    fail("TCP port $port of the QUIC-only server takes connections: another listener holds it")
                }
            } finally {
                selector.close()
            }
        }

    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun quicOnlyServerBound(generic: Boolean): io.kuicksilver.http3.Http3Endpoint =
        io.kuicksilver.http3.Http3Endpoint.bind(
            io.ktor.network.sockets
                .InetSocketAddress("127.0.0.1", 0),
            io.kuicksilver.quic.QuicEndpointConfig
                .Builder()
                .apply {
                    server =
                        io.kuicksilver.quic.QuicServerConfig
                            .Builder(
                                io.kuicksilver.tls.tlsConfig(io.kuicksilver.tls.TlsRole.Server) {
                                    alpn = listOf(io.kuicksilver.http3.Http3Endpoint.H3)
                                    identity = ClientFixtures.identity()
                                    clientAuth = ClientAuth.Required
                                    if (generic) {
                                        trust =
                                            io.kuicksilver.tls.TrustConfig
                                                .AnchoredCa(listOf(io.kuicksilver.tls.Certificate(RsaTestCert.root)))
                                        expert { genericAlerts = true }
                                    } else {
                                        trust = ClientFixtures.trust
                                    }
                                },
                            ).build()
                }.build(),
        )

    /**
     * The request path's refusal after the call took the connection, before its exchange ([H3Pool.afterAcquireForTest]):
     * a GET, whose request then meets the ended connection, and a POST, whose body could go again, fail with the alert,
     * and the origin over TCP is not tried.
     */
    @Test fun negative_aRefusalThatEndsTheConnectionBeforeTheExchangeFailsTheCall() =
        h3Test {
            for (post in listOf(false, true)) {
                withServer(http2 = true) { refusing ->
                    val originRequests = kotlin.concurrent.atomics.AtomicInt(0)
                    val (origin, port) =
                        testServer(configure = { http3 { enabled = false } }) {
                            routing {
                                get("/") {
                                    originRequests.addAndFetch(1)
                                    call.respondText("origin")
                                }
                                post("/") {
                                    originRequests.addAndFetch(1)
                                    call.respondText("origin")
                                }
                            }
                        }
                    try {
                        val gate = ReceiveGate()
                        val held = kotlin.concurrent.atomics.AtomicInt(0)
                        recordsClient(port, refusing, gate).use { c ->
                            val pool = (c.engine as KuicksilverEngine).h3
                            val last = kotlin.concurrent.atomics.AtomicReference<io.kuicksilver.http3.Http3Connection?>(null)
                            pool.attemptConnectedForTest = { conn -> last.store(conn) }
                            pool.afterAcquireForTest = { last.load()?.let { holdUntilEnded(gate, it, refusing, held) } ?: gate.release() }
                            val e =
                                assertFails {
                                    if (post) {
                                        c.post(
                                            "https://server.test:$port/",
                                        ) { setBody("a body") }
                                    } else {
                                        c.get("https://server.test:$port/")
                                    }
                                }
                            val received =
                                generateSequence(e) { it.cause }.filterIsInstance<TlsException.AlertReceived>().firstOrNull()
                            assertEquals(alert, received?.message, "post=$post: $e")
                        }
                        assertEquals(1, held.load(), "post=$post: the late path was taken, once")
                        assertEquals(0, originRequests.load(), "post=$post: the origin was not tried after the refusal")
                    } finally {
                        origin.stopSuspend(0, 0)
                    }
                }
            }
        }

    /**
     * A dual records endpoint (QUIC and TCP, RFC 9460 section 7.1.2) whose server refuses this client on both: the race's
     * two setups fail, the TCP one with the refusal, which is the call's answer as at a TCP-only endpoint; the origin is
     * not tried, whatever the order.
     */
    @Test fun negative_aDualRecordsEndpointThatRefusesTheClientOnBothFailsTheCall() =
        h3Test {
            for (http2 in listOf(true, false)) {
                withServer(http2 = http2) { refusing ->
                    val originRequests = kotlin.concurrent.atomics.AtomicInt(0)
                    val (origin, port) =
                        testServer(configure = { http3 { enabled = false } }) {
                            routing {
                                get("/") {
                                    originRequests.addAndFetch(1)
                                    call.respondText("origin")
                                }
                            }
                        }
                    try {
                        val name = "_$port._https.server.test"
                        val record =
                            io.kuicksilver.ktor.client.dns
                                .SvcbRecord(1, "svc.server.test", listOf("h3", "h2"), false, refusing, emptyList(), emptyList(), 300, name)
                        repeat(ROUNDS) { round ->
                            testClient(Http3Discovery.Auto, engine = {
                                resolverForTest = { _, p ->
                                    listOf(
                                        io.kuicksilver.ktor.network
                                            .TcpAddress(byteArrayOf(127, 0, 0, 1), p),
                                    )
                                }
                                network { httpsRecords = HttpsRecordsForTest { if (it == name) listOf(record) else emptyList() } }
                            }).use { c ->
                                val e = assertFails { c.get("https://server.test:$port/") }
                                val received =
                                    generateSequence(e) { it.cause }.filterIsInstance<TlsException.AlertReceived>().firstOrNull()
                                assertEquals(alert, received?.message, "http2=$http2 round $round: $e")
                            }
                        }
                        assertEquals(0, originRequests.load(), "http2=$http2: the origin was not tried after the refusal")
                    } finally {
                        origin.stopSuspend(0, 0)
                    }
                }
            }
        }

    /**
     * A WebTransport session through the HTTPS records to an endpoint that refuses this client after its handshake: the
     * alert is held until the session reaches [step] (null: the pool's count of the connection; "main": the session's look
     * at the pool's counted connection; else a `webTransportStepForTest` step), then ends the connection. With [cancel] the
     * caller is cancelled there, once the connection ended, and must see its cancellation.
     */
    private suspend fun lateRefusal(
        step: String?,
        cancel: Boolean = false,
        check: (held: Int) -> Unit,
    ) {
        withServer(http2 = true) { refusing ->
            val originSessions = kotlin.concurrent.atomics.AtomicInt(0)
            val (origin, port) =
                testServer(configure = { http3 { webTransport { enabled = true } } }) {
                    routing {
                        webTransport("/wt") { session ->
                            originSessions.addAndFetch(1)
                            session.closed.await()
                        }
                    }
                }
            try {
                val gate = ReceiveGate()
                val held = kotlin.concurrent.atomics.AtomicInt(0)
                recordsClient(port, refusing, gate).use { c ->
                    val pool = (c.engine as KuicksilverEngine).h3
                    when (step) {
                        null -> {
                            pool.beforeCountForTest = { conn -> holdUntilEnded(gate, conn, refusing, held) }
                        }

                        "main" -> {
                            pool.beforeCountForTest = { conn -> if (conn.remotePort() != refusing) gate.release() }
                            pool.sessionMainForTest = { conn -> holdUntilEnded(gate, conn, refusing, held) }
                        }

                        else -> {
                            // the origin's connection, should the session go there, is not held
                            pool.beforeCountForTest = { conn -> if (conn.remotePort() != refusing) gate.release() }
                            val last = kotlin.concurrent.atomics.AtomicReference<io.kuicksilver.http3.Http3Connection?>(null)
                            pool.attemptConnectedForTest = { conn -> last.store(conn) }
                            pool.webTransportStepForTest = { s ->
                                val conn = last.load()
                                if (s == step && conn != null) {
                                    holdUntilEnded(gate, conn, refusing, held)
                                    if (cancel) {
                                        kotlinx.coroutines.currentCoroutineContext()[kotlinx.coroutines.Job]!!.cancel()
                                        kotlinx.coroutines.yield()
                                    }
                                } else {
                                    gate.release()
                                }
                            }
                        }
                    }
                    if (cancel) {
                        val r =
                            kotlinx.coroutines.supervisorScope {
                                val session = async { c.webTransport("https://server.test:$port/wt").close(0, "") }
                                runCatching { session.await() }
                            }
                        assertIs<kotlinx.coroutines.CancellationException>(r.exceptionOrNull(), "$r")
                    } else {
                        val e = assertFails { c.webTransport("https://server.test:$port/wt").close(0, "") }
                        val received = generateSequence(e) { it.cause }.filterIsInstance<TlsException.AlertReceived>().firstOrNull()
                        assertEquals(alert, received?.message, "$e")
                    }
                }
                check(held.load())
                assertEquals(0, originSessions.load(), "the origin was not tried after the refusal")
            } finally {
                origin.stopSuspend(0, 0)
            }
        }
    }

    /**
     * Holds the alert at each setup of the pool's connection to [refusing] ([H3Pool.setupMadeForTest], once its handshake
     * completed on this side): h3Alone takes the connection its setup made, so the alert ends it before the call uses it.
     */
    private fun holdAtSetup(
        c: io.ktor.client.HttpClient,
        gate: ReceiveGate,
        refusing: Int,
        held: kotlin.concurrent.atomics.AtomicInt,
        alertCode: Int = 116,
    ) {
        val pool = (c.engine as KuicksilverEngine).h3
        val last = kotlin.concurrent.atomics.AtomicReference<io.kuicksilver.http3.Http3Connection?>(null)
        pool.attemptConnectedForTest = { conn -> last.store(conn) }
        pool.setupMadeForTest = {
            val conn = last.load()
            if (conn != null) holdUntilEnded(gate, conn, refusing, held, alertCode) else gate.release()
        }
    }

    /**
     * Lets the alert [gate] holds end [conn] when it goes to the refusing server, and checks that it was held (armed by
     * this connection's handshake) and that the connection ended with [alertCode]; any other connection only goes on.
     */
    private suspend fun holdUntilEnded(
        gate: ReceiveGate,
        conn: io.kuicksilver.http3.Http3Connection,
        refusing: Int,
        held: kotlin.concurrent.atomics.AtomicInt,
        alertCode: Int = 116,
    ) {
        val armed = gate.release()
        if (conn.remotePort() != refusing) return
        assertTrue(armed, "the alert was held from this connection's handshake")
        // the QUIC transport's end, the first the pool can see: the HTTP/3 session learns of it a moment later
        val end = conn.quic.closed.await()
        assertEquals(alertCode, (end.cause as? TlsException.AlertReceived)?.code, "$end")
        held.addAndFetch(1)
    }

    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private fun io.kuicksilver.http3.Http3Connection.remotePort(): Int =
        quic.paths
            .first()
            .remoteAddress.port

    /**
     * A client with Auto discovery whose HTTPS records send server.test:[port] to the QUIC endpoint at [endpoint], with
     * [gate] on its endpoints; [webSockets] installs the WebSockets plugin, [clientIdentity] gives it a certificate.
     */
    @OptIn(io.kuicksilver.annotations.DelicateKuicksilverApi::class)
    private fun recordsClient(
        port: Int,
        endpoint: Int,
        gate: ReceiveGate,
        webSockets: Boolean = false,
        clientIdentity: Boolean = false,
        // the record's ALPN: `h3` alone is QUIC-only (no-default-alpn), more is a dual endpoint (RFC 9460 section 7.1.2)
        alpn: List<String> = listOf("h3"),
    ) = run {
        val name = "_$port._https.server.test"
        val record =
            io.kuicksilver.ktor.client.dns
                .SvcbRecord(1, "svc.server.test", alpn, alpn == listOf("h3"), endpoint, emptyList(), emptyList(), 300, name)
        testClient(Http3Discovery.Auto, engine = {
            resolverForTest = { _, p ->
                listOf(
                    io.kuicksilver.ktor.network
                        .TcpAddress(byteArrayOf(127, 0, 0, 1), p),
                )
            }
            tls {
                keylog = gate.keylog
                if (clientIdentity) identity = ClientFixtures.identity()
            }
            http3 { endpointIoForTest = { local -> gate.open(local) } }
            network { httpsRecords = HttpsRecordsForTest { if (it == name) listOf(record) else emptyList() } }
        }) { if (webSockets) install(io.ktor.client.plugins.websocket.WebSockets) }
    }

    /**
     * The other side of the rule: an endpoint of the HTTPS records whose certificate fails this client's verification
     * (an RSA leaf under a root the client does not trust) is a failed endpoint (RFC 9460 section 3), not the server's
     * refusal of the client: the origin is tried next and serves the call, verified the same way.
     */
    @Test fun aRecordsEndpointWhoseCertificateFailsVerificationFallsToTheOrigin() =
        clientTest {
            val (untrusted, untrustedPort) =
                testServer(configure = { http3 { enabled = false } }, tls = {
                    tls {
                        identity =
                            io.kuicksilver.tls.TlsIdentity
                                .fromDer(listOf(RsaTestCert.leaf), RsaTestCert.key.copyOf())
                    }
                }) { routing { get("/") { call.respondText("untrusted") } } }
            val (origin, port) =
                testServer(configure = { http3 { enabled = false } }) { routing { get("/") { call.respondText("origin") } } }
            try {
                val name = "_$port._https.server.test"
                val record =
                    io.kuicksilver.ktor.client.dns
                        .SvcbRecord(1, "svc.server.test", listOf("h2"), false, untrustedPort, emptyList(), emptyList(), 300, name)
                testClient(Http3Discovery.Auto, engine = {
                    resolverForTest = { _, p ->
                        listOf(
                            io.kuicksilver.ktor.network
                                .TcpAddress(byteArrayOf(127, 0, 0, 1), p),
                        )
                    }
                    network { httpsRecords = HttpsRecordsForTest { if (it == name) listOf(record) else emptyList() } }
                }).use { c ->
                    assertEquals("origin", c.get("https://server.test:$port/").bodyAsText())
                }
            } finally {
                origin.stopSuspend(0, 0)
                untrusted.stopSuspend(0, 0)
            }
        }

    /**
     * The other alerts are about one endpoint, not this client (RFC 9460 section 3: the next endpoint, then the origin): a
     * records endpoint whose server offers no protocol the client does answers no_application_protocol (120, RFC 7301
     * section 3.2) and the origin serves the call. Before, every alert but internal_error and user_canceled failed the
     * call there.
     */
    @Test fun aRecordsEndpointWithAnotherAlertFallsToTheOrigin() =
        clientTest {
            val (origin, port) =
                testServer(configure = { http3 { enabled = false } }) { routing { get("/") { call.respondText("origin") } } }
            try {
                tlsWithSilentUdp(alpn = listOf("x-none"), silentUdp = false, handler = { _, _, _, _ -> }) { other ->
                    val name = "_$port._https.server.test"
                    val record =
                        io.kuicksilver.ktor.client.dns
                            .SvcbRecord(1, "svc.server.test", listOf("h2"), false, other, emptyList(), emptyList(), 300, name)
                    testClient(Http3Discovery.Auto, engine = {
                        resolverForTest = { _, p ->
                            listOf(
                                io.kuicksilver.ktor.network
                                    .TcpAddress(byteArrayOf(127, 0, 0, 1), p),
                            )
                        }
                        network { httpsRecords = HttpsRecordsForTest { if (it == name) listOf(record) else emptyList() } }
                    }).use { c ->
                        assertEquals("origin", c.get("https://server.test:$port/").bodyAsText())
                    }
                }
            } finally {
                origin.stopSuspend(0, 0)
            }
        }

    /**
     * The POST variant of [negative_preferredFailsAsOverTcpWhicheverOrder]: whichever setup wins the race, the POST fails
     * as over TCP. When HTTP/3 wins (its handshake completed on this side before the server's certificate_required came)
     * the request went out on the QUIC connection, whose handshake the server then refused before HANDSHAKE_DONE (a
     * CRYPTO_ERROR): it processed nothing (RFC 9001 section 5.7), so the POST goes over TCP, where it fails as there.
     * Before, only an idempotent request fell back, and the POST failed with the QUIC close in those rounds. Which setup
     * wins is the host's timing; H3FailureFactsTest has the classification itself.
     */
    @Test fun negative_preferredPostFailsAsOverTcpWhicheverOrder() =
        h3Test {
            withServer(http2 = true) { port ->
                repeat(ROUNDS) { round ->
                    val e =
                        assertFails {
                            testClient(Http3Discovery.Preferred).use { c -> c.post("https://127.0.0.1:$port/") { setBody("a body") } }
                        }
                    assertIs<Http2Exception.ConnectionClosed>(e, "round $round: the POST fails as over TCP: $e")
                    assertEquals("the connection was lost: $alert", e.message, "round $round")
                    assertEquals(emptyList(), e.suppressedExceptions.filter { it !is FailureDiagnostics }, "round $round: $e")
                }
            }
        }

    private suspend fun withServer(
        http2: Boolean,
        block: suspend (port: Int) -> Unit,
    ) {
        val (server, port) =
            testServer(configure = { http2 { enabled = http2 } }, tls = {
                tls {
                    clientAuth = ClientAuth.Required
                    clientTrust = ClientFixtures.trust
                }
            }) {
                routing { get("/") { call.respondText("unreachable") } }
            }
        try {
            block(port)
        } finally {
            server.stopSuspend(100, 1000)
        }
    }

    private companion object {
        const val ROUNDS = 8
    }
}
