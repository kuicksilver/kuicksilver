// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.readFully
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.http3.H3Fixtures
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3EarlyDataPolicy
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3Settings
import io.kuicksilver.http3.MemoryNet
import io.kuicksilver.http3.TestCerts
import io.kuicksilver.http3.acceptUnlessCancelled
import io.kuicksilver.http3.acceptWebTransport
import io.kuicksilver.http3.frame.ControlFrames
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.webTransport
import io.kuicksilver.http3.webtransport.awaitFlow
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.runtime.QuicStreamLimits
import io.kuicksilver.testkit.beforeNextLook
import io.kuicksilver.testkit.virtualTest
import io.kuicksilver.tls.KslQuicCrypto
import io.kuicksilver.tls.RuntimeSeams
import io.kuicksilver.tls.TlsIdentity
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.tlsConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** The whole of a test that goes through several of the server's probe timeouts or connections. */
private val WHOLE = 3.seconds

/** The time the critical streams get in the tests of that deadline. */
private val CRITICAL_DEADLINE = 200.milliseconds

/** HTTP/3 over 0-RTT (RFC 8470, RFC 9114 section 7.2.4.2, ADR-0015): early safe requests, gated unsafe ones, 425 and replay. */
@OptIn(ExperimentalKuicksilverApi::class, ExperimentalAtomicApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)
class EarlyDataTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private class Seen(
        val method: String,
        val early: Boolean,
        val handshakeDone: Boolean,
    )

    private class Fixture(
        /** The test's virtual time: both endpoints, the sessions, the network and the server's handlers run in it. */
        seams: RuntimeSeams,
        policy: Http3EarlyDataPolicy,
        private val clientSettings: Http3Settings = Http3Settings.Default,
        /** Handles the server's CONNECT requests instead of the echo (which reads the body first). */
        private val onConnect: (suspend (io.kuicksilver.http3.Http3ServerRequest, Http3Connection) -> Unit)? = null,
        /** The client endpoint's qlog sink: it traces every client connection, the warm-up's included. */
        private val clientQlog: io.kuicksilver.quic.QlogSink? = null,
        settings: Http3Settings.Builder.() -> Unit = {},
    ) : AutoCloseable {
        val net = MemoryNet(seams)
        private val a = net.open(InetSocketAddress("10.0.0.1", 1111))
        private val b = net.open(InetSocketAddress("10.0.0.2", 443))

        @kotlin.concurrent.Volatile var last: Seen? = null
        val executions = AtomicInt(0)

        /** Server connections in accept order (one writer, the accept loop). */
        @kotlin.concurrent.Volatile var accepted: List<Http3Connection> = emptyList()

        /** Requests that came in 0-RTT and the server's gate held for the handshake (RFC 8470), over all connections. */
        val heldEarly: Int get() = accepted.sumOf { it.session.earlyHeldForHandshake.load() }

        // accept()/acceptRequest() end with an exception when the endpoint or a connection closes: on Kotlin/Native an
        // unhandled one would end the test process
        val scope = CoroutineScope(seams + SupervisorJob() + seams.dispatcher + kotlinx.coroutines.CoroutineExceptionHandler { _, _ -> })
        lateinit var server: Http3Endpoint
        lateinit var client: Http3Endpoint
        val serverSettings: Http3Settings =
            http3Settings {
                earlyData = policy
                settings()
            }

        suspend fun start() {
            server =
                Http3Endpoint.bind(
                    b.localAddress,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server = QuicServerConfig.Builder(H3Fixtures.server()).apply { acceptEarlyData = true }.build()
                            runtime {
                                crypto = KslQuicCrypto
                                io = { b }
                            }
                        }.build(),
                    serverSettings,
                )
            client =
                Http3Endpoint.bind(
                    a.localAddress,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            runtime {
                                crypto = KslQuicCrypto
                                io = { a }
                            }
                            observability { qlog = clientQlog }
                        }.build(),
                )
            scope.launch {
                while (true) {
                    val c = acceptUnlessCancelled { server.accept() }
                    accepted = accepted + c
                    scope.launch {
                        // each connection on its own: a closed one must not end the accept loop
                        while (true) {
                            val r = c.acceptRequest()
                            scope.launch {
                                if (r.method == "CONNECT" && onConnect != null) return@launch onConnect(r, c)
                                r.body.readAllBytes()
                                if (r.method == "POST") executions.incrementAndFetch()
                                last = Seen(r.method, r.receivedEarly, c.quic.isHandshakeComplete)
                                r.respond(200, Http3Headers.Empty).also {
                                    it.output.writeFully("${r.method} ok".encodeToByteArray())
                                    it.finish()
                                }
                            }
                        }
                    }
                }
            }
        }

        /** A first connection that leaves the client endpoint a ticket (with the server's SETTINGS kept in it). */
        suspend fun warmUp() {
            val c = connectEarly()
            repeat(2) { assertEquals(200, c.request(get()).also { it.body.readAllBytes() }.status) }
            c.peerSettings.first { it != null }
            c.close()
        }

        /**
         * Drops the server's datagrams to the client until [until] holds: neither side can complete the handshake
         * before the server has seen what the client sent in 0-RTT, however slowly the machine runs (a 50 ms delay
         * alone let a loaded one finish the handshake first: the request then met a complete handshake, or went in
         * 1-RTT). The server's probe timeout sends its flight again once [until] holds.
         */
        fun holdServerFlightUntil(until: () -> Boolean) {
            net.drop = { from, to, _ ->
                (from == b.localAddress && to == a.localAddress && !until()).also { if (it) heldDatagrams.incrementAndFetch() }
            }
        }

        /** The server's datagrams [holdServerFlightUntil] dropped: none means its condition held from the start. */
        val heldDatagrams = AtomicInt(0)

        /** A connection with the fixture's client settings, in 0-RTT when a ticket allows. */
        suspend fun connectEarly(): Http3Connection =
            client.connectEarly(server.localAddress, H3Fixtures.client(), settings = clientSettings)

        fun get(early: Boolean = false) =
            http3Request("GET", "server.test", "/") {
                @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                allowEarlyData = early
            }

        fun post(early: Boolean = false) =
            http3Request("POST", "server.test", "/order") {
                @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                allowEarlyData = early
            }

        override fun close() {
            scope.cancel()
            client.close()
            server.close()
        }
    }

    /**
     * RFC 9297 section 2.1.1: a server "MUST NOT reduce" SETTINGS_H3_DATAGRAM for 0-RTT. The setting is bound into the
     * ticket's early-data context: a ticket from a server with H3_DATAGRAM=1 gives no 0-RTT to one (sharing its ticket
     * keys) that now sends 0, while the same settings accept it.
     */
    @Test fun h3DatagramChangeInvalidatesEarlyData(): Unit =
        virtualTest {
            withTimeout(PROMPT) {
                for ((resumerDatagrams, expected) in listOf(true to true, false to false)) {
                    assertEquals(
                        expected,
                        earlyAcceptedAfterResuming(
                            issuer = http3Settings {},
                            resumer =
                                http3Settings {
                                    h3Datagram =
                                        resumerDatagrams
                                },
                        ),
                    )
                }
            }
        }

    /**
     * Control frames written in 0-RTT are kept to be sent again if the server rejects it (RFC 9001 section 4.6.2 drops the
     * early control stream). Once the handshake accepted the 0-RTT that copy has no use: it is released, so the
     * PRIORITY_UPDATE and GOAWAY frames of a long connection are not kept for its whole life.
     */
    @Test fun negative_acceptedZeroRttReleasesTheEarlyControlCopy(): Unit =
        virtualTest {
            withTimeout(FIRST_PTO + PROMPT) {
                val accepted =
                    earlyAcceptedAfterResuming(
                        issuer = http3Settings {},
                        resumer = http3Settings {},
                        beforeRequest = { c, _ ->
                            c.session.sendControl(FrameType.GOAWAY, ControlFrames.goAwayPayload(8))
                            withContext(c.session.dispatcher) { assertEquals(1, c.session.earlyControl?.size, "a frame kept in 0-RTT") }
                        },
                    ) { c, _ ->
                        awaitCondition("the early control copy released") {
                            withContext(c.session.dispatcher) { c.session.earlyControl == null }
                        }
                    }
                assertEquals(true, accepted)
            }
        }

    /** A client gets a ticket from a server with [issuer] settings, then resumes with 0-RTT at another with [resumer] and the same ticket keys. */
    private suspend fun earlyAcceptedAfterResuming(
        issuer: Http3Settings,
        resumer: Http3Settings,
        earlyRequest: Boolean = false,
        resumerRequests: AtomicInt = AtomicInt(0),
        clientSettings: Http3Settings = Http3Settings.Default,
        responseHeaders: Http3Headers = Http3Headers.Empty,
        /**
         * Runs right after `connectEarly`, while the network drops the server's packets to the client (the client is in
         * 0-RTT; the server's PTO sends them again), with a function that stops the dropping; it stops when this returns at
         * the latest. With [early] and nothing given the first flight is dropped, so that the request leaves before the answer.
         */
        beforeRequest: (suspend (Http3Connection, () -> Unit) -> Unit)? = if (earlyRequest) ({ _, _ -> beforeNextLook() }) else null,
        /** Sees the client's socket. */
        clientIo: (io.kuicksilver.http3.MemoryIo) -> Unit = {},
        /**
         * 1 while the network drops the server's packets to the resuming client (the client stays in 0-RTT); the test sets it
         * to 0, and the server's PTO then sends them again. Dropped, not queued: what the test holds back comes later, not in
         * the order it was sent.
         */
        clientHold: AtomicInt? = null,
        /** Sees the resuming client's HTTP/3 session before it starts. */
        clientSession: ((H3Session) -> Unit)? = null,
        /** The transport the resuming client's HTTP/3 session runs on, made from its QUIC connection. */
        clientTransport: ((io.kuicksilver.quic.QuicConnection) -> io.kuicksilver.quic.QuicConnection)? = null,
        /** false: the test ends the connection in [beforeRequest]; no request follows and the result is null. */
        sendRequest: Boolean = true,
        /** The resuming server's QUIC settings (its transport parameters). */
        resumerQuic: io.kuicksilver.quic.QuicConfig? = null,
        /** Answers the resuming server's CONNECT requests instead of the 204. */
        onResumerConnect: (suspend (io.kuicksilver.http3.Http3ServerRequest) -> Unit)? = null,
        /** Whether [earlyRequest] has to leave in 0-RTT, checked here: false where a test sets the time of the server's answer itself. */
        early: Boolean = earlyRequest,
        /** Runs once the early request was answered, with the client connection and the resuming server's connections. */
        after: suspend (Http3Connection, () -> List<Http3Connection>) -> Unit = { _, _ -> },
    ): Boolean? {
        val seams = currentCoroutineContext()[RuntimeSeams]
        val net = MemoryNet(seams)
        val a = net.open(InetSocketAddress("10.0.0.1", 1111))
        clientIo(a)
        val b1 = net.open(InetSocketAddress("10.0.0.2", 443))
        val b2 = net.open(InetSocketAddress("10.0.0.3", 443))
        val scope =
            CoroutineScope(
                (seams ?: EmptyCoroutineContext) + SupervisorJob() + (seams?.dispatcher ?: Dispatchers.Default) +
                    kotlinx.coroutines.CoroutineExceptionHandler { _, _ -> },
            )

        suspend fun server(
            io: io.kuicksilver.quic.DatagramIo,
            settings: Http3Settings,
            quicConfig: io.kuicksilver.quic.QuicConfig? = null,
        ) = Http3Endpoint.bind(
            io.localAddress,
            QuicEndpointConfig
                .Builder()
                .apply {
                    val tls =
                        tlsConfig(TlsRole.Server) {
                            alpn = listOf("h3")
                            identity = TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())
                        }
                    this.server =
                        QuicServerConfig
                            .Builder(tls)
                            .apply {
                                acceptEarlyData = true
                                quicConfig?.let { quic = it }
                            }.build()
                    runtime { crypto = KslQuicCrypto }
                    runtime { this.io = { io } }
                }.build(),
            settings,
        )
        val first = server(b1, issuer)
        val second =
            try {
                Http3Endpoint.allowFewerUniStreamsForTest = resumerQuic != null
                server(b2, resumer, resumerQuic)
            } finally {
                Http3Endpoint.allowFewerUniStreamsForTest = false
            }
        val client =
            Http3Endpoint.bind(
                a.localAddress,
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        runtime { crypto = KslQuicCrypto }
                        runtime { io = { a } }
                    }.build(),
            )
        val resumed = kotlin.concurrent.atomics.AtomicReference<List<Http3Connection>>(emptyList())
        val cameEarly = AtomicInt(0) // requests the resuming server took in 0-RTT
        try {
            for (srv in listOf(first, second)) {
                scope.launch {
                    while (true) {
                        val c = acceptUnlessCancelled { srv.accept() }
                        if (srv === second) resumed.store(resumed.load() + c)
                        scope.launch {
                            while (true) {
                                val r = c.acceptRequest()
                                if (srv === second) resumerRequests.incrementAndFetch()
                                if (srv === second && r.receivedEarly) cameEarly.incrementAndFetch()
                                scope.launch {
                                    if (srv === second && r.method == "CONNECT" && onResumerConnect != null) {
                                        onResumerConnect(r)
                                    } else {
                                        r.respond(204, responseHeaders).finish()
                                    }
                                }
                            }
                        }
                    }
                }
            }
            val warm = client.connectEarly(first.localAddress, H3Fixtures.client())
            repeat(2) { assertEquals(204, warm.request(http3Request("GET", "server.test", "/")).status) } // the ticket arrives
            warm.close()
            val holding = clientHold ?: AtomicInt(if (beforeRequest != null) 1 else 0)
            net.drop = { _, to, _ -> holding.load() == 1 && to == a.localAddress }
            // the hook is global: the first client session made from here on is this connection's, and only that one gets the
            // per-session hooks (a hook that waits for a rejection would spin on any other session)
            val taken = kotlin.concurrent.atomics.AtomicInt(0)
            if (clientSession != null) {
                H3Session.createdForTest = { if (!it.isServer && taken.compareAndSet(0, 1)) clientSession(it) }
            }
            val c =
                try {
                    if (clientTransport != null) Http3Endpoint.earlyTransportForTest = clientTransport
                    client.connectEarly(second.localAddress, H3Fixtures.client(), settings = clientSettings)
                } finally {
                    H3Session.createdForTest = null
                    Http3Endpoint.earlyTransportForTest = null
                }
            beforeRequest?.invoke(c) { holding.store(0) }
            holding.store(0)
            if (!sendRequest) return null
            val request =
                http3Request("GET", "server.test", "/") {
                    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                    allowEarlyData = earlyRequest
                }
            assertEquals(204, c.request(request).status)
            c.quic.awaitHandshake()
            if (early) {
                val accepted = c.quic.earlyDataAccepted == true
                val sentAgain = withContext(c.session.dispatcher) { c.session.earlyRejectedRetries }
                assertEquals(if (accepted) 0 else 1, sentAgain, "the request was lost with the rejected 0-RTT and sent again")
                assertEquals(if (accepted) 1 else 0, cameEarly.load(), "the server took the request in 0-RTT")
            }
            after(c) { resumed.load() }
            return c.quic.earlyDataAccepted
        } finally {
            scope.cancel()
            client.close()
            first.close()
            second.close()
        }
    }

    /**
     * The critical streams of a 0-RTT connection are not held to a deadline when the peer's parameters (remembered, then
     * those of the handshake) allow the three unidirectional streams: a deadline there measured only this host's own
     * progress, and a loaded host closed connections to healthy servers. With a zero deadline, standing for a host that
     * cannot open and write them in any time, the early connection works whether the server accepts the 0-RTT, rejects it
     * (the streams are opened again under the new parameters), or the connection ends before the server's answer.
     */
    @Test fun negative_zeroRttIsNotHeldToTheCriticalStreamsDeadline(): Unit =
        virtualTest {
            H3Session.criticalStreamsDeadlineForTest = kotlin.time.Duration.ZERO
            try {
                withTimeout(FIRST_PTO * 2 + PROMPT) {
                    assertEquals(
                        true,
                        earlyAcceptedAfterResuming(issuer = http3Settings {}, resumer = http3Settings {}, earlyRequest = true),
                    )
                    assertEquals(
                        false,
                        earlyAcceptedAfterResuming(
                            issuer = http3Settings {},
                            resumer = http3Settings { h3Datagram = false },
                            earlyRequest = true,
                        ),
                    )
                    val ended = kotlinx.coroutines.CompletableDeferred<Throwable?>()
                    val answer =
                        earlyAcceptedAfterResuming(
                            issuer = http3Settings {},
                            resumer = http3Settings {},
                            sendRequest = false,
                            beforeRequest = { c, _ ->
                                // the network drops the server's packets meanwhile: its answer has not arrived
                                assertFalse(c.quic.isHandshakeComplete, "the server's answer arrived")
                                c.close() // before the server's answer
                                ended.complete(withTimeout(FIRST_PTO * 2 + PROMPT) { c.closed.await() })
                            },
                        )
                    assertNull(answer)
                    val end = withTimeout(FIRST_PTO * 2 + PROMPT) { ended.await() }
                    assertFalse(
                        end is io.kuicksilver.http3.Http3Exception.Protocol &&
                            end.h3Code == io.kuicksilver.http3.Http3ErrorCode.GENERAL_PROTOCOL_ERROR,
                        "the connection ended for its critical streams: $end",
                    )
                }
            } finally {
                H3Session.criticalStreamsDeadlineForTest = null
            }
        }

    /**
     * RFC 9114 section 6.2 in 0-RTT: the remembered limits allowed the three unidirectional streams, so the attempt to open
     * the critical streams began without a deadline; the server then rejects the 0-RTT with transport parameters that allow
     * two (RFC 9000 section 7.4.1: the new ones apply), while that attempt is still opening its streams. From the answer on
     * the attempt is held to the deadline like one that began with such a limit, and the connection ends with
     * H3_GENERAL_PROTOCOL_ERROR; before, its third open waited until the connection ended.
     */
    @Test fun negative_rejectionWithFewerUniStreamsDuringTheAttemptGetsTheDeadline(): Unit =
        virtualTest {
            H3Session.criticalStreamsDeadlineForTest = CRITICAL_DEADLINE
            try {
                // connectEarly returns once the SETTINGS went out, so here it throws the connection's error; before, it
                // waited until the connection ended
                val e =
                    assertFailsWith<io.kuicksilver.http3.Http3Exception.Protocol> {
                        withTimeout(WHOLE) {
                            earlyAcceptedAfterResuming(
                                issuer = http3Settings {},
                                resumer = http3Settings {},
                                resumerQuic = io.kuicksilver.quic.quicConfig { expert { maxUniStreams = 2 } },
                                clientHold = AtomicInt(0), // the server's answer is not held back
                                sendRequest = false,
                                clientSession = { session ->
                                    // the first attempt (generation 0, in 0-RTT) waits for the server's answer before it
                                    // opens anything
                                    session.criticalAttemptHookForTest = { step, gen ->
                                        if (step == H3Session.AttemptStep.Started && gen == 0) session.quic.awaitHandshake()
                                    }
                                },
                            )
                        }
                    }
                assertEquals(io.kuicksilver.http3.Http3ErrorCode.GENERAL_PROTOCOL_ERROR, e.h3Code)
                assertTrue(elapsed in CRITICAL_DEADLINE..CRITICAL_DEADLINE + PROMPT, "at the deadline: $elapsed")
            } finally {
                H3Session.criticalStreamsDeadlineForTest = null
            }
        }

    /**
     * The attempt chooses its deadline from two reads, whether the handshake is complete and how many unidirectional streams
     * may be opened. The server's answer (a rejection whose transport parameters allow two) lands between them here. With the
     * limit read first the attempt saw the remembered three and then a complete handshake, took no deadline and no watch,
     * and its third open waited until the connection ended; with the handshake state read first it sees the new limit and
     * gets the deadline.
     */
    @Test fun negative_answerBetweenTheDeadlineReadsStillGetsTheDeadline(): Unit =
        virtualTest {
            H3Session.criticalStreamsDeadlineForTest = CRITICAL_DEADLINE
            try {
                val e =
                    assertFailsWith<io.kuicksilver.http3.Http3Exception.Protocol> {
                        withTimeout(WHOLE) {
                            earlyAcceptedAfterResuming(
                                issuer = http3Settings {},
                                resumer = http3Settings {},
                                resumerQuic = io.kuicksilver.quic.quicConfig { expert { maxUniStreams = 2 } },
                                clientHold = AtomicInt(0),
                                sendRequest = false,
                                clientSession = { session ->
                                    session.criticalReadsHookForTest = { gen -> if (gen == 0) session.quic.awaitHandshake() }
                                },
                            )
                        }
                    }
                assertEquals(io.kuicksilver.http3.Http3ErrorCode.GENERAL_PROTOCOL_ERROR, e.h3Code)
                assertTrue(elapsed in CRITICAL_DEADLINE..CRITICAL_DEADLINE + PROMPT, "at the deadline: $elapsed")
            } finally {
                H3Session.criticalStreamsDeadlineForTest = null
            }
        }

    /**
     * RFC 9001 section 4.6.2: a rejected 0-RTT resets every stream the client opened, so an early request is lost with it;
     * the client sends it again on a new stream after the handshake (a safe method, so repeating it is allowed: RFC 9110
     * section 9.2.2), once, and the caller gets the answer. The server sees the request exactly once.
     */
    @Test fun earlyRequestIsSentAgainAfterRejection(): Unit =
        virtualTest {
            withTimeout(FIRST_PTO + PROMPT) {
                val seen = AtomicInt(0)
                val accepted =
                    earlyAcceptedAfterResuming(
                        issuer = http3Settings {},
                        resumer = http3Settings { h3Datagram = false },
                        earlyRequest = true,
                        resumerRequests = seen,
                    ) // which checks that it left in 0-RTT and was sent again once
                assertEquals(false, accepted)
                assertEquals(1, seen.load())
            }
        }

    /**
     * RFC 9114 section 7.2.4.2: "Endpoints MUST NOT require any data to be received from the peer prior to sending the
     * SETTINGS frame; settings MUST be sent as soon as the transport is ready to send data." In 0-RTT the transport is ready
     * at once: the server has the client's SETTINGS while the client still waits for the server's handshake flight, which
     * the network holds back here.
     */
    @Test fun clientSendsSettingsIn0Rtt(): Unit =
        virtualTest {
            Fixture(seams, Http3EarlyDataPolicy.WaitForHandshake()).use { f ->
                withTimeout(FIRST_PTO + PROMPT) {
                    f.start()
                    f.warmUp()
                    val clientAddr = InetSocketAddress("10.0.0.1", 1111)
                    val holding = AtomicInt(1)
                    f.net.drop = { _, to, _ -> holding.load() == 1 && to == clientAddr }
                    val before = f.accepted.size
                    val c = f.client.connectEarly(f.server.localAddress, H3Fixtures.client())
                    awaitCondition("a connection accepted in 0-RTT") { f.accepted.size > before }
                    val s = f.accepted.last()
                    // a bound, not a wait: the client's handshake cannot complete while the network holds its flight back
                    val got = withTimeoutOrNull(PROMPT) { s.session.peerSettings.first { it != null } }
                    assertTrue(got != null, "the client's SETTINGS did not arrive while its handshake waited")
                    assertEquals(false, c.quic.isHandshakeComplete, "the client's SETTINGS went out before its handshake completed")
                    holding.store(0)
                    c.quic.awaitHandshake()
                    assertEquals(true, c.quic.earlyDataAccepted)
                    assertEquals(200, c.request(f.get()).also { it.body.readAllBytes() }.status)
                    c.close()
                }
            }
        }

    /**
     * RFC 9001 section 4.6.2: a rejected 0-RTT resets every stream the client opened, its control and QPACK streams too; it
     * opens them again and sends SETTINGS once more (RFC 9114 section 6.2.1: "Each side MUST initiate a single control stream
     * at the beginning of the connection and send its SETTINGS frame as the first frame on this stream"). Nothing of the early
     * streams reaches the server, a QPACK Stream Cancellation for the early request neither (RFC 9204 section 2.2.2.2: one
     * is for a stream whose field sections the decoder may still be owed; the server never saw this one, and the request
     * that is sent again reuses its stream ID, review 2026-10-28 H3C-1), and both dynamic tables work on the connection.
     */
    @Test fun rejectedZeroRttReopensTheControlAndQpackStreams(): Unit =
        virtualTest {
            withTimeout(FIRST_PTO + PROMPT) {
                val seen = AtomicInt(0)
                val dynamic = http3Settings { qpack { enableDynamicTable() } }
                val headers = Http3Headers.of("x-session-detail" to "a value worth putting into the dynamic table")
                val accepted =
                    earlyAcceptedAfterResuming(
                        issuer = http3Settings { qpack { enableDynamicTable() } },
                        resumer =
                            http3Settings {
                                qpack { enableDynamicTable() }
                                h3Datagram = false
                            },
                        earlyRequest = true,
                        resumerRequests = seen,
                        clientSettings = dynamic,
                        responseHeaders = headers,
                    ) { c, resumed ->
                        val s = resumed().single()
                        val ps = s.session.peerSettings.first { it != null }!!
                        assertEquals(4096L, ps.qpackMaxTableCapacity, "the client's SETTINGS reached the server")
                        repeat(3) {
                            val r = c.request(http3Request("GET", "server.test", "/again"))
                            assertEquals(204, r.status)
                            assertEquals("a value worth putting into the dynamic table", r.headers["x-session-detail"])
                        }
                        s.session.criticalStreamsSeen.first { it == 3 }
                        assertEquals(0L, s.session.qpack.peerStreamCancellations, "no Stream Cancellation for the early request")
                        withContext(c.session.dispatcher) {
                            // not merely dropped on the way: none was made for the stream the rejection dropped
                            assertEquals(
                                0L,
                                c.session.qpack.streamCancellationsMade,
                                "a Stream Cancellation was made for the early request",
                            )
                        }
                        assertTrue(s.session.qpack.encoderInserts > 0, "the server's encoder used the dynamic table")
                        assertTrue(!s.session.closed.isCompleted && !c.session.closed.isCompleted, "the connection lives")
                    }
                assertEquals(false, accepted)
                assertEquals(4, seen.load(), "the early request once, after the rejection, and three more")
            }
        }

    /**
     * Defence in depth, for a transport that would break the `QuicConnection.acceptStream` contract (ours reports the
     * 0-RTT's answer before any peer stream, so this order is hypothetical): a server stream handed over before the answer
     * is not read until the answer is known. Read at once, the server's SETTINGS reached QPACK before the rejection was
     * noted, our encoder's Set Dynamic Table Capacity went to the encoder stream the rejection dropped and its inserts to the
     * new one, and the server's decoder, its table of capacity 0 (RFC 9204 section 3.2.3), closed the connection with
     * QPACK_ENCODER_STREAM_ERROR. The transport view here reports the answer only once the session, on its dispatcher, asks
     * for the handshake's end after it took the server's first stream. Red without the wait: QPACK_ENCODER_STREAM_ERROR.
     * The failure of CI run 45756922960 had another cause
     * ([aRejectionNotedAsTheFirstAttemptEndsLeavesTheStreamsToTheNextOne]).
     */
    @Test fun aServerStreamTakenBeforeTheRejectionIsReportedWaitsForIt(): Unit =
        runBlocking {
            withTimeout(30.seconds) {
                val dynamic = http3Settings { qpack { enableDynamicTable() } }
                val headers = Http3Headers.of("x-session-detail" to "a value worth putting into the dynamic table")
                val made = kotlin.concurrent.atomics.AtomicReference<LateZeroRttAnswer?>(null)
                val accepted =
                    earlyAcceptedAfterResuming(
                        issuer = http3Settings { qpack { enableDynamicTable() } },
                        resumer =
                            http3Settings {
                                qpack { enableDynamicTable() }
                                h3Datagram = false
                            },
                        earlyRequest = true,
                        early = false,
                        beforeRequest = null,
                        clientSettings = dynamic,
                        responseHeaders = headers,
                        clientTransport = { q -> LateZeroRttAnswer(q).also { made.store(it) } },
                        clientSession = { session -> made.load()!!.session = session },
                    ) { c, resumed ->
                        val s = resumed().single()
                        repeat(2) {
                            val r = c.request(http3Request("GET", "server.test", "/again"))
                            assertEquals(204, r.status)
                            assertEquals("a value worth putting into the dynamic table", r.headers["x-session-detail"])
                        }
                        s.session.criticalStreamsSeen.first { it == 3 }
                        withContext(s.session.dispatcher) {
                            assertEquals(
                                4096L,
                                s.session.qpack
                                    .decoderTableForTest()
                                    .second,
                                "the client's Set Dynamic Table Capacity",
                            )
                        }
                        assertTrue(!s.session.closed.isCompleted && !c.session.closed.isCompleted, "the connection lives")
                    }
                assertEquals(false, accepted)
                assertTrue(made.load()!!.tookEarly.load(), "the server's first stream was handed over before the answer was reported")
            }
        }

    /**
     * The wait for the 0-RTT's answer before a server stream is read ends with the connection: a client that closes while
     * the answer is still unreported ends, its accept loop (the one waiting) completes within the bound instead of hanging,
     * and the stream it took is never read (no critical stream of the server seen).
     */
    @Test fun negative_aServerStreamWaitingForTheAnswerEndsWithTheConnection(): Unit =
        runBlocking {
            withTimeout(30.seconds) {
                val made = kotlin.concurrent.atomics.AtomicReference<LateZeroRttAnswer?>(null)
                val answer =
                    earlyAcceptedAfterResuming(
                        issuer = http3Settings {},
                        resumer = http3Settings { h3Datagram = false },
                        clientTransport = { q -> LateZeroRttAnswer(q, report = false).also { made.store(it) } },
                        clientSession = { session -> made.load()!!.session = session },
                        sendRequest = false,
                        beforeRequest = { c, release ->
                            // our critical streams went out in 0-RTT while the server's flight was held back; now it comes
                            release()
                            val t = made.load()!!
                            while (!t.tookEarly.load()) kotlinx.coroutines.yield()
                            c.close()
                            withTimeout(10.seconds) { c.closed.await() }
                            // no hang: the accept loop, which waited for the answer, ends with the connection
                            withTimeout(10.seconds) { c.session.acceptLoopJob!!.join() }
                            assertTrue(c.session.closed.isCompleted, "the session ended")
                            assertEquals(0, c.session.criticalStreamsSeen.value, "a server stream was read before the answer")
                        },
                    )
                assertNull(answer)
            }
        }

    /**
     * CI run 45756922960 (macOS arm64, 3 CPUs), found by review: the first attempt opened and typed its critical streams in
     * 0-RTT and published them, and while its coroutine waited to resume (after `attemptUntilTheLimitIsLow`) the accept loop
     * took the server's control stream and noted the rejection, which moved the critical streams to generation 1. The
     * superseded attempt then completed `criticalStreams` anyway, so our encoder's Set Dynamic Table Capacity, made for
     * generation 1 once the server's SETTINGS arrived, found no streams (`critical == null`) and was dropped; the server's
     * decoder, its table of capacity 0 (RFC 9204 section 3.2.3), refused the inserts after it with
     * QPACK_ENCODER_STREAM_ERROR. Here the attempt, about to report its streams open, lets the server's flight through and
     * waits until the rejection was noted. Red before: QPACK_ENCODER_STREAM_ERROR (with the encoder's writes made loud,
     * H3_INTERNAL_ERROR).
     */
    @Test fun aRejectionNotedAsTheFirstAttemptEndsLeavesTheStreamsToTheNextOne(): Unit =
        virtualTest {
            withTimeout(FIRST_PTO + PROMPT) {
                val hold = AtomicInt(1)
                val superseded = AtomicInt(0)
                val endedIn0Rtt = AtomicInt(0) // 1: the first attempt ended in 0-RTT, 2: after the handshake
                val headers = Http3Headers.of("x-session-detail" to "a value worth putting into the dynamic table")
                val accepted =
                    earlyAcceptedAfterResuming(
                        issuer = http3Settings { qpack { enableDynamicTable() } },
                        resumer =
                            http3Settings {
                                qpack { enableDynamicTable() }
                                h3Datagram = false
                            },
                        earlyRequest = true,
                        clientSettings = http3Settings { qpack { enableDynamicTable() } },
                        responseHeaders = headers,
                        clientHold = hold,
                        early = false,
                        beforeRequest = null,
                        clientSession = { session ->
                            session.criticalAttemptHookForTest = { step, gen ->
                                if (step == H3Session.AttemptStep.Done && gen == 0) {
                                    // recorded, asserted after the run: a throw here would surface as an H3_INTERNAL_ERROR
                                    endedIn0Rtt.store(if (session.quic.isHandshakeComplete) 2 else 1)
                                    hold.store(0) // the server's flight comes, and its control stream with it
                                    awaitCondition("the rejection noted", FIRST_PTO * 2) { session.zeroRttRejectionNotedForTest }
                                    if (session.criticalGen != gen) superseded.incrementAndFetch()
                                }
                            }
                        },
                    ) { c, resumed ->
                        val s = resumed().single()
                        repeat(3) {
                            val r = c.request(http3Request("GET", "server.test", "/again"))
                            assertEquals(204, r.status)
                            assertEquals("a value worth putting into the dynamic table", r.headers["x-session-detail"])
                        }
                        s.session.criticalStreamsSeen.first { it == 3 }
                        withContext(s.session.dispatcher) {
                            assertEquals(
                                4096L,
                                s.session.qpack
                                    .decoderTableForTest()
                                    .second,
                                "the client's Set Dynamic Table Capacity",
                            )
                        }
                        assertTrue(!s.session.closed.isCompleted && !c.session.closed.isCompleted, "the connection lives")
                    }
                assertEquals(false, accepted)
                assertEquals(1, endedIn0Rtt.load(), "the first attempt ended in 0-RTT")
                assertEquals(1, superseded.load(), "the rejection superseded the first attempt as it ended")
            }
        }

    /**
     * Review 2026-10-28 N1: the rejection is known before the first attempt opens its critical streams, so they are 1-RTT
     * streams, and the client notes the rejection (the server's control stream arrives) while that attempt is between its
     * control stream and its QPACK streams. Nothing of the attempt was dropped, so it goes on: giving it up reset the typed
     * control stream, which the server must treat as H3_CLOSED_CRITICAL_STREAM (RFC 9114 section 6.2.1: "If either control
     * stream is closed at any point, this MUST be treated as a connection error of type H3_CLOSED_CRITICAL_STREAM").
     */
    @Test fun liveCriticalStreamsSurviveARejectionNotedWhileTheyAreSetUp(): Unit =
        virtualTest {
            withTimeout(PROMPT) {
                val attempts = AtomicInt(0)
                val accepted =
                    earlyAcceptedAfterResuming(
                        issuer = http3Settings {},
                        resumer = http3Settings { h3Datagram = false },
                        clientSession = { session ->
                            session.criticalAttemptHookForTest = { step, _ ->
                                when (step) {
                                    H3Session.AttemptStep.Started -> {
                                        attempts.incrementAndFetch()
                                        runCatching { session.quic.awaitHandshake() } // the rejection came first
                                    }

                                    H3Session.AttemptStep.ControlWritten -> {
                                        // the server's control stream is taken meanwhile, and the rejection noted
                                        awaitCondition("the rejection noted", FIRST_PTO * 2) { session.zeroRttRejectionNotedForTest }
                                    }

                                    else -> {}
                                }
                            }
                        },
                    ) { c, resumed ->
                        val s = resumed().single()
                        repeat(2) { assertEquals(204, c.request(http3Request("GET", "server.test", "/again")).status) }
                        s.session.criticalStreamsSeen.first { it == 3 }
                        assertTrue(!s.session.closed.isCompleted && !c.session.closed.isCompleted, "the connection lives")
                    }
                assertEquals(false, accepted)
                assertEquals(1, attempts.load(), "the first attempt's streams were live: no second one")
            }
        }

    /**
     * An attempt that opened its critical streams in 0-RTT, which the rejection then dropped, gives up (its writes fail) and
     * a second attempt opens new ones and sends SETTINGS (RFC 9001 section 4.6.2; RFC 9114 section 6.2.1). The server sees
     * one set of critical streams.
     */
    @Test fun anAttemptTheRejectionInterruptsIsMadeAgain(): Unit =
        virtualTest {
            withTimeout(FIRST_PTO + PROMPT) {
                val attempts = AtomicInt(0)
                // the server's packets are dropped, so the client stays in 0-RTT, until its first attempt opened its streams
                val hold = AtomicInt(1)
                val accepted =
                    earlyAcceptedAfterResuming(
                        issuer = http3Settings {},
                        resumer = http3Settings { h3Datagram = false },
                        clientHold = hold,
                        clientSession = { session ->
                            session.criticalAttemptHookForTest = { step, gen ->
                                if (step == H3Session.AttemptStep.Started) attempts.incrementAndFetch()
                                // opened in 0-RTT; the rejection drops them before their type is written
                                if (step == H3Session.AttemptStep.Opened && gen == 0) {
                                    assertEquals(false, session.quic.isHandshakeComplete, "opened in 0-RTT")
                                    hold.store(0)
                                    runCatching { session.quic.awaitHandshake() }
                                }
                            }
                        },
                    ) { c, resumed ->
                        val s = resumed().single()
                        assertTrue(s.session.peerSettings.first { it != null } != null, "the client's SETTINGS reached the server")
                        assertEquals(204, c.request(http3Request("GET", "server.test", "/again")).status)
                        s.session.criticalStreamsSeen.first { it == 3 }
                        assertTrue(!s.session.closed.isCompleted && !c.session.closed.isCompleted, "the connection lives")
                    }
                assertEquals(false, accepted)
                assertEquals(2, attempts.load(), "the interrupted attempt and the one after it")
            }
        }

    /**
     * Our encoder's instructions are about the dynamic table, not about a stream: dropping one leaves the server's decoder
     * without a Set Dynamic Table Capacity or an insert its next sections need (RFC 9204 sections 3.2.3 and 4.3). The encoder
     * makes none before the rejection was noted, so one made for the critical streams the rejection dropped is a broken
     * invariant: the connection closes with H3_INTERNAL_ERROR and the write throws, never a silent drop (decoder-stream bytes
     * of the dropped streams still go quietly: they name early requests the server never saw).
     */
    @Test fun negative_encoderInstructionsForADroppedGenerationFailTheConnection(): Unit =
        virtualTest {
            withTimeout(FIRST_PTO + PROMPT) {
                val hold = AtomicInt(1)
                val accepted =
                    earlyAcceptedAfterResuming(
                        issuer = http3Settings {},
                        resumer = http3Settings { h3Datagram = false },
                        clientHold = hold,
                        clientSession = { session ->
                            session.criticalAttemptHookForTest = { step, gen ->
                                // opened in 0-RTT; the rejection drops them before their type is written
                                if (step == H3Session.AttemptStep.Opened && gen == 0) {
                                    hold.store(0)
                                    runCatching { session.quic.awaitHandshake() }
                                }
                            }
                        },
                    ) { c, _ ->
                        val session = c.session
                        val gen = withContext(session.dispatcher) { session.criticalGen }
                        assertEquals(1, gen, "the rejection dropped the first critical streams")
                        withContext(session.dispatcher) {
                            assertFailsWith<IllegalStateException> {
                                session.writeCritical(
                                    session.encoderLock,
                                    { it.encoder },
                                    byteArrayOf(0x3f, 0x61),
                                    madeFor = 0,
                                    mustArrive = true,
                                )
                            }
                        }
                        val e = withTimeout(PROMPT) { session.closed.await() }
                        val p = kotlin.test.assertIs<io.kuicksilver.http3.Http3Exception.Protocol>(e)
                        assertEquals(io.kuicksilver.http3.Http3ErrorCode.INTERNAL_ERROR, p.h3Code, "$e")
                    }
                assertEquals(false, accepted)
            }
        }

    /**
     * Control frames written in 0-RTT go with the dropped control stream; the new one carries those still wanted after
     * SETTINGS: a GOAWAY does, a PRIORITY_UPDATE for a request stream the rejection dropped does not (its ID names the next
     * request now).
     */
    @Test fun controlFramesOfTheDroppedControlStreamAreSentAgainWhenStillWanted(): Unit =
        virtualTest {
            withTimeout(FIRST_PTO + PROMPT) {
                val accepted =
                    earlyAcceptedAfterResuming(
                        issuer = http3Settings {},
                        resumer = http3Settings { h3Datagram = false },
                        beforeRequest = { c, _ ->
                            assertEquals(false, c.quic.isHandshakeComplete)
                            c.session.sendControl(FrameType.GOAWAY, ControlFrames.goAwayPayload(8))
                            val early = c.quic.openBidi()
                            c.session.sendControl(FrameType.PRIORITY_UPDATE_REQUEST, ControlFrames.priorityUpdatePayload(early.id, "u=1")) {
                                !c.session.droppedByRejectedZeroRtt(early)
                            }
                        },
                    ) { c, resumed ->
                        val s = resumed().single()
                        s.session.goAwayReceived.first { it != null }
                        assertEquals(8L, s.session.goAwayReceived.value, "the GOAWAY went again on the new control stream")
                        // a marker sent after the replay: the control stream is in order, so a PRIORITY_UPDATE replayed by mistake
                        // has been read once the marker is (review 2026-10-28 quic-h3.md R5)
                        c.session.sendControl(FrameType.GOAWAY, ControlFrames.goAwayPayload(4))
                        s.session.goAwayReceived.first { it == 4L }
                        withContext(s.session.dispatcher) {
                            assertEquals(0, s.session.priorityUpdatesForTest, "no PRIORITY_UPDATE for the dropped stream")
                        }
                    }
                assertEquals(false, accepted)
            }
        }

    /**
     * Review 2026-10-28 N2: the core dropped the critical streams, and the runtime has not reported the rejection yet (its
     * flush waits in a socket send). A control write meanwhile fails on the dropped stream; it waits for the handshake's end
     * instead of retrying at once, so the session's only thread stays free, and it ends once the connection does.
     */
    @Test fun aControlWriteInTheRejectionWindowWaitsInsteadOfSpinning(): Unit =
        virtualTest {
            withTimeout(FIRST_PTO + PROMPT) {
                val reached = kotlinx.coroutines.CompletableDeferred<Unit>()
                val gate = kotlinx.coroutines.CompletableDeferred<Unit>()
                val conn = kotlin.concurrent.atomics.AtomicReference<Http3Connection?>(null)
                earlyAcceptedAfterResuming(
                    issuer = http3Settings {},
                    resumer = http3Settings { h3Datagram = false },
                    sendRequest = false,
                    clientIo = { io ->
                        io.beforeSend = {
                            val q = conn.load()?.quic
                            // the core completed the handshake, which reset the early streams of the rejected 0-RTT, and the runtime
                            // has not drained that yet: the window
                            val core = q?.core
                            if (!reached.isCompleted && core != null && core.earlyDataAccepted == false &&
                                core.state != ConnectionState.Handshaking && q.earlyDataAccepted == null
                            ) {
                                reached.complete(Unit)
                                gate.await()
                            }
                        }
                    },
                    beforeRequest = { c, release ->
                        conn.store(c)
                        release()
                        reached.await()
                        // still wanted on a new control stream, so a write that does not wait would retry at once: counted, and
                        // bounded so that such a spin ends the test instead of holding the session's thread for good
                        val retries = AtomicInt(0)
                        val write =
                            c.session.scope.launch {
                                runCatching {
                                    c.session.sendControl(FrameType.GOAWAY, ControlFrames.goAwayPayload(8)) {
                                        retries.incrementAndFetch() <
                                            1000
                                    }
                                }
                            }
                        awaitCondition("the write meeting the dropped stream") { c.session.criticalWriteFailuresForTest.load() > 0 }
                        beforeNextLook()
                        assertEquals(0, retries.load(), "it retried on the failed stream instead of waiting for the handshake's end")
                        assertTrue(!write.isCompleted, "it waits for the handshake's end")
                        // the connection ends; its close waits behind the stalled flush, which reports the rejection and the
                        // handshake's end first: the write asks once whether the GOAWAY is still wanted on new streams, and then
                        // ends with the connection instead of waiting for streams that never come
                        c.quic.close()
                        gate.complete(Unit)
                        withTimeout(PROMPT) { write.join() }
                        assertEquals(1, retries.load(), "one try for the new control stream, after the handshake's end")
                    },
                ) { _, _ -> }
            }
        }

    /**
     * Review 2026-10-28 N3: the session's state is its dispatcher's alone. The early request sent again after the rejection
     * notes the rejection, and `updatePriority` writes on the control stream, from the caller's thread; both hop to the
     * session's dispatcher first (the hook fails the call otherwise).
     */
    @Test fun rejectionBookkeepingRunsOnTheSessionDispatcher(): Unit =
        virtualTest {
            withTimeout(FIRST_PTO + PROMPT) {
                val accepted =
                    earlyAcceptedAfterResuming(
                        issuer = http3Settings {},
                        resumer = http3Settings { h3Datagram = false },
                        earlyRequest = true,
                        clientSession = { it.assertOnDispatcherForTest = true },
                    ) { c, _ ->
                        val r = c.request(http3Request("GET", "server.test", "/again"))
                        assertEquals(204, r.status)
                        r.updatePriority(io.kuicksilver.quic.StreamPriority(urgency = 1, incremental = false)) // from this thread
                        assertTrue(!c.session.closed.isCompleted)
                    }
                assertEquals(false, accepted)
            }
        }

    /**
     * The server SETTINGS a 0-RTT client complies with before the new connection's arrive (RFC 9114 section 7.2.4.2) are in
     * its qlog trace as `http:parameters_restored` (draft-ietf-quic-qlog-h3-events-04).
     */
    @Test fun storedSettingsAreLoggedAsRestored(): Unit =
        virtualTest {
            val sink = MemoryQlogSink()
            Fixture(seams, Http3EarlyDataPolicy.WaitForHandshake(), clientQlog = sink) { maxFieldSectionSize = 1_000 }.use { f ->
                withTimeout(PROMPT) {
                    f.start()
                    f.warmUp()
                    val c = f.client.connectEarly(f.server.localAddress, H3Fixtures.client())
                    assertEquals(
                        "GET ok",
                        c
                            .request(f.get(early = true))
                            .body
                            .readAllBytes()
                            .decodeToString(),
                    )
                    // the endpoint's sink traces the warm-up connection too, which restored nothing
                    val restored = "\"name\":\"http:parameters_restored\""
                    awaitCondition("parameters_restored written") { sink.traces.any { t -> t.records.any { restored in it } } }
                    val trace = sink.traces.single { t -> t.records.any { restored in it } }
                    val e = QlogSchema.check(trace.records).filter { it["name"] == "http:parameters_restored" }
                    assertEquals(1_000.0, (e.single()["data"] as Map<*, *>)["max_field_section_size"])
                    c.close()
                }
            }
        }

    /**
     * RFC 9114 section 7.2.4.2: "Clients SHOULD store the settings the server provided in the HTTP/3 connection where
     * resumption information was provided", and "MUST comply with stored settings ... when attempting 0-RTT". The ticket
     * keeps the server's SETTINGS; a 0-RTT request above the stored SETTINGS_MAX_FIELD_SECTION_SIZE fails locally before
     * the server's SETTINGS of the new connection arrived, and one within it is answered.
     */
    @Test fun storedSettingsBindTheZeroRttRequests(): Unit =
        virtualTest {
            Fixture(seams, Http3EarlyDataPolicy.WaitForHandshake()) { maxFieldSectionSize = 1_000 }.use { f ->
                withTimeout(ROUND_TRIP + PROMPT) {
                    f.start()
                    f.warmUp()
                    f.net.delay = 50.milliseconds
                    val c = f.client.connectEarly(f.server.localAddress, H3Fixtures.client())
                    assertTrue(!c.quic.isHandshakeComplete, "connectEarly returned before the handshake")
                    assertEquals(1_000L, c.session.storedPeerSettings?.get(maxField))
                    val big =
                        http3Request("GET", "server.test", "/") {
                            headers = Http3Headers.of("x-big" to "v".repeat(2_000))
                            @OptIn(ExperimentalKuicksilverApi::class)
                            allowEarlyData = true
                        }
                    kotlin.test.assertFailsWith<io.kuicksilver.http3.Http3Exception.FieldSectionTooLarge> { c.request(big) }
                    assertTrue(c.peerSettings.value == null, "decided before the server's SETTINGS of this connection")
                    assertEquals(
                        "GET ok",
                        c
                            .request(f.get(early = true))
                            .body
                            .readAllBytes()
                            .decodeToString(),
                    )
                    assertEquals(true, f.last?.early, "the request came in 0-RTT")
                    c.quic.awaitHandshake()
                    assertEquals(true, c.quic.earlyDataAccepted)
                }
            }
        }

    /**
     * The stored SETTINGS bind the client "when attempting 0-RTT" (RFC 9114 section 7.2.4.2): while its answer is open and
     * once the server accepted it, not after a rejection, when the server's new SETTINGS may be any and until they arrive
     * the default holds, no limit. They are held back here after the handshake.
     */
    @Test fun negative_storedSettingsStopBindingWithTheRejection(): Unit =
        virtualTest {
            for (accept in listOf(true, false)) {
                withTimeout(WHOLE) {
                    val issuer = http3Settings { maxFieldSectionSize = 1_000 }
                    val settingsMayApply = CompletableDeferred<Unit>()

                    fun big(early: Boolean) =
                        http3Request("GET", "server.test", "/") {
                            headers = Http3Headers.of("x-big" to "v".repeat(2_000))
                            allowEarlyData = early
                        }
                    val accepted =
                        earlyAcceptedAfterResuming(
                            issuer = issuer,
                            resumer = if (accept) issuer else http3Settings {},
                            clientSession = { it.beforePeerSettingsSetForTest = { settingsMayApply.await() } },
                            beforeRequest = { c, release ->
                                assertFailsWith<Http3Exception.FieldSectionTooLarge>("not answered yet") { c.request(big(early = true)) }
                                release()
                                c.quic.awaitHandshake()
                                assertEquals(accept, c.quic.earlyDataAccepted)
                                val r = runCatching { c.request(big(early = false)).status }
                                assertEquals(null, c.peerSettings.value, "decided before the server's SETTINGS")
                                if (accept) {
                                    assertEquals(1_000L, assertIs<Http3Exception.FieldSectionTooLarge>(r.exceptionOrNull()).limit)
                                } else {
                                    assertEquals(204, r.getOrThrow())
                                }
                                settingsMayApply.complete(Unit)
                            },
                        )
                    assertEquals(accept, accepted)
                }
            }
        }

    /**
     * RFC 9114 section 7.2.4.2: a server that accepted 0-RTT and then sends SETTINGS that lower a stored value, or omit one
     * stored with a non-default value, ends the connection with H3_SETTINGS_ERROR. The server here sends other SETTINGS
     * than its ticket context says (a test hook); ours never does.
     */
    @Test fun negative_settingsIncompatibleWithTheStoredOnesAreSettingsError(): Unit =
        virtualTest {
            val changes =
                listOf<(List<Pair<Long, Long>>) -> List<Pair<Long, Long>>>(
                    { l -> l.map { if (it.first == maxField) it.first to 500L else it } },
                    { l -> l.filter { it.first != maxField } },
                )
            for (change in changes) {
                Fixture(seams, Http3EarlyDataPolicy.WaitForHandshake()) { maxFieldSectionSize = 1_000 }.use { f ->
                    withTimeout(PROMPT) {
                        f.start()
                        f.warmUp()
                    }
                    H3Session.createdForTest = { if (it.isServer) it.ourSettingsForTest = change }
                    try {
                        // the server's SETTINGS can arrive (in 0.5-RTT) while connectEarly is still starting the session,
                        // which then fails with the connection error itself; otherwise the connection ends with it. Any other
                        // end (a rejected 0-RTT, a transport failure on a loaded host) fails here with what it was
                        val end: Throwable =
                            withTimeout(PROMPT) {
                                try {
                                    val c = f.client.connectEarly(f.server.localAddress, H3Fixtures.client())
                                    // a rejected 0-RTT would leave the connection healthy and closed never complete:
                                    // say so at once (a handshake that fails instead ends the connection, seen below)
                                    if (runCatching { c.quic.awaitHandshake() }.isSuccess) {
                                        assertEquals(true, c.quic.earlyDataAccepted, "the server did not accept 0-RTT")
                                    }
                                    c.closed.await()
                                } catch (e: io.kuicksilver.http3.Http3Exception) {
                                    e
                                } catch (e: io.kuicksilver.quic.QuicException) {
                                    e
                                }
                            }
                        val e = kotlin.test.assertIs<io.kuicksilver.http3.Http3Exception.Protocol>(end, "${end::class.simpleName}: $end")
                        assertEquals(io.kuicksilver.http3.Http3ErrorCode.SETTINGS_ERROR, e.h3Code, "$e")
                        // raised by the check of the SETTINGS stored for 0-RTT, which applies only once 0-RTT was accepted
                        assertTrue("0-RTT" in e.message.orEmpty(), "$e")
                    } finally {
                        H3Session.createdForTest = null
                    }
                }
            }
        }

    private val maxField = io.kuicksilver.http3.frame.SettingsId.MAX_FIELD_SECTION_SIZE

    /**
     * RFC 9204 section 3.2.3, the more specific text for this setting: a server that accepted 0-RTT and then sends another
     * SETTINGS_QPACK_MAX_TABLE_CAPACITY than the remembered non-zero one (a larger one too) or omits it is a connection error
     * of type QPACK_DECODER_STREAM_ERROR, not the H3_SETTINGS_ERROR of RFC 9114 section 7.2.4.2 (before 0.3.0).
     */
    @Test fun negative_qpackCapacityChangedAfter0RttIsDecoderStreamError(): Unit =
        virtualTest {
            val capacity = io.kuicksilver.http3.frame.SettingsId.QPACK_MAX_TABLE_CAPACITY
            val changes =
                listOf<(List<Pair<Long, Long>>) -> List<Pair<Long, Long>>>(
                    { l -> l.map { if (it.first == capacity) it.first to 8192L else it } },
                    { l -> l.filter { it.first != capacity } },
                )
            for (change in changes) {
                Fixture(seams, Http3EarlyDataPolicy.WaitForHandshake()) { qpack { enableDynamicTable() } }.use { f ->
                    withTimeout(PROMPT) {
                        f.start()
                        f.warmUp()
                    }
                    H3Session.createdForTest = { if (it.isServer) it.ourSettingsForTest = change }
                    try {
                        val end: Throwable =
                            withTimeout(PROMPT) {
                                try {
                                    val c = f.client.connectEarly(f.server.localAddress, H3Fixtures.client())
                                    if (runCatching { c.quic.awaitHandshake() }.isSuccess) {
                                        assertEquals(true, c.quic.earlyDataAccepted, "the server did not accept 0-RTT")
                                    }
                                    c.closed.await()
                                } catch (e: io.kuicksilver.http3.Http3Exception) {
                                    e
                                } catch (e: io.kuicksilver.quic.QuicException) {
                                    e
                                }
                            }
                        val code =
                            when (end) {
                                is io.kuicksilver.http3.Http3Exception.Protocol -> end.h3Code
                                is io.kuicksilver.http3.Http3Exception.Qpack -> end.code
                                else -> kotlin.test.fail("${end::class.simpleName}: $end")
                            }
                        assertEquals(io.kuicksilver.http3.Http3ErrorCode.QPACK_DECODER_STREAM_ERROR, code, "$end")
                        assertTrue("0-RTT" in end.message.orEmpty(), "$end")
                    } finally {
                        H3Session.createdForTest = null
                    }
                }
            }
        }

    /**
     * draft-ietf-webtrans-http3-16 section 3.2: "A client MUST close the connection with H3_SETTINGS_ERROR if the SETTINGS
     * frame received in the resumed connection reduces any flow control values from the cached previous values": a
     * server of draft-16 (it no longer announces draft-17, whose section 3.2 lifts the rule) that accepted 0-RTT and then
     * sends a lower SETTINGS_WT_INITIAL_MAX_DATA, or omits it.
     */
    @Test fun negative_webTransportFlowControlLoweredAfter0RttIsSettingsError(): Unit =
        virtualTest {
            val data = io.kuicksilver.http3.frame.SettingsId.WT_INITIAL_MAX_DATA
            val draft16 = { l: List<Pair<Long, Long>> -> l.filter { it.first != io.kuicksilver.http3.frame.SettingsId.WT_ENABLED_DRAFT17 } }
            val changes =
                listOf<(List<Pair<Long, Long>>) -> List<Pair<Long, Long>>>(
                    { l -> draft16(l).map { if (it.first == data) it.first to it.second - 1 else it } },
                    { l -> draft16(l).filter { it.first != data } },
                )
            for (change in changes) {
                Fixture(seams, Http3EarlyDataPolicy.WaitForHandshake()) {
                    enableConnectProtocol = true
                    webTransport { enabled = true }
                }.use { f ->
                    withTimeout(PROMPT) {
                        f.start()
                        f.warmUp()
                    }
                    H3Session.createdForTest = { if (it.isServer) it.ourSettingsForTest = change }
                    try {
                        val end: Throwable =
                            withTimeout(PROMPT) {
                                try {
                                    val c = f.client.connectEarly(f.server.localAddress, H3Fixtures.client())
                                    if (runCatching { c.quic.awaitHandshake() }.isSuccess) {
                                        assertEquals(true, c.quic.earlyDataAccepted, "the server did not accept 0-RTT")
                                    }
                                    c.closed.await()
                                } catch (e: io.kuicksilver.http3.Http3Exception) {
                                    e
                                } catch (e: io.kuicksilver.quic.QuicException) {
                                    e
                                }
                            }
                        val e = kotlin.test.assertIs<io.kuicksilver.http3.Http3Exception.Protocol>(end, "${end::class.simpleName}: $end")
                        assertEquals(io.kuicksilver.http3.Http3ErrorCode.SETTINGS_ERROR, e.h3Code, "$e")
                    } finally {
                        H3Session.createdForTest = null
                    }
                }
            }
        }

    /**
     * draft-ietf-webtrans-http3-17 section 3.2: "a client MUST discard any values for the settings defined in this document
     * (Section 9.2) that it retained from a previous connection and use the values received on the current connection ...
     * the requirements in Section 7.2.4.2 of [HTTP3] to treat incompatible or omitted settings as a connection error do
     * not apply to these settings": a draft-17 server that accepted 0-RTT and then lowers or omits
     * SETTINGS_WT_INITIAL_MAX_DATA, or stops announcing draft-17 while it keeps draft-16, keeps the connection, and its new
     * value is the one used.
     */
    @Test fun webTransportSettingsChangedAfter0RttAreTakenAsSentInDraft17(): Unit =
        virtualTest {
            val data = io.kuicksilver.http3.frame.SettingsId.WT_INITIAL_MAX_DATA
            val changes =
                listOf<Pair<(List<Pair<Long, Long>>) -> List<Pair<Long, Long>>, Long?>>(
                    { l: List<Pair<Long, Long>> -> l.map { if (it.first == data) it.first to it.second - 1 else it } } to 3_932_159L,
                    { l: List<Pair<Long, Long>> -> l.filter { it.first != data } } to null,
                )
            for ((change, expected) in changes) {
                Fixture(seams, Http3EarlyDataPolicy.WaitForHandshake()) {
                    enableConnectProtocol = true
                    webTransport { enabled = true }
                }.use { f ->
                    withTimeout(PROMPT) {
                        f.start()
                        f.warmUp()
                    }
                    H3Session.createdForTest = { if (it.isServer) it.ourSettingsForTest = change }
                    try {
                        withTimeout(PROMPT) {
                            val c = f.client.connectEarly(f.server.localAddress, H3Fixtures.client())
                            c.quic.awaitHandshake()
                            assertEquals(true, c.quic.earlyDataAccepted, "the server did not accept 0-RTT")
                            val ps = c.peerSettings.first { it != null }!!
                            assertTrue(ps.webTransport)
                            assertEquals(expected, c.session.wtPeerSettings[data])
                            assertEquals(200, c.request(f.get()).also { it.body.readAllBytes() }.status)
                            assertTrue(!c.closed.isCompleted, "the connection closed")
                            c.close()
                        }
                    } finally {
                        H3Session.createdForTest = null
                    }
                }
            }
        }

    /**
     * Section 3.2: "If the server accepts 0-RTT, the server MUST NOT reduce these initial flow control values": a server
     * whose WebTransport flow-control values or session limit changed accepts no early data from a ticket issued before;
     * one with the same values does.
     */
    @Test fun webTransportFlowControlChangeInvalidatesEarlyData(): Unit =
        virtualTest {
            withTimeout(PROMPT) {
                val issuer = io.kuicksilver.http3.webtransport.wtOn
                val changed =
                    listOf<Http3Settings.Builder.() -> Unit>(
                        { webTransport { initialMaxData = 1000 } },
                        { webTransport { initialMaxStreamsBidi = 3 } },
                        { webTransport { initialMaxStreamsUni = 3 } },
                        { webTransport { maxSessions = 2 } },
                    )
                for (change in changed) {
                    assertEquals(false, earlyAcceptedAfterResuming(issuer = issuer, resumer = issuer.toBuilder().apply(change).build()))
                }
                assertEquals(true, earlyAcceptedAfterResuming(issuer = issuer, resumer = issuer))
            }
        }

    /**
     * The field-section limits keep state per stream and connection (a [HeaderBudget] reservation per HEADERS frame being
     * read, a section deadline, the server's request-head deadline): with 0-RTT accepted, nothing of it stays on either side
     * once the early request was answered.
     */
    @Test fun negative_acceptedZeroRttLeavesNoHeaderState(): Unit =
        virtualTest {
            Fixture(seams, Http3EarlyDataPolicy.WaitForHandshake()).use { f ->
                withTimeout(ROUND_TRIP + PROMPT) {
                    f.start()
                    f.warmUp()
                    f.net.delay = 50.milliseconds
                    val c = f.client.connectEarly(f.server.localAddress, H3Fixtures.client())
                    assertEquals(200, c.request(f.get(early = true)).also { it.body.readAllBytes() }.status)
                    assertEquals(true, f.last?.early, "the request came in 0-RTT")
                    c.quic.awaitHandshake()
                    assertEquals(true, c.quic.earlyDataAccepted)
                    HeaderLimitsTest.assertNoHeaderState(c.session)
                    HeaderLimitsTest.assertNoHeaderState(f.accepted.last().session)
                }
            }
        }

    /** Rejected 0-RTT: the early request's stream is dropped and sent again; nothing of its head stays held on either side. */
    @Test fun negative_rejectedZeroRttLeavesNoHeaderState(): Unit =
        virtualTest {
            withTimeout(FIRST_PTO + PROMPT) {
                val accepted =
                    earlyAcceptedAfterResuming(
                        issuer = http3Settings {},
                        resumer = http3Settings { h3Datagram = false },
                        earlyRequest = true,
                        after = { c, servers ->
                            HeaderLimitsTest.assertNoHeaderState(c.session)
                            servers().forEach { HeaderLimitsTest.assertNoHeaderState(it.session) }
                        },
                    )
                assertEquals(false, accepted)
            }
        }

    /**
     * The connection is lost while an early request waits for its response head (the server's packets never arrive): the
     * request fails, and neither side keeps a reservation, a waiter or an armed deadline.
     */
    @Test fun negative_zeroRttLostBeforeTheAnswerLeavesNoHeaderState(): Unit =
        virtualTest {
            Fixture(seams, Http3EarlyDataPolicy.WaitForHandshake()).use { f ->
                withTimeout(PROMPT) {
                    f.start()
                    f.warmUp()
                    // the warm-up's connection and requests are none of what follows
                    val warmed = f.accepted.size
                    f.last = null
                    f.net.drop = { _, to, _ -> to.port == 1111 } // nothing of the server reaches the client
                    val c = f.client.connectEarly(f.server.localAddress, H3Fixtures.client())
                    val call = async { runCatching { c.request(f.get(early = true)) } }
                    awaitCondition("the server answering the early request") { f.last?.early == true }
                    assertEquals(warmed + 1, f.accepted.size, "the early request came on a connection of its own")
                    val server = f.accepted.last()
                    assertTrue(call.isActive, "the request still waits for its response head")
                    // before the loss too: the end of a session cancels its deadlines whoever forgot one
                    HeaderLimitsTest.assertNoHeaderState(server.session)
                    HeaderLimitsTest.assertNoHeaderState(c.session)
                    c.quic.close()
                    assertTrue(call.await().isFailure)
                    assertTrue(!c.quic.isHandshakeComplete)
                    HeaderLimitsTest.assertNoHeaderState(c.session)
                    server.quic.close()
                    HeaderLimitsTest.assertNoHeaderState(server.session)
                }
            }
        }

    @Test fun earlyGetIsAnsweredIn0Rtt(): Unit =
        virtualTest {
            Fixture(seams, Http3EarlyDataPolicy.WaitForHandshake()).use { f ->
                withTimeout(FIRST_PTO + ROUND_TRIP + PROMPT) {
                    f.start()
                    f.warmUp()
                    f.net.delay = 50.milliseconds // a round trip the 0-RTT request can beat
                    f.last = null // the warm-up's requests
                    f.holdServerFlightUntil { f.last?.early == true } // and beats, on a loaded machine too
                    val c: Http3Connection = f.client.connectEarly(f.server.localAddress, H3Fixtures.client())
                    assertTrue(!c.quic.isHandshakeComplete, "connectEarly returned before the handshake")
                    val r = c.request(f.get(early = true))
                    assertEquals("GET ok", r.body.readAllBytes().decodeToString())
                    c.quic.awaitHandshake()
                    assertEquals(true, c.quic.earlyDataAccepted)
                    val last = f.last!!
                    assertTrue(last.early && !last.handshakeDone, "the server ran the safe request before the handshake completed")
                    assertTrue(f.heldDatagrams.load() > 0, "the server's flight was held")
                }
            }
        }

    /**
     * RFC 8470 section 3: clients "MUST NOT send unsafe methods (or methods whose safety is not known) in early data", also
     * when the application allowed early data for the request, as here. The server's flight is held until the server answered a safe request the client made after the POST: the POST had its
     * chance to go out in 0-RTT and waits. The server's own gate would hide a POST that did ([Fixture.heldEarly] counts it).
     */
    @Test fun unsafeRequestWaitsForHandshakeOnTheClient(): Unit =
        virtualTest {
            Fixture(seams, Http3EarlyDataPolicy.WaitForHandshake()).use { f ->
                withTimeout(FIRST_PTO + PROMPT) {
                    f.start()
                    f.warmUp()
                    f.last = null // the warm-up's requests
                    val released = AtomicInt(0)
                    f.holdServerFlightUntil { released.load() == 1 }
                    val c = f.client.connectEarly(f.server.localAddress, H3Fixtures.client())
                    assertTrue(!c.quic.isHandshakeComplete, "connectEarly returned before the handshake")
                    // the session takes both in this order: each starts on the session's dispatcher
                    val post = async(start = CoroutineStart.UNDISPATCHED) { c.request(f.post(early = true)) }
                    val get = async(start = CoroutineStart.UNDISPATCHED) { c.request(f.get(early = true)) }
                    awaitCondition("the server answering the GET in 0-RTT") {
                        f.last?.let { it.method == "GET" && it.early } ==
                            true
                    }
                    assertTrue(!c.quic.isHandshakeComplete && f.heldDatagrams.load() > 0, "the server's flight was held")
                    assertTrue(post.isActive, "the POST waits for the handshake")
                    released.store(1)
                    assertEquals(
                        "GET ok",
                        get
                            .await()
                            .also {
                                assertEquals(0L, it.streamId, "no stream was opened for the POST before")
                            }.body
                            .readAllBytes()
                            .decodeToString(),
                    )
                    assertEquals(
                        "POST ok",
                        post
                            .await()
                            .body
                            .readAllBytes()
                            .decodeToString(),
                    )
                    assertEquals(0, f.heldEarly, "a POST never leaves the client in 0-RTT")
                    val last = f.last!!
                    assertTrue(last.method == "POST" && !last.early && last.handshakeDone, "the POST ran after the handshake")
                    assertEquals(1, f.executions.load())
                }
            }
        }

    @Test fun negative_unsafeMethodNotProcessedInEarlyData(): Unit =
        virtualTest {
            Fixture(seams, Http3EarlyDataPolicy.WaitForHandshake()).use { f ->
                withTimeout(WHOLE) {
                    f.start()
                    f.warmUp()
                    f.net.delay = 50.milliseconds
                    f.holdServerFlightUntil { f.heldEarly >= 1 } // the POST reaches the gate before the handshake completes
                    val c = f.client.connectEarly(f.server.localAddress, H3Fixtures.client())
                    assertTrue(!c.quic.isHandshakeComplete, "connectEarly returned before the handshake")
                    c.session.testSendUnsafeEarly = true // a client that ignores RFC 8470: POST in 0-RTT
                    assertEquals(
                        "POST ok",
                        c
                            .request(f.post())
                            .body
                            .readAllBytes()
                            .decodeToString(),
                    )
                    c.quic.awaitHandshake()
                    assertEquals(true, c.quic.earlyDataAccepted, "the server accepted the 0-RTT that carried the POST")
                    assertEquals(1, f.heldEarly, "the POST arrived in 0-RTT and the gate held it")
                    assertTrue(f.heldDatagrams.load() > 0, "the server's flight was held")
                    val last = f.last!!
                    assertTrue(!last.early && last.handshakeDone, "the early POST ran only after the handshake")
                    assertEquals(1, f.executions.load())
                    c.close()

                    f.net.drop = null
                    // The replay, stopped by the HTTP/3 gate alone: an attacker on the path keeps a client's datagrams from the
                    // server and sends copies from its own address, so the replay register sees the ticket for the first time
                    // and admits it; the server's answers go to the attacker, who cannot complete the handshake.
                    f.warmUp() // a fresh ticket for the victim
                    f.net.delay = kotlin.time.Duration.ZERO // no delay, in order (through the net's line: it was delayed before)
                    val attacker = InetSocketAddress("10.0.0.9", 9999)
                    val fromClient = { from: InetSocketAddress, to: InetSocketAddress -> to.port == 443 && from.port == 1111 }
                    // the victim's packets are all long-header (its handshake never completes): told apart by their DCID
                    val dcid = { b: ByteArray -> if (b[0].toInt() and 0x80 != 0) b.copyOfRange(6, 6 + b[5]) else null }
                    var victim: ByteArray? = null
                    val isVictim = { from: InetSocketAddress, to: InetSocketAddress, b: ByteArray ->
                        fromClient(from, to) && dcid(b)?.contentEquals(victim) == true
                    }
                    f.net.tap = { from, to, bytes ->
                        if (fromClient(from, to) && victim == null) victim = dcid(bytes)
                        if (isVictim(from, to, bytes)) f.net.deliver(attacker, to, bytes)
                    }
                    f.net.drop = isVictim
                    val v = f.client.connectEarly(f.server.localAddress, H3Fixtures.client())
                    v.session.testSendUnsafeEarly = true
                    val pending = f.scope.launch { v.request(f.post()) }
                    awaitCondition("the replayed POST held", ROUND_TRIP) { f.heldEarly == 2 }
                    assertEquals(
                        true,
                        f.accepted
                            .last()
                            .quic.earlyDataAccepted,
                        "the register admitted the replay: only the gate is left",
                    )
                    // a later request on a new connection is processed after the replayed datagrams (one loop, FIFO)
                    val d = f.client.connect(f.server.localAddress, H3Fixtures.client())
                    assertEquals(
                        "POST ok",
                        d
                            .request(f.post())
                            .body
                            .readAllBytes()
                            .decodeToString(),
                    )
                    assertEquals(2, f.executions.load(), "the replayed POST never ran: its handshake cannot complete")
                    pending.cancel()
                    v.close()
                }
            }
        }

    /**
     * draft-ietf-webtrans-http3-16 section 3.2: "Clients cannot initiate WebTransport sessions in 0-RTT packets, as the
     * CONNECT method is not considered safe". A client that does anyway: [early] sends a WebTransport CONNECT on [c]'s
     * QUIC connection while its 0-RTT is still unconfirmed, and returns its stream.
     */
    private suspend fun earlyWebTransportConnect(c: Http3Connection): io.kuicksilver.quic.QuicStream {
        assertTrue(!c.quic.isHandshakeComplete, "connectEarly returned before the handshake")
        val st = c.quic.openBidi()
        st.output.writeFully(
            RawPeer(c.quic).headers(
                st.id,
                listOf(
                    ":method" to "CONNECT",
                    ":protocol" to "webtransport-h3",
                    ":scheme" to "https",
                    ":authority" to "server.test",
                    ":path" to "/wt",
                ),
            ),
        )
        st.output.flush()
        return st
    }

    private val wtServer: Http3Settings.Builder.() -> Unit = {
        enableConnectProtocol = true
        webTransport {
            enabled = true
            maxSessions = 1
        }
    }
    private val wtClient =
        io.kuicksilver.http3.http3Settings {
            enableConnectProtocol = true
            webTransport { enabled = true }
        }

    /** The server's WebTransport sessions are all gone and nothing waits in its fair queues. */
    private suspend fun assertNoWebTransportLeft(s: H3Session) {
        val left =
            withTimeoutOrNull(ROUND_TRIP) {
                while (withContext(s.dispatcher) { s.wtSessions.isNotEmpty() || !s.wtFairness.idleForTest }) beforeNextLook()
            }
        assertTrue(left != null, "a WebTransport session slot or a fair queue turn is left")
    }

    /** A WebTransport CONNECT that came in 0-RTT is held until the handshake completes, then admitted as usual. */
    @Test fun negative_webTransportConnectIn0RttWaitsForTheHandshake(): Unit =
        virtualTest {
            val ranAfterHandshake = kotlinx.coroutines.CompletableDeferred<Boolean>()
            val onConnect: suspend (io.kuicksilver.http3.Http3ServerRequest, Http3Connection) -> Unit = { r, c ->
                ranAfterHandshake.complete(c.quic.isHandshakeComplete)
                r.acceptWebTransport()
            }
            Fixture(seams, Http3EarlyDataPolicy.WaitForHandshake(), wtClient, onConnect, settings = wtServer).use { f ->
                withTimeout(FIRST_PTO + ROUND_TRIP * 3) {
                    f.start()
                    f.warmUp()
                    f.net.delay = 50.milliseconds
                    f.holdServerFlightUntil { f.heldEarly >= 1 } // the CONNECT goes in 0-RTT and reaches the gate before the handshake
                    val c = f.connectEarly()
                    val st = earlyWebTransportConnect(c)
                    assertEquals(
                        "200",
                        io.kuicksilver.http3.webtransport
                            .readHeaders(st)[":status"],
                    )
                    assertEquals(true, c.quic.earlyDataAccepted, "the CONNECT went in accepted 0-RTT")
                    assertEquals(1, f.heldEarly, "the gate held it")
                    assertTrue(f.heldDatagrams.load() > 0, "the server's flight was held")
                    assertTrue(ranAfterHandshake.await(), "the application saw it only after the handshake")
                    st.reset(0x10c) // H3_REQUEST_CANCELLED
                    st.stopSending(0x10c)
                    assertNoWebTransportLeft(f.accepted.last().session)
                    c.close()
                }
            }
        }

    /**
     * Under Reject425 a WebTransport CONNECT in 0-RTT is answered 425 Too Early: it never reached the application, and its
     * slot is free again (with webTransportMaxSessions = 1 the client's CONNECT after the handshake is admitted).
     */
    @Test fun negative_webTransportConnectAnswered425LeavesNoSlot(): Unit =
        virtualTest {
            val seen = AtomicInt(0)
            val onConnect: suspend (io.kuicksilver.http3.Http3ServerRequest, Http3Connection) -> Unit = { r, _ ->
                seen.incrementAndFetch()
                r.acceptWebTransport()
            }
            Fixture(seams, Http3EarlyDataPolicy.Reject425(), wtClient, onConnect, settings = wtServer).use { f ->
                withTimeout(ROUND_TRIP * 2 + PROMPT) {
                    f.start()
                    f.warmUp()
                    f.net.delay = 50.milliseconds
                    val c = f.connectEarly()
                    val st = earlyWebTransportConnect(c)
                    assertEquals(
                        "425",
                        io.kuicksilver.http3.webtransport
                            .readHeaders(st)[":status"],
                    )
                    assertEquals(0, seen.load(), "the application never saw it")
                    val s = f.accepted.last().session
                    assertNoWebTransportLeft(s)
                    c.quic.awaitHandshake()
                    val session = c.webTransport(http3Request("CONNECT", "server.test", "/wt"))
                    assertEquals(1, seen.load())
                    assertTrue(!session.closed.isCompleted)
                    c.close()
                }
            }
        }

    /**
     * A WebTransport CONNECT held for a handshake that never completes (the connection is lost first) is dropped: the
     * application never sees it, and nothing of it stays.
     */
    @Test fun negative_webTransportConnectHeldWhenTheConnectionIsLostIsDropped(): Unit =
        virtualTest {
            val seen = AtomicInt(0)
            val onConnect: suspend (io.kuicksilver.http3.Http3ServerRequest, Http3Connection) -> Unit = { r, _ ->
                seen.incrementAndFetch()
                r.acceptWebTransport()
            }
            Fixture(seams, Http3EarlyDataPolicy.WaitForHandshake(), wtClient, onConnect, settings = wtServer).use { f ->
                withTimeout(ROUND_TRIP + PROMPT) {
                    f.start()
                    f.warmUp()
                    f.net.delay = 50.milliseconds
                    val c = f.connectEarly()
                    earlyWebTransportConnect(c)
                    awaitCondition("the CONNECT held", ROUND_TRIP) { f.heldEarly == 1 }
                    // the client's handshake never reaches the server, which then loses the connection
                    f.net.drop = { from, _, _ -> from.port == 1111 }
                    val server = f.accepted.last()
                    assertTrue(!server.quic.isHandshakeComplete)
                    server.quic.close()
                    assertNoWebTransportLeft(server.session)
                    assertEquals(0, seen.load(), "the held CONNECT never reached the application")
                    c.close()
                }
            }
        }

    /**
     * A WebTransport CONNECT in 0-RTT the server rejects (its flow-control settings changed since the ticket, section
     * 3.2): the transport drops it, so the server never sees it and keeps nothing of it, and the stream fails on the
     * client.
     */
    @Test fun negative_webTransportConnectInRejected0RttLeavesNothing(): Unit =
        virtualTest {
            withTimeout(FIRST_PTO + PROMPT) {
                val seen = AtomicInt(0)
                var st: io.kuicksilver.quic.QuicStream? = null
                val accepted =
                    earlyAcceptedAfterResuming(
                        issuer =
                            io.kuicksilver.http3.http3Settings {
                                enableConnectProtocol = true
                                webTransport { enabled = true }
                            },
                        resumer =
                            io.kuicksilver.http3.http3Settings {
                                enableConnectProtocol = true
                                webTransport { enabled = true }
                                webTransport { initialMaxData = 2_000_000 }
                            },
                        resumerRequests = seen,
                        clientSettings = wtClient,
                        beforeRequest = { c, release ->
                            st = earlyWebTransportConnect(c)
                            release()
                        },
                        after = { _, resumed ->
                            assertTrue(
                                runCatching {
                                    io.kuicksilver.http3.webtransport
                                        .readHeaders(st!!)
                                }.isFailure,
                            )
                            for (s in resumed()) assertNoWebTransportLeft(s.session)
                        },
                    )
                assertEquals(false, accepted, "the server rejected the 0-RTT")
                assertEquals(1, seen.load(), "only the request sent after the handshake reached the server")
            }
        }

    /**
     * RFC 8470 section 3: every request in early data that is not safe to repeat waits for the handshake, or gets 425, also
     * next to a safe one that runs at once.
     */
    @Test fun negative_everyUnsafeEarlyRequestIsGated(): Unit =
        virtualTest {
            for (policy in listOf(Http3EarlyDataPolicy.WaitForHandshake(), Http3EarlyDataPolicy.Reject425())) {
                val waits = policy is Http3EarlyDataPolicy.WaitForHandshake
                Fixture(seams, policy).use { f ->
                    withTimeout(FIRST_PTO + PROMPT) {
                        f.start()
                        f.warmUp()
                        f.last = null
                        val released = AtomicInt(0)
                        f.holdServerFlightUntil { released.load() == 1 }
                        val serverAnswers = checkNotNull(f.net.drop)
                        val c = f.connectEarly()
                        val raw = RawPeer(c.quic)

                        fun request(
                            id: Long,
                            method: String,
                        ) = raw.headers(
                            id,
                            listOf(":method" to method, ":scheme" to "https", ":authority" to "server.test", ":path" to "/"),
                        )
                        val unsafe = c.quic.openBidi()
                        val safe = c.quic.openBidi()
                        val kept =
                            kotlin.concurrent.atomics.AtomicReference(
                                emptyList<Triple<InetSocketAddress, InetSocketAddress, ByteArray>>(),
                            )
                        f.net.drop = { from, to, b ->
                            serverAnswers(from, to, b) ||
                                (to == f.server.localAddress).also { if (it) kept.store(kept.load() + Triple(from, to, b)) }
                        }
                        unsafe.output.writeFully(request(unsafe.id, "POST"))
                        unsafe.output.flushAndClose()
                        assertTrue(kept.load().isNotEmpty(), "the unsafe request left in 0-RTT")
                        f.net.drop = serverAnswers
                        safe.output.writeFully(request(safe.id, "GET"))
                        safe.output.flushAndClose()
                        awaitCondition("the later request served") { f.last?.method == "GET" }
                        assertTrue(f.last!!.early)
                        for ((from, to, b) in kept.load()) f.net.deliver(from, to, b)
                        if (waits) {
                            awaitCondition("the unsafe request held") { f.heldEarly == 1 }
                            assertFalse(
                                f.accepted
                                    .last()
                                    .quic.isHandshakeComplete,
                            )
                            assertEquals(0, f.executions.load(), "not before the handshake")
                        }
                        released.store(1)
                        c.quic.awaitHandshake()
                        assertTrue(unsafe.input.readAllBytes().isNotEmpty(), "answered: 200 after the handshake, or 425")
                        assertEquals(if (waits) 1 else 0, f.executions.load())
                        assertEquals(if (waits) "POST" else "GET", f.last!!.method)
                        assertTrue(!waits || f.last!!.handshakeDone)
                    }
                }
            }
        }

    /** The 425 this layer answers itself carries the server's own response fields (its `date`, RFC 9110 section 6.6.1). */
    @Test fun negative_the425CarriesTheServersOwnFields(): Unit =
        virtualTest {
            Fixture(seams, Http3EarlyDataPolicy.Reject425(), wtClient, { r, _ -> r.acceptWebTransport() }, settings = wtServer).use { f ->
                withTimeout(ROUND_TRIP + PROMPT) {
                    f.start()
                    f.server.serverHost = io.kuicksilver.http3.Http3ServerHost(ownResponseFields = { listOf("date" to "now") })
                    f.warmUp()
                    f.net.delay = 50.milliseconds
                    val c = f.connectEarly()
                    val head =
                        io.kuicksilver.http3.webtransport
                            .readHeaders(earlyWebTransportConnect(c))
                    assertEquals("425", head[":status"])
                    assertEquals("now", head["date"])
                    c.close()
                }
            }
        }

    @Test fun reject425PolicyAndOneRetry(): Unit =
        virtualTest {
            Fixture(seams, Http3EarlyDataPolicy.Reject425()).use { f ->
                withTimeout(ROUND_TRIP * 2 + PROMPT) {
                    f.start()
                    f.warmUp()
                    f.net.delay = 50.milliseconds
                    val c = f.client.connectEarly(f.server.localAddress, H3Fixtures.client())
                    assertTrue(!c.quic.isHandshakeComplete, "connectEarly returned before the handshake")
                    c.session.testSendUnsafeEarly = true
                    val r = c.request(f.post())
                    assertEquals(200, r.status)
                    assertEquals("POST ok", r.body.readAllBytes().decodeToString())
                    assertEquals(1, c.session.early425Retries, "425 Too Early, then one retry after the handshake")
                    assertEquals(1, f.executions.load())
                    // the rejected request is forgotten too, not only the one that ran (its stream, PRIORITY_UPDATE routing)
                    val s = f.accepted.last().session
                    val left =
                        withTimeoutOrNull(ROUND_TRIP) {
                            while (withContext(s.dispatcher) { s.activeServerRequests.isNotEmpty() }) beforeNextLook()
                        }
                    assertTrue(left != null, "a request the server answered with 425 is still registered")
                }
            }
        }

    /**
     * The server holds a request stream's MAX_STREAMS credit until its handler is done (Rapid Reset, RFC 9114 section
     * 10.5): for a request that came in accepted 0-RTT nothing stays held once it was answered.
     */
    @Test fun earlyRequestHoldsNoStreamCreditOnceAnsweredWhenAccepted(): Unit = noCreditHeldAfterTheEarlyRequest(accept = true)

    /** The same after a rejected 0-RTT: the request the client sends again holds nothing once answered, and the dropped one never did. */
    @Test fun earlyRequestHoldsNoStreamCreditOnceAnsweredWhenRejected(): Unit = noCreditHeldAfterTheEarlyRequest(accept = false)

    private fun noCreditHeldAfterTheEarlyRequest(accept: Boolean) =
        virtualTest {
            withTimeout(FIRST_PTO + PROMPT) {
                val accepted =
                    earlyAcceptedAfterResuming(
                        issuer = http3Settings {},
                        resumer = if (accept) http3Settings {} else http3Settings { h3Datagram = false },
                        earlyRequest = true,
                        after = { _, servers ->
                            for (sc in servers()) {
                                awaitCondition("the server's held stream credit going back") {
                                    QuicStreamLimits.heldPeerBidiStreamsForTest(sc.quic) == 0
                                }
                            }
                        },
                    )
                assertEquals(accept, accepted)
            }
        }

    /**
     * The connection is lost while the server runs an early request and before the client has the server's handshake
     * answer: the server's request ends (its answer fails), and nothing of it stays registered.
     */
    @Test fun earlyRequestEndsWhenTheConnectionIsLostBeforeTheAnswer(): Unit =
        virtualTest {
            Fixture(seams, Http3EarlyDataPolicy.WaitForHandshake()).use { f ->
                withTimeout(PROMPT) {
                    f.start()
                    f.warmUp()
                    val warmed = f.accepted.size
                    f.last = null
                    f.net.drop = { from, _, _ -> from == f.server.localAddress } // the client never hears from the server
                    val c = f.client.connectEarly(f.server.localAddress, H3Fixtures.client())
                    val request = f.scope.launch { runCatching { c.request(f.get(early = true)) } }
                    awaitCondition("the server taking the early request") { f.accepted.size > warmed && f.last != null }
                    c.close()
                    request.cancel()
                    val sc = f.accepted.last()
                    withTimeout(PROMPT) { sc.closed.await() }
                    awaitCondition("the early request ending on the server") {
                        withContext(sc.session.dispatcher) { sc.session.activeServerRequests.isEmpty() }
                    }
                }
            }
        }

    /**
     * A WebTransport session's credit queue ([io.kuicksilver.http3.webtransport.WtSessionFlow.Sender]) on a connection
     * whose 0-RTT the server accepted ([accept] true) or rejected: the session exists only after the handshake
     * (draft-ietf-webtrans-http3-16 section 3.2), its streams are served in open order under a tight limit, and once they
     * ended nothing waits or stays kept on either side.
     */
    private fun creditQueueAfter0Rtt(accept: Boolean) =
        virtualTest {
            withTimeout(FIRST_PTO * 2) {
                // the flight that was lost makes the first RTT sample long, and the pacing slow
                val wt =
                    io.kuicksilver.http3.webtransport
                        .wtLimits(data = 4000)
                val serverSide = kotlinx.coroutines.CompletableDeferred<io.kuicksilver.http3.WebTransportSession>()
                val accepted =
                    earlyAcceptedAfterResuming(
                        issuer = wt,
                        resumer =
                            if (accept) {
                                wt
                            } else {
                                io.kuicksilver.http3.webtransport
                                    .wtLimits(data = 5000)
                            },
                        earlyRequest = true,
                        clientSettings =
                            io.kuicksilver.http3.webtransport
                                .wtLimits(data = 4000),
                        onResumerConnect = { r -> serverSide.complete(r.acceptWebTransport()) },
                        after = { c, resumed ->
                            // in order (non-incremental): the server reads the streams one after another
                            val session =
                                c.webTransport(
                                    http3Request("CONNECT", "server.test", "/wt") {
                                        priority = io.kuicksilver.quic.StreamPriority(3, incremental = false)
                                    },
                                )
                            val s = serverSide.await()
                            val writer =
                                launch {
                                    repeat(3) { i ->
                                        val st = session.openUni()
                                        st.output.writeFully(ByteArray(10_000) { i.toByte() })
                                        st.output.flushAndClose()
                                    }
                                }
                            repeat(3) { i ->
                                val b = ByteArray(10_000)
                                s.acceptUni().input.readFully(b)
                                assertTrue(b.all { it == i.toByte() }, "stream $i in order")
                            }
                            // the server reads the last byte before this writer is back from writeFully: the helper's close
                            // before its last flushAndClose fails that write (RFC 9000 section 10.2)
                            writer.join()
                            c.awaitFlow(session) { it.creditIdleForTest }
                            resumed().last().awaitFlow(s) { it.creditIdleForTest }
                        },
                    )
                assertEquals(accept, accepted, "0-RTT accepted")
            }
        }

    @Test fun negative_webTransportCreditQueueAfterAccepted0RttLeavesNothing(): Unit = creditQueueAfter0Rtt(accept = true)

    @Test fun negative_webTransportCreditQueueAfterRejected0RttLeavesNothing(): Unit = creditQueueAfter0Rtt(accept = false)

    /**
     * The connection is lost while the client is still in 0-RTT, before the server answered: a WebTransport session asked
     * for meanwhile never comes to exist (no CONNECT goes in 0-RTT), so no credit queue, turn or session is left.
     */
    @Test fun negative_webTransportCreditQueueWhenLostBefore0RttAnswerLeavesNothing(): Unit =
        virtualTest {
            withTimeout(PROMPT) {
                val wt =
                    io.kuicksilver.http3.webtransport
                        .wtLimits(data = 4000)
                var asked: kotlinx.coroutines.Deferred<Result<io.kuicksilver.http3.WebTransportSession>>? = null
                earlyAcceptedAfterResuming(
                    issuer = wt,
                    resumer = wt,
                    clientSettings = wt,
                    sendRequest = false,
                    beforeRequest = { c, _ ->
                        val a = async { runCatching { c.webTransport(http3Request("CONNECT", "server.test", "/wt")) } }
                        asked = a
                        c.close()
                        assertTrue(a.await().isFailure, "no session on a lost connection")
                        assertTrue(withContext(c.session.dispatcher) { c.session.wtSessions.isEmpty() && c.session.wtFairness.idleForTest })
                    },
                )
                assertTrue(asked != null)
            }
        }
}

/**
 * A client transport that hands the server's first stream over before it reports the server's answer to the 0-RTT, as the
 * runtime may (its events are drained on the transport's loop while the HTTP/3 session reads on its own dispatcher). The
 * real transport has the answer by then; this view reports it (the answer and the handshake's end) only once the session
 * asks for the handshake's end on its dispatcher after it took that stream, or once its encoder took the server's
 * SETTINGS, whichever comes first: a session that reads the stream at once gets there before the report.
 */
@OptIn(ExperimentalKuicksilverApi::class, ExperimentalAtomicApi::class)
private class LateZeroRttAnswer(
    private val real: io.kuicksilver.quic.QuicConnection,
    /** false: the answer is never reported (the connection must end first). */
    private val report: Boolean = true,
) : io.kuicksilver.quic.QuicConnection by real {
    @kotlin.concurrent.Volatile var session: H3Session? = null
    private val reported = kotlinx.coroutines.CompletableDeferred<Unit>()

    /** The server's first stream was handed over, with the real answer in and this one not reported yet. */
    val tookEarly = kotlin.concurrent.atomics.AtomicBoolean(false)

    override val earlyDataAccepted: Boolean? get() = if (reported.isCompleted) real.earlyDataAccepted else null
    override val isHandshakeComplete: Boolean get() = reported.isCompleted && real.isHandshakeComplete

    override suspend fun awaitHandshake() {
        real.awaitHandshake()
        val here = kotlinx.coroutines.currentCoroutineContext()[kotlin.coroutines.ContinuationInterceptor]
        if (report && tookEarly.load() && here != null && here === session?.dispatcher) reported.complete(Unit)
        kotlinx.coroutines.selects.select {
            reported.onAwait { }
            real.closed.onAwait { throw it } // the connection ended first: as the real transport, the wait fails
        }
    }

    override suspend fun acceptStream(): io.kuicksilver.quic.QuicStream {
        val st = real.acceptStream()
        if (!reported.isCompleted && !tookEarly.load()) {
            real.awaitHandshake() // the real transport has the answer: only this view holds it back
            tookEarly.store(true)
            val s = session!!
            if (report) {
                // the report a moment later, on the session's dispatcher: once the encoder has the server's SETTINGS
                s.scope.launch {
                    while (!reported.isCompleted && s.qpack.encoderTableForTest().second == 0L && !s.closed.isCompleted) {
                        kotlinx.coroutines.yield()
                    }
                    reported.complete(Unit)
                }
            }
        }
        return st
    }
}
