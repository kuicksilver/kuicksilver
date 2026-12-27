// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.AdmissionDecision
import io.kuicksilver.quic.ConnectionAdmission
import io.kuicksilver.quic.ConnectionInfo
import io.kuicksilver.quic.ConnectionListener
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.KuicksilverLogger
import io.kuicksilver.quic.LogLevel
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.ZeroRttOutcome
import io.kuicksilver.quic.runtime.EndpointLoop
import io.kuicksilver.quic.runtime.LoopGroup
import io.kuicksilver.testkit.VirtualTestScope
import io.kuicksilver.testkit.virtualTest
import io.kuicksilver.tls.EarlyDataState
import io.kuicksilver.tls.KeylogSink
import io.kuicksilver.tls.KslQuicCrypto
import io.kuicksilver.tls.QuicCrypto
import kotlinx.coroutines.async
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** `QuicEndpoint.stats`, the connection listener and the logger (docs/guide/quic.md, "Observability"). */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class, kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
class ObservabilityTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val serverAddr = InetSocketAddress("10.0.0.2", 2222)

    /** A server and [clients] client endpoints on one in-memory network, each built from the defaults plus the given blocks. */
    private class Endpoints(
        val net: MemoryNetwork,
        val server: QuicEndpoint,
        val clients: List<QuicEndpoint>,
    ) : AutoCloseable {
        override fun close() {
            for (c in clients) c.close()
            server.close()
        }
    }

    private suspend fun endpoints(
        crypto: QuicCrypto = NullCryptoProvider,
        clients: Int = 1,
        serverTls: io.kuicksilver.tls.TlsConfig = CoreFixtures.server(),
        serverEarlyData: Boolean = false,
        server: QuicEndpointConfig.Builder.() -> Unit = {},
        client: QuicEndpointConfig.Builder.() -> Unit = {},
    ): Endpoints {
        val net = MemoryNetwork()
        val s =
            QuicEndpoint.bind(
                serverAddr,
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        this.server = QuicServerConfig.Builder(serverTls).apply { acceptEarlyData = serverEarlyData }.build()
                        runtime { this.crypto = crypto }
                        runtime { io = { net.open(it) } }
                        server()
                    }.build(),
            )
        val cs =
            List(clients) { i ->
                QuicEndpoint.bind(
                    InetSocketAddress("10.0.1.${i + 1}", 1000 + i),
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            runtime { this.crypto = crypto }
                            runtime { io = { net.open(it) } }
                            client()
                        }.build(),
                )
            }
        return Endpoints(net, s, cs)
    }

    private fun clientConfig(
        tls: io.kuicksilver.tls.TlsConfig = CoreFixtures.client(),
        early: EarlyDataState = EarlyDataState.Disabled,
        quic: io.kuicksilver.quic.QuicConfig? = null,
    ) = QuicClientConfig
        .Builder(tls)
        .apply {
            earlyData = early
            if (quic != null) this.quic = quic
        }.build()

    private suspend fun echo(
        c: QuicConnection,
        text: String,
    ): String {
        val s = c.openBidi()
        s.output.writeFully(text.encodeToByteArray())
        s.output.flushAndClose()
        val b = ByteArray(1024)
        var out = ""
        while (true) {
            val n = s.input.readAvailable(b, 0, b.size)
            if (n < 0) return out
            out += b.decodeToString(0, n)
        }
    }

    private suspend fun serveEcho(c: QuicConnection) {
        val s = c.acceptStream()
        val b = ByteArray(1024)
        while (true) {
            val n = s.input.readAvailable(b, 0, b.size)
            if (n < 0) break
            s.output.writeFully(b, 0, n)
        }
        s.output.flushAndClose()
    }

    /**
     * Polls [cond] for up to five seconds. For what a loop does as soon as it runs, never for a connection leaving its
     * endpoint: that waits for the closing period ([awaitNoConnections]).
     */
    private suspend fun VirtualTestScope.eventually(cond: () -> Boolean) = awaitUntil("the condition", 5.seconds) { cond() }

    /** Returns once [endpoint]'s loop ran everything queued on it before this call: what it had begun is done and visible here. */
    private suspend fun turnOf(endpoint: QuicEndpoint) {
        (endpoint as EndpointLoop).runOnLoop { }
    }

    /**
     * How long [endpoint] keeps a connection at most: the longest rest of its connections' closing or draining periods (RFC 9000
     * section 10.2), zero with no connection. Every connection must be in that period: an open one never leaves by itself.
     */
    private suspend fun closingPeriodLeft(endpoint: QuicEndpoint): Duration {
        val loop = endpoint as EndpointLoop
        return loop.runOnLoop {
            var left = Duration.ZERO
            for (c in loop.core.connections()) {
                val end = checkNotNull(c.timers.closeDeadline) { "a connection in state ${c.state} is in no closing period" }
                val d = end - loop.now()
                if (d > left) left = d
            }
            left
        }
    }

    /**
     * Waits until [endpoint] holds no connection. A closed connection stays for its closing or draining period, 3 x PTO (RFC
     * 9000 section 10.2), and the PTO comes from the measured RTT (RFC 9002 section 6.2.1): no constant bounds it. So the wait
     * lasts as long as the periods the connections themselves name: until then one is there, and then none.
     */
    private suspend fun VirtualTestScope.awaitNoConnections(endpoint: QuicEndpoint) {
        val left = closingPeriodLeft(endpoint)
        // a period of minutes is a regression (a wrong unit, a backed-off PTO)
        check(left > 1.milliseconds && left < 30.seconds) { "a closing period of $left" }
        pass(left - 1.milliseconds)
        assertTrue(endpoint.stats.connectionsActive > 0, "a connection stays for its closing period of $left")
        pass(1.milliseconds)
        assertEquals(0, endpoint.stats.connectionsActive, "and leaves at its end")
    }

    @Test fun statsCountAHandshakeOnBothSides(): Unit =
        virtualTest {
            endpoints().use { e ->
                withTimeout(20.seconds) {
                    val accepted = async { e.server.accept().also { serveEcho(it) } }
                    val c = e.clients[0].connect(e.server.localAddress, clientConfig())
                    assertEquals("hello", echo(c, "hello"))
                    accepted.await()
                    val s = e.server.stats
                    assertEquals(1, s.connectionsActive, "$s")
                    assertEquals(1, s.connectionsAccepted, "$s")
                    assertEquals(1, s.handshakesCompleted, "$s")
                    assertTrue(s.datagramsReceived > 0 && s.datagramsSent > 0, "$s")
                    val cs = e.clients[0].stats
                    assertEquals(1, cs.connectionsActive, "$cs")
                    assertEquals(0, cs.connectionsAccepted, "a client accepts nothing: $cs")
                    assertEquals(1, cs.handshakesCompleted, "$cs")
                    assertTrue(cs.datagramsSent >= 1 && cs.datagramsReceived >= 1, "$cs")
                    c.close(0, "done")
                }
                awaitNoConnections(e.clients[0])
                assertEquals(0, e.clients[0].stats.handshakesFailedOther, "a closed connection whose handshake completed is no failure")
            }
        }

    @Test fun statsCountAcceptQueueRefusals(): Unit =
        virtualTest {
            endpoints(clients = 2, server = { acceptQueue = 1 }).use { e ->
                withTimeout(20.seconds) {
                    e.clients[0].connect(e.server.localAddress, clientConfig()) // waits in the accept queue, never accepted
                    // connect returns when the client's handshake is complete; the server queues the connection only once the
                    // client's Finished arrives, so the second client must not start before (its Initial would be admitted, and
                    // its connection refused only after its handshake completed: seen in the Windows JVM run)
                    eventually { e.server.stats.connectionsAccepted == 1L }
                    val lost =
                        assertFailsWith<QuicException.ConnectionLost.TransportClosed> {
                            e.clients[1].connect(e.server.localAddress, clientConfig())
                        }
                    assertEquals(TransportError.CONNECTION_REFUSED, lost.code)
                    // the loop counts the failure in the step that failed connect, after it woke the caller: one turn of each
                    // loop later the counters are there. Not once the refused connection left its endpoint, as this test used
                    // to wait: it drains for 3 x PTO first (RFC 9000 section 10.2), 3 s with no RTT sample ([awaitNoConnections])
                    turnOf(e.clients[1])
                    turnOf(e.server)
                    assertEquals(1, e.server.stats.connectionsRefusedAcceptQueue, "${e.server.stats}")
                    assertEquals(1, e.clients[1].stats.handshakesFailedOther, "${e.clients[1].stats}")
                }
            }
        }

    @Test fun statsCountAdmissionAndLimitRefusals(): Unit =
        virtualTest {
            var n = 0
            val admission =
                ConnectionAdmission {
                    if (n++ ==
                        0
                    ) {
                        AdmissionDecision.Close(TransportError.CONNECTION_REFUSED)
                    } else {
                        AdmissionDecision.Allow
                    }
                }
            endpoints(clients = 3, server = {
                this.admission = admission
                maxConnections = 1
            }).use { e ->
                withTimeout(20.seconds) {
                    assertFailsWith<QuicException.ConnectionLost.TransportClosed> {
                        e.clients[0].connect(
                            e.server.localAddress,
                            clientConfig(),
                        )
                    }
                    e.clients[1].connect(e.server.localAddress, clientConfig())
                    val third =
                        assertFailsWith<QuicException.ConnectionLost.TransportClosed> {
                            e.clients[2].connect(e.server.localAddress, clientConfig())
                        }
                    assertEquals(TransportError.CONNECTION_REFUSED, third.code, "maxConnections = 1: refused at once")
                    val s = e.server.stats
                    assertTrue(s.connectionsRefusedLimits >= 1, "$s")
                    assertEquals(1, s.connectionsRefusedAdmission, "$s")
                    assertEquals(0, s.initialsDropped, "$s")
                }
            }
        }

    @Test fun aTlsFailureCountsAsATlsHandshakeFailure(): Unit =
        virtualTest {
            endpoints(crypto = KslQuicCrypto).use { e ->
                withTimeout(20.seconds) {
                    val lost =
                        assertFailsWith<QuicException.ConnectionLost.TransportClosed> {
                            e.clients[0].connect(e.server.localAddress, clientConfig(CoreFixtures.client(name = "other.test")))
                        }
                    assertTrue(lost.code in 0x100L..0x1ffL, "a TLS alert: $lost")
                    eventually { e.clients[0].stats.handshakesFailedTls == 1L }
                    eventually { e.server.stats.handshakesFailedTls == 1L } // the peer's alert
                    assertEquals(0, e.server.stats.handshakesCompleted)
                }
            }
        }

    @Test fun zeroRttCountsOfferedAndAccepted(): Unit =
        virtualTest {
            val heard = ArrayList<ZeroRttOutcome>()
            val listener =
                object : ConnectionListener {
                    override fun onZeroRtt(
                        connection: ConnectionInfo,
                        outcome: ZeroRttOutcome,
                    ) {
                        heard += outcome
                    }
                }
            val observed: QuicEndpointConfig.Builder.() -> Unit = { observability { connectionListener = listener } }
            endpoints(crypto = KslQuicCrypto, serverEarlyData = true, client = observed).use { e ->
                withTimeout(20.seconds) {
                    val server = async { repeat(2) { serveEcho(e.server.accept()) } }
                    val first = e.clients[0].connect(e.server.localAddress, clientConfig(early = EarlyDataState.Allowed))
                    assertEquals("one", echo(first, "one"))
                    val sessions = (e.clients[0] as EndpointLoop).sessions
                    awaitUntil("a session ticket") { sessions.size() > 0 }
                    first.close()
                    val second = e.clients[0].connectEarly(e.server.localAddress, clientConfig(early = EarlyDataState.Allowed))
                    assertEquals("two", echo(second, "two"))
                    second.awaitHandshake()
                    server.await()
                    val cs = e.clients[0].stats
                    assertEquals(1, cs.zeroRttOffered, "$cs")
                    assertEquals(1, cs.zeroRttAccepted, "$cs")
                    assertEquals(0, cs.zeroRttRejected, "$cs")
                    assertEquals(1, e.server.stats.zeroRttAccepted, "${e.server.stats}")
                    assertEquals(listOf(ZeroRttOutcome.Accepted), heard)
                }
            }
        }

    @Test fun groupStatsSumEveryLoop(): Unit =
        virtualTest {
            val net = MemoryNetwork()
            val other = InetSocketAddress("10.0.0.3", 2222)
            // one first connection ID in 65536 names the other loop (a format byte of 1, then the loop's number): that loop then
            // answers, here from its own address, which the client does not know. Such an Initial is lost, and the client that
            // got no answer connects again, with another ID
            net.lose = { _, to, bytes ->
                val toLoop = if (to == serverAddr) 0 else 1
                bytes[0] < 0 && (to == serverAddr || to == other) && bytes[6].toInt() == 1 && bytes[7].toInt() == 1 - toLoop
            }

            suspend fun connect(
                client: QuicEndpoint,
                to: InetSocketAddress,
            ) {
                var c: QuicConnection? = null
                while (c == null) c = withTimeoutOrNull(5.seconds) { client.connect(to, clientConfig()) }
            }
            val config =
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                        runtime { crypto = NullCryptoProvider }
                        loops = 2
                    }.build()
            val group = LoopGroup.create(config, listOf(net.open(serverAddr), net.open(other)))
            val clients =
                List(2) { i ->
                    val io = net.open(InetSocketAddress("10.0.1.${i + 1}", 1000))
                    QuicEndpoint.bind(
                        io.localAddress,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                runtime { crypto = NullCryptoProvider }
                                runtime { this.io = { io } }
                            }.build(),
                    )
                }
            try {
                withTimeout(20.seconds) {
                    connect(clients[0], serverAddr)
                    connect(clients[1], other)
                    eventually { group.stats.connectionsAccepted == 2L }
                    val s = group.stats
                    assertEquals(2, s.handshakesCompleted, "$s")
                    assertEquals(2, s.connectionsActive, "$s")
                    assertEquals(2, s.connectionsCreated, "$s")
                    assertEquals(1, group.statsForTest()[0].connectionsCreated, "one per loop")
                }
            } finally {
                for (c in clients) c.close()
                group.close()
            }
        }

    /** Records every callback as one line, in order. */
    private class Recorder : ConnectionListener {
        private val lines = Lines()
        val events: List<String> get() = lines.all
        private val infos = HashSet<ConnectionInfo>() // the loop's thread only

        override fun onOpened(connection: ConnectionInfo) {
            infos += connection
            lines += "opened ${connection.role}"
        }

        override fun onHandshakeCompleted(connection: ConnectionInfo) {
            lines += "handshake"
        }

        override fun onClosed(
            connection: ConnectionInfo,
            reason: QuicException.ConnectionLost,
        ) {
            assertTrue(connection in infos, "one ConnectionInfo per connection")
            lines += "closed ${reason.message}"
        }
    }

    @Test fun theListenerHearsTheLifecycleInOrder(): Unit =
        virtualTest {
            val server = Recorder()
            val client = Recorder()
            endpoints(
                server = { observability { connectionListener = server } },
                client = { observability { connectionListener = client } },
            ).use { e ->
                withTimeout(20.seconds) {
                    val accepted = async { e.server.accept() }
                    val c = e.clients[0].connect(e.server.localAddress, clientConfig())
                    val s = accepted.await()
                    c.close(7, "bye")
                    val reason = s.closed.await()
                    val closed = assertIs<QuicException.ConnectionLost.ApplicationClosed>(reason)
                    assertEquals(7, closed.code)
                    eventually { client.events.size == 3 && server.events.size == 3 }
                    assertEquals("opened Client", client.events[0])
                    assertEquals("handshake", client.events[1])
                    assertTrue(client.events[2].startsWith("closed application closed by Local: code 7"), "${client.events}")
                    assertEquals("opened Server", server.events[0])
                    assertEquals("handshake", server.events[1])
                    assertTrue(server.events[2].startsWith("closed application closed by Peer: code 7"), "${server.events}")
                }
            }
        }

    @Test fun aThrowingListenerIsCountedAndTheConnectionLives(): Unit =
        virtualTest {
            val throwing =
                object : ConnectionListener {
                    override fun onOpened(connection: ConnectionInfo): Unit = throw IllegalStateException("listener bug")

                    override fun onHandshakeCompleted(connection: ConnectionInfo): Unit = throw IllegalStateException("listener bug")
                }
            val warnings = Lines()
            val logger =
                object : KuicksilverLogger {
                    override fun isEnabled(level: LogLevel) = level >= LogLevel.Warn

                    override fun log(
                        level: LogLevel,
                        message: String,
                        cause: Throwable?,
                    ) {
                        warnings += message
                    }
                }
            endpoints(server = {
                observability { connectionListener = throwing }
                observability { this.logger = logger }
            }).use { e ->
                withTimeout(20.seconds) {
                    val accepted = async { e.server.accept().also { serveEcho(it) } }
                    val c = e.clients[0].connect(e.server.localAddress, clientConfig())
                    assertEquals("still works", echo(c, "still works"))
                    accepted.await()
                    assertEquals(2, e.server.stats.listenerFailures)
                    assertTrue(warnings.all.any { "onOpened" in it }, "${warnings.all}")
                }
            }
        }

    @Test fun aListenerThrowingCancellationNeverStopsTheEndpointOrHangsAConnection(): Unit =
        virtualTest {
            // a callback may throw a CancellationException it did not mean (Future.get() on a cancelled JDK future): it is the
            // listener's failure, not the loop's cancellation; the server still hands the connection to accept() and `closed`
            // completes on both sides
            val throwing =
                object : ConnectionListener {
                    override fun onHandshakeCompleted(connection: ConnectionInfo): Unit =
                        throw kotlinx.coroutines.CancellationException("listener bug")

                    override fun onClosed(
                        connection: ConnectionInfo,
                        reason: QuicException.ConnectionLost,
                    ): Unit = throw kotlinx.coroutines.CancellationException("listener bug")
                }
            endpoints(
                clients = 2,
                server = {
                    observability { connectionListener = throwing }
                    observability { logger = KuicksilverLogger.None }
                },
                client = {
                    observability { connectionListener = throwing }
                    observability { logger = KuicksilverLogger.None }
                },
            ).use { e ->
                withTimeout(20.seconds) {
                    val accepted = async { e.server.accept().also { serveEcho(it) } }
                    val c = e.clients[0].connect(e.server.localAddress, clientConfig())
                    assertEquals("still works", echo(c, "still works"))
                    val s = accepted.await()
                    c.close(7, "bye")
                    assertIs<QuicException.ConnectionLost.ApplicationClosed>(c.closed.await())
                    assertIs<QuicException.ConnectionLost.ApplicationClosed>(s.closed.await())
                    // the endpoints still serve
                    val second = async { e.server.accept().also { serveEcho(it) } }
                    val c2 = e.clients[1].connect(e.server.localAddress, clientConfig())
                    assertEquals("again", echo(c2, "again"))
                    second.await()
                    eventually { e.server.stats.listenerFailures >= 3 } // two handshakes, one close
                    assertTrue(e.clients[0].stats.listenerFailures >= 2, "${e.clients[0].stats}")
                }
            }
        }

    /**
     * A listener whose `onRefused` throws (a CancellationException, the worst case) is counted in `listenerFailures` and
     * never stops the loop: the endpoint drops the client's first Initial by its policy, reports it, and admits the
     * client's next one, which completes the connection.
     */
    @Test fun aThrowingOnRefusedIsCountedAndTheEndpointServesOn(): Unit =
        virtualTest {
            val refusals = kotlin.concurrent.atomics.AtomicInt(0)
            val throwing =
                object : ConnectionListener {
                    override fun onRefused(
                        remote: InetSocketAddress,
                        reason: io.kuicksilver.quic.RefusalReason,
                    ) {
                        refusals.addAndFetch(1)
                        throw kotlinx.coroutines.CancellationException("listener bug")
                    }
                }
            val firstDropped = kotlin.concurrent.atomics.AtomicInt(0)
            endpoints(server = {
                observability { connectionListener = throwing }
                observability { logger = KuicksilverLogger.None }
                admission =
                    ConnectionAdmission { if (firstDropped.compareAndSet(0, 1)) AdmissionDecision.Drop else AdmissionDecision.Allow }
            }).use { e ->
                withTimeout(20.seconds) {
                    val accepted = async { e.server.accept().also { serveEcho(it) } }
                    // the dropped Initial is sent again on its PTO and admitted then
                    val from = elapsed
                    val c = e.clients[0].connect(e.server.localAddress, clientConfig())
                    assertEquals(999.milliseconds, elapsed - from, "one PTO of the initial RTT of 333 ms (RFC 9002 section 6.2.2)")
                    assertEquals("still works", echo(c, "still works"))
                    accepted.await()
                    assertEquals(1, refusals.load())
                    assertEquals(1L, e.server.stats.listenerFailures)
                    assertEquals(1L, e.server.stats.connectionsRefusedAdmission)
                }
            }
        }

    @Test fun aThrowingLoggerIsCountedAndNeverStopsTheEndpoint(): Unit =
        virtualTest {
            val throwing =
                object : KuicksilverLogger {
                    override fun isEnabled(level: LogLevel) = true

                    override fun log(
                        level: LogLevel,
                        message: String,
                        cause: Throwable?,
                    ): Unit = throw kotlinx.coroutines.CancellationException("logger bug")
                }
            endpoints(server = { observability { logger = throwing } }, client = { observability { logger = throwing } }).use { e ->
                withTimeout(20.seconds) {
                    val accepted = async { e.server.accept().also { serveEcho(it) } }
                    val c = e.clients[0].connect(e.server.localAddress, clientConfig())
                    assertEquals("still works", echo(c, "still works"))
                    val s = accepted.await()
                    c.close(7, "bye")
                    assertIs<QuicException.ConnectionLost.ApplicationClosed>(s.closed.await())
                    eventually { e.server.stats.listenerFailures >= 3 } // opened, handshake complete, closed (debug lines)
                    assertTrue(e.clients[0].stats.listenerFailures >= 2, "${e.clients[0].stats}")
                }
            }
        }

    @Test fun aFailingQlogSinkIsLoggedAtWarn(): Unit =
        virtualTest {
            val warnings = Lines()
            val logger =
                object : KuicksilverLogger {
                    override fun isEnabled(level: LogLevel) = level >= LogLevel.Warn

                    override fun log(
                        level: LogLevel,
                        message: String,
                        cause: Throwable?,
                    ) {
                        warnings += "$level $message $cause"
                    }
                }
            val failing =
                object : io.kuicksilver.quic.QlogSink {
                    override fun open(
                        odcidHex: String,
                        role: io.kuicksilver.tls.TlsRole,
                    ): io.kuicksilver.quic.QlogTrace = throw kotlinx.coroutines.CancellationException("EMFILE")
                }
            endpoints(server = {
                observability { this.logger = logger }
                this.server =
                    QuicServerConfig
                        .Builder(CoreFixtures.server())
                        .apply { quic = io.kuicksilver.quic.quicConfig { qlog = failing } }
                        .build()
            }).use { e ->
                withTimeout(20.seconds) {
                    val accepted = async { e.server.accept().also { serveEcho(it) } }
                    val c = e.clients[0].connect(e.server.localAddress, clientConfig())
                    assertEquals("traced or not", echo(c, "traced or not"))
                    accepted.await()
                    eventually { warnings.all.any { "qlog" in it } }
                    assertTrue(warnings.all.single { "qlog" in it }.startsWith("Warn"), "${warnings.all}")
                }
            }
        }

    @Test fun anAdmissionPolicyThrowingCancellationIsAContractViolation(): Unit =
        virtualTest {
            var n = 0
            val admission =
                ConnectionAdmission {
                    if (n++ == 0) throw kotlinx.coroutines.CancellationException("policy bug") else AdmissionDecision.Allow
                }
            endpoints(server = { this.admission = admission }).use { e ->
                withTimeout(20.seconds) {
                    // the first Initial is dropped (fail closed); the client's retransmission is admitted
                    val accepted = async { e.server.accept().also { serveEcho(it) } }
                    val from = elapsed
                    val c = e.clients[0].connect(e.server.localAddress, clientConfig())
                    assertEquals(999.milliseconds, elapsed - from, "one PTO of the initial RTT of 333 ms (RFC 9002 section 6.2.2)")
                    assertEquals("admitted", echo(c, "admitted"))
                    accepted.await()
                    assertEquals(1, e.server.stats.admissionContractViolations, "${e.server.stats}")
                }
            }
        }

    @Test fun debugLoggingOfAHandshakeLogsNoSecret(): Unit =
        virtualTest {
            // threat model: keys, traffic secrets, tickets and tokens never reach a log, even at debug level. The keylog sink sees
            // every secret of both sides; none of them (nor the session ticket the client stores) may appear in a logged line
            val secrets = Lines()
            val keylog = KeylogSink { line -> secrets += line.split(' ').last().lowercase() }
            val lines = Lines()
            val logger =
                object : KuicksilverLogger {
                    override fun isEnabled(level: LogLevel) = true

                    override fun log(
                        level: LogLevel,
                        message: String,
                        cause: Throwable?,
                    ) {
                        lines += "$message ${cause ?: ""}"
                    }
                }
            endpoints(
                crypto = KslQuicCrypto,
                serverTls = CoreFixtures.server { this.keylog = keylog },
                serverEarlyData = true,
                server = { observability { this.logger = logger } },
                client = { observability { this.logger = logger } },
            ).use { e ->
                withTimeout(20.seconds) {
                    val accepted = async { List(2) { e.server.accept().also { serveEcho(it) } } }
                    val tls = CoreFixtures.client { this.keylog = keylog }
                    val first = e.clients[0].connect(e.server.localAddress, clientConfig(tls, EarlyDataState.Allowed))
                    assertEquals("secret?", echo(first, "secret?"))
                    val sessions = (e.clients[0] as EndpointLoop).sessions
                    awaitUntil("a session ticket") { sessions.size() > 0 }
                    first.close(0, "done")
                    val second = e.clients[0].connectEarly(e.server.localAddress, clientConfig(tls, EarlyDataState.Allowed))
                    assertEquals("again", echo(second, "again"))
                    val served = accepted.await()
                    second.close(0, "done")
                    // the log is read once nothing more can be written to it: the server heard both closes (an event each, the
                    // client's own two were logged inside close()), then both loops are gone. Not once the client's connections
                    // left its endpoint, as this test used to wait, for five seconds: they stay for their closing period, 3 x PTO
                    // of the measured RTT (RFC 9000 section 10.2), and on a starved host (CI run 48278898810, apple-native) that
                    // was more ([aStalledRoundTripStretchesTheClosingPeriodPastFiveSeconds])
                    for (s in served) s.closed.await()
                    e.clients[0].closeAndJoin()
                    e.server.closeAndJoin()
                }
            }
            val logged = lines.all.joinToString("\n").lowercase()
            assertTrue("handshake complete" in logged, "debug logging is on: $logged")
            assertTrue("0-rtt accepted" in logged, "the resumed connection is logged too: $logged")
            assertEquals(
                4,
                lines.all.count {
                    Regex("^connection \\S+ closed").containsMatchIn(it)
                },
                "both ends of both connections logged their end: $logged",
            )
            val all = secrets.all
            assertTrue(all.size >= 8, "the keylog saw the secrets of both sides: ${all.size}")
            for (s in all) assertTrue(s.length >= 32 && s !in logged, "a secret reached the log")
        }

    @Test fun aStalledRoundTripStretchesTheClosingPeriodPastFiveSeconds(): Unit =
        virtualTest {
            // what CI run 48278898810 hit in debugLoggingOfAHandshakeLogsNoSecret, made on purpose: the client's Initial waits
            // 800 ms on the way (there a starved host held a loop up), so its first RTT sample is at least that: smoothed RTT
            // 800 ms, RTT variance 400 ms, a PTO of 2.4 s (RFC 9002 sections 5.3 and 6.2.1). The few short samples that follow
            // lower the smoothed RTT by an eighth each and raise the variance first: the closing period, three PTOs (RFC 9000
            // section 10.2), is 7.2 s, 8.4 s after two more samples and still 5.4 s after nine, more than a handshake and a
            // close make. The initial RTT of 2 s keeps the client from sending its Initial again meanwhile (the sample would
            // be the second one's)
            val patient = io.kuicksilver.quic.quicConfig { expert { initialRtt = 2.seconds } }
            endpoints().use { e ->
                withTimeout(20.seconds) {
                    e.net.hold(serverAddr)
                    val accepted = async { e.server.accept() }
                    val connecting = async { e.clients[0].connect(e.server.localAddress, clientConfig(quic = patient)) }
                    e.net.awaitHeld(serverAddr, 1)
                    pass(800.milliseconds)
                    e.net.release(serverAddr)
                    val c = connecting.await()
                    val s = accepted.await()
                    c.close(0, "done")
                    val loop = e.clients[0] as EndpointLoop
                    val pto =
                        loop.runOnLoop {
                            val closing = loop.core.connections().single()
                            closing.timers.closePto
                        }
                    val period = checkNotNull(pto) { "the connection is closing" } * 3
                    assertTrue(period > 5.seconds, "five seconds were never enough for this connection to leave: $period")
                    assertEquals(period, closingPeriodLeft(loop), "the closing period (RFC 9000 section 10.2)")
                    // what a test may wait for instead comes at once: the peer hears the close while the period runs
                    s.closed.await()
                    assertTrue(closingPeriodLeft(e.clients[0]) > Duration.ZERO, "the close was heard within the closing period")
                    awaitNoConnections(e.clients[0])
                }
            }
        }

    @Test fun negative_anOpenConnectionIsInNoClosingPeriod(): Unit =
        virtualTest {
            endpoints().use { e ->
                withTimeout(20.seconds) {
                    assertEquals(Duration.ZERO, closingPeriodLeft(e.clients[0]), "no connection, nothing to wait for")
                    val accepted = async { e.server.accept() }
                    e.clients[0].connect(e.server.localAddress, clientConfig())
                    accepted.await()
                    // an open connection never leaves by itself: the wait for it says so at once, it does not sit out a timeout
                    for (endpoint in listOf(e.clients[0], e.server)) {
                        val refused = assertFailsWith<IllegalStateException> { closingPeriodLeft(endpoint) }
                        assertTrue("no closing period" in refused.message.orEmpty(), "$refused")
                    }
                }
            }
        }

    /** Lines appended from any thread (the keylog sink runs inside TLS on either loop). */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private class Lines {
        private val ref = kotlin.concurrent.atomics.AtomicReference<List<String>>(emptyList())
        val all: List<String> get() = ref.load()

        operator fun plusAssign(line: String) {
            while (true) {
                val old = ref.load()
                if (ref.compareAndSet(old, old + line)) return
            }
        }
    }
}
