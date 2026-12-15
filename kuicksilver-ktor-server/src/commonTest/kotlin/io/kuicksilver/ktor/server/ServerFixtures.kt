// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.Application
import io.ktor.server.application.serverConfig
import io.ktor.server.engine.EmbeddedServer
import io.ktor.server.engine.applicationEnvironment
import io.ktor.server.engine.embeddedServer
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.ktor.network.tls
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.TlsConfig
import io.kuicksilver.tls.TlsIdentity
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.TrustConfig
import io.kuicksilver.tls.tlsConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/**
 * A QUIC-LB nonce reservation that lives in memory: what a test gives a `QuicLbConfig` whose restarts it does not look at
 * (every configuration must bring one; draft-ietf-quic-load-balancers-21 section 9.6).
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal class MemoryNonceReservation : io.kuicksilver.quic.QuicLbNonceReservation {
    @kotlin.concurrent.Volatile private var mark = 0L

    override fun load(): Long = mark

    override fun store(mark: Long) {
        this.mark = mark
    }

    override fun secret(): ByteArray = ByteArray(16) { (it * 5 + 9).toByte() }
}

/**
 * Whether this host has an IPv6 loopback to bind, asked of the operating system with a plain socket of the platform (a
 * TCP listener on `::1`, and with [udp] a datagram socket too, for an HTTP/3 listener: java.net on the JVM and Android,
 * the system's socket and bind on Kotlin/Native), never of the server under test nor of Kuicksilver's sockets. A test
 * that needs one calls [skipTest] when this is false, which the JVM reports as a skipped test. The tests used to take
 * any failure of the server's own start for a host without IPv6 and return: an engine that could no longer bind `::1`
 * at all then passed every one of them; and a probe through Kuicksilver's own bind skipped them the same way once that
 * bind broke.
 */
internal suspend fun ipv6Loopback(udp: Boolean = false): Boolean = ipv6LoopbackOnHost(udp)

/** [ipv6Loopback] through the platform's own sockets: whether a TCP listener (and with [udp] a datagram socket) binds `::1`. */
internal expect suspend fun ipv6LoopbackOnHost(udp: Boolean): Boolean

/**
 * Whether a QUIC server must run on this platform: every target of the library has the accelerated socket since 0.2.0
 * (ADR-0006), so a QUIC server runs on all of them, and a probe that finds none there is a failure, never a skip.
 */
internal expect val quicServerExpected: Boolean

/**
 * The most this test process's heap can hold (`Runtime.maxMemory()` on the JVM and Android, an Android 10 image's
 * growth limit is 48 MiB); null on Kotlin/Native, whose heap has no fixed bound.
 */
internal expect fun testHeapLimitBytes(): Long?

// Every test selector of this module runs on Dispatchers.IO, as ktor-network wants it: an ActorSelectorManager blocks its
// thread in select() (up to 500 ms) while a read is pending, and on Dispatchers.Default (two threads on a two-core device,
// the CI emulators) a few of them starve the QUIC loops and TLS pumps that run there.
internal object ServerFixtures {
    val testCa = Certificate(TestCerts.testCa)

    fun identity(): TlsIdentity = TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())

    fun clientTls(
        alpn: List<String> = listOf("http/1.1"),
        trust: TrustConfig = TrustConfig.AnchoredCa(listOf(testCa)),
        identity: TlsIdentity? = null,
        handshakeTimeout: kotlin.time.Duration? = null,
    ): TlsConfig =
        tlsConfig(TlsRole.Client) {
            this.alpn = alpn
            serverName = "server.test"
            this.trust = trust
            this.identity = identity
            handshakeTimeout?.let { this.handshakeTimeout = it }
        }
}

internal typealias Server = EmbeddedServer<KuicksilverApplicationEngine, KuicksilverApplicationEngine.Configuration>

/**
 * A server (not started) whose application log is [log] when one is given: a test that provokes warnings or errors on purpose
 * takes them there and asserts them, instead of printing them. Without it the engine's own log prints, as before.
 */
internal fun kuicksilverServer(
    log: CapturedLog?,
    configure: KuicksilverApplicationEngine.Configuration.() -> Unit,
    module: Application.() -> Unit,
): Server =
    if (log == null) {
        embeddedServer(Kuicksilver, configure = configure, module = module)
    } else {
        embeddedServer(Kuicksilver, serverConfig(applicationEnvironment { this.log = log }) { module(module) }, configure)
    }

/** Starts a server with one TLS connector on a free loopback port; returns it and the port. */
internal suspend fun tlsServer(
    configure: KuicksilverApplicationEngine.Configuration.() -> Unit = {},
    connector: KuicksilverTlsConnector.Builder.() -> Unit = {},
    log: CapturedLog? = null,
    module: Application.() -> Unit,
): Pair<Server, Int> {
    val server =
        kuicksilverServer(log, configure = {
            tlsConnector {
                tls { identity = ServerFixtures.identity() }
                host = "127.0.0.1"
                port = 0
                connector()
            }
            configure()
        }, module = module)
    server.startSuspend(wait = false)
    return server to
        server.engine
            .resolvedConnectors()
            .first()
            .port
}

/** A TLS connector built from [block] and resolved over an engine without TLS settings, as the engine would at its start. */
internal fun testConnector(block: KuicksilverTlsConnector.Builder.() -> Unit): KuicksilverTlsConnector =
    KuicksilverTlsConnector
        .Builder()
        .apply(block)
        .build()
        .resolved(ResolvedServerTls.None)

/** Sends [request] over TCP (TLS when [tls] is set) and returns everything the server sent until it closed. */
internal suspend fun rawHttp(
    port: Int,
    request: String,
    tls: TlsConfig? = ServerFixtures.clientTls(),
    host: String = "127.0.0.1",
): String {
    val selector = SelectorManager(Dispatchers.IO)
    try {
        // Kuicksilver's own connect, not ktor-network's: on mingwX64 ktor-network's connect and write lose socket errors
        // (POSIX error 0), so a server refusing a request could look like a hang; this way the test exercises our sockets only
        val tcp =
            io.kuicksilver.ktor.network
                .connectTcp(
                    selector,
                    io.ktor.network.sockets
                        .InetSocketAddress(host, port),
                )
        val socket: Socket = if (tls != null) tcp.tls(tls) else tcp
        try {
            val w = socket.openWriteChannel(autoFlush = true)
            val r = (socket as? io.kuicksilver.ktor.network.TlsSocket)?.openReadChannel() ?: socket.openReadChannel()
            w.writeStringUtf8(request)
            w.flush()
            val out = StringBuilder()
            val b = ByteArray(8192)
            while (true) {
                val n = r.readOrFail(b)
                if (n < 0) break
                out.append(b.decodeToString(0, n))
            }
            return out.toString()
        } finally {
            socket.close()
        }
    } finally {
        selector.close()
    }
}

/**
 * One read into [b]; -1 once [this] ended cleanly. A channel that failed throws its failure: ktor's `readAvailable` answers -1
 * for a failed channel as for an ended one when the failure was recorded before the read started (a read suspended at that
 * moment gets it thrown), so a TLS session the server ended with an alert while the request was still being written read as
 * an empty response.
 */
internal suspend fun ByteReadChannel.readOrFail(b: ByteArray): Int {
    val n = readAvailable(b, 0, b.size)
    if (n < 0) closedCause?.let { throw it }
    return n
}

/**
 * [rawHttp] for a client on a slow link: it reads at [bytesPerSecond] on average, so the server's buffers fill and a
 * response takes a while to arrive. The pace is kept on the total read, not by a fixed pause per read: a read returns at
 * most one 8 KiB segment, and a sleep is rounded up to the host's timer tick (15.6 ms on Windows), so a pause per read
 * made the same test read about four times slower on Windows than on macOS (0.2.1 gate). Behind the pace, it reads
 * without pausing.
 */
internal suspend fun slowHttp(
    port: Int,
    request: String,
    tls: TlsConfig? = ServerFixtures.clientTls(),
    bytesPerSecond: Long = 1024L * 1024,
): String {
    val selector = SelectorManager(Dispatchers.IO)
    try {
        // Kuicksilver's own connect, as in rawHttp: a write to a connection the server reset fails instead of raising SIGPIPE
        // (ktor-network's native socket lets it, which ends a Kotlin/Native test process), and ktor-network's mingwX64
        // connect lost socket errors (POSIX error 0); a small receive buffer keeps the kernel from taking the response early
        val tcp =
            io.kuicksilver.ktor.network
                .connectTcp(selector, InetSocketAddress("127.0.0.1", port), receiveBufferSize = 64 * 1024)
        val socket: Socket = if (tls != null) tcp.tls(tls) else tcp
        try {
            val w = socket.openWriteChannel(autoFlush = true)
            val r = (socket as? io.kuicksilver.ktor.network.TlsSocket)?.openReadChannel() ?: socket.openReadChannel()
            w.writeStringUtf8(request)
            w.flush()
            val out = StringBuilder()
            val b = ByteArray(64 * 1024)
            val start = TimeSource.Monotonic.markNow()
            var total = 0L
            while (true) {
                val n = r.readOrFail(b)
                if (n < 0) break
                out.append(b.decodeToString(0, n))
                total += n
                val ahead = (total * 1000 / bytesPerSecond).milliseconds - start.elapsedNow()
                if (ahead > Duration.ZERO) delay(ahead)
            }
            return out.toString()
        } finally {
            socket.close()
        }
    } finally {
        selector.close()
    }
}

internal fun serverTest(block: suspend () -> Unit) = runBlocking { withTimeout(60.seconds) { block() } }

private var quicServerProbe: Boolean? = null

/**
 * Whether a QUIC server can run here: the JVM and Android always, Kotlin/Native where the accelerated UDP transport exists
 * (ADR-0006). Learned once by binding a server endpoint the way the engine does. Where one must run ([quicServerExpected]:
 * every target today) a refused bind fails the test instead of answering false: a platform that lost its QUIC server
 * passed every HTTP/3 test without running it.
 */
internal suspend fun quicServerSupported(): Boolean =
    quicServerProbe ?: run {
        val config =
            QuicEndpointConfig
                .Builder()
                .apply {
                    server =
                        QuicServerConfig
                            .Builder(
                                tlsConfig(TlsRole.Server) {
                                    identity = ServerFixtures.identity()
                                    alpn = listOf(Http3Endpoint.H3)
                                },
                            ).build()
                }.build()
        try {
            QuicEndpoint.bind(InetSocketAddress("127.0.0.1", 0), config).closeAndJoin()
            true
        } catch (e: UnsupportedOperationException) {
            if (quicServerExpected) {
                throw AssertionError("a QUIC server must run on this platform, and its bind was refused: ${e.message}", e)
            }
            false
        }
    }.also { quicServerProbe = it }

/**
 * A [serverTest] that needs the HTTP/3 listener. Where no QUIC server can run, and none is expected to
 * ([quicServerExpected]), the test is skipped ([skipTest]: the JVM reports it skipped, Native prints so); where one is
 * expected and cannot run, it fails ([quicServerSupported]).
 */
internal fun h3ServerTest(block: suspend () -> Unit) =
    serverTest {
        if (quicServerSupported()) {
            block()
        } else {
            io.kuicksilver.ktor.server.contract
                .skipTest("no QUIC server on this platform")
        }
    }

/** The status each call of this application reports (`call.response.status()`) once its pipeline is done, in call order. */
internal fun Application.reportedStatuses(): kotlinx.coroutines.channels.Channel<io.ktor.http.HttpStatusCode?> {
    val out = kotlinx.coroutines.channels.Channel<io.ktor.http.HttpStatusCode?>(kotlinx.coroutines.channels.Channel.UNLIMITED)
    intercept(io.ktor.server.application.ApplicationCallPipeline.Monitoring) {
        try {
            proceed()
        } finally {
            out.trySend(context.response.status())
        }
    }
    return out
}
