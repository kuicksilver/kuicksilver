// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.readByte
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.KuicksilverLogger
import io.kuicksilver.quic.LogLevel
import io.kuicksilver.quic.MemoryDatagramIo
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.PathState
import io.kuicksilver.quic.PreferredAddress
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.awaitFinished
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.receiveAborted
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * A socket whose close throws, or an application's completion handler that does, is logged and changes nothing else: the
 * loop's timers, its other connections and sockets go on, and an endpoint that dies tells every connection and connect.
 */
@OptIn(ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class)
class FailingSocketCloseTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val serverAddr = InetSocketAddress("10.0.0.2", 2222)
    private val nobody = InetSocketAddress("10.0.0.99", 9)

    /** Closes, then throws, as an OS error on close; [closes] counts the calls. */
    private class ThrowingCloseIo(
        val inner: MemoryDatagramIo,
    ) : DatagramIo by inner {
        @kotlin.concurrent.Volatile
        var closes = 0

        override fun close() {
            closes++
            inner.close()
            throw kotlinx.io.IOException("close: EIO (test)")
        }
    }

    private class Lines : KuicksilverLogger {
        private val lines = Channel<Pair<LogLevel, String>>(Channel.UNLIMITED)

        fun taken(): List<Pair<LogLevel, String>> = generateSequence { lines.tryReceive().getOrNull() }.toList()

        override fun isEnabled(level: LogLevel) = level >= LogLevel.Warn

        override fun log(
            level: LogLevel,
            message: String,
            cause: Throwable?,
        ) {
            lines.trySend(level to "$message ($cause)")
        }
    }

    private class Endpoints(
        val net: MemoryNetwork,
        val server: QuicEndpoint,
        val client: EndpointLoop,
        val log: Lines,
        scope: CoroutineScope,
    ) : CoroutineScope by scope {
        suspend fun connect(): QuicConnection =
            withTimeout(20.seconds) {
                kotlinx.coroutines.coroutineScope {
                    val accepted = async { server.accept() }
                    client.connect(server.localAddress, clientConfig()).also { accepted.await() }
                }
            }

        fun clientConfig(handshake: Duration = 10.seconds) =
            QuicClientConfig
                .Builder(CoreFixtures.client())
                .apply { quic = quicConfig { handshakeTimeout = handshake } }
                .build()
    }

    private fun withPair(test: suspend Endpoints.() -> Unit) =
        runBlocking {
            withTimeout(60.seconds) {
                val net = MemoryNetwork()
                val log = Lines()
                val server =
                    QuicEndpoint.bind(
                        serverAddr,
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                this.server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                                runtime { crypto = NullCryptoProvider }
                                runtime { io = { net.open(it) } }
                            }.build(),
                    )
                val client =
                    QuicEndpoint.bind(
                        InetSocketAddress("10.0.0.1", 1111),
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                observability { logger = log }
                                runtime { crypto = NullCryptoProvider }
                                runtime { io = { net.open(it) } }
                            }.build(),
                    ) as EndpointLoop
                try {
                    Endpoints(net, server, client, log, this).test()
                } finally {
                    client.close()
                    server.close()
                }
            }
        }

    /** The loop's timers run: only they end a connect to an address nobody answers on. */
    private suspend fun Endpoints.assertTimersRun() {
        withTimeout(20.seconds) {
            assertFailsWith<QuicException.ConnectionLost.Timeout> { client.connect(nobody, clientConfig(300.milliseconds)) }
        }
    }

    private fun Endpoints.assertOnlyLogged() {
        assertEquals(0L, client.stats.uncaughtFailures, "nothing reached the last-resort handler")
        val lines = log.taken()
        assertEquals(1, lines.size, "one line for the one failed close: $lines")
        assertEquals(LogLevel.Warn, lines[0].first, "$lines")
        assertTrue("close: EIO" in lines[0].second, "$lines")
    }

    @Test fun aConnectionWhosePathSocketFailsToCloseLeavesTheTimersRunning() =
        withPair {
            val moved = connect()
            val other = connect()
            val io = ThrowingCloseIo(net.open(InetSocketAddress("10.0.0.3", 3333)))
            moved.migrate(io)
            moved.close()
            moved.closed.await()
            while (io.closes == 0) yield()
            assertTimersRun()
            assertTrue(!other.closed.isCompleted, "the other connection goes on")
            other.openBidi()
            assertEquals(1, io.closes, "closed once")
            assertOnlyLogged()
        }

    @Test fun aPathWhoseSocketFailsToCloseIsGone() =
        withPair {
            val c = connect() as ConnectionRuntime
            val io = ThrowingCloseIo(net.open(InetSocketAddress("10.0.0.3", 3333)))
            val p = c.addPath(io)
            p.close()
            while (io.closes == 0) yield()
            withContext(client.dispatcher) {} // the task that closed it is over
            assertEquals(PathState.Closed, p.state.value)
            assertEquals(1, c.pathCountForTest, "only the first path is left")
            assertTimersRun()
            assertOnlyLogged()
        }

    @Test fun aSocketTheConnectionCannotTakeKeepsTheReasonWhenItsCloseFails() =
        withPair {
            val c = connect()
            c.close()
            c.closed.await()
            val io = ThrowingCloseIo(net.open(InetSocketAddress("10.0.0.3", 3333)))
            assertFailsWith<QuicException.ConnectionLost> { c.addPath(io) }
            assertEquals(1, io.closes)
            assertOnlyLogged()
        }

    @Test fun anEndpointWhoseSocketFailsToCloseIsClosedWhole() =
        runBlocking {
            val net = MemoryNetwork()
            val log = Lines()
            val ep =
                QuicEndpoint.bind(
                    InetSocketAddress("10.0.0.1", 1111),
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            observability { logger = log }
                            runtime { crypto = NullCryptoProvider }
                            runtime { io = { ThrowingCloseIo(net.open(it)) } }
                        }.build(),
                ) as EndpointLoop
            withTimeout(20.seconds) { ep.closeAndJoin() }
            assertTrue(ep.writersEndedForTest)
            assertEquals(0L, ep.stats.uncaughtFailures)
            assertEquals(1, log.taken().size)
        }

    @Test fun aPreferredAddressSocketThatFailsToCloseDoesNotKeepTheOtherOpen() =
        runBlocking {
            val net = MemoryNetwork()
            val log = Lines()
            val v4 = InetSocketAddress("10.0.0.3", 4433)
            val v6 = InetSocketAddress("2001:db8::3", 4433)
            lateinit var first: ThrowingCloseIo
            lateinit var second: MemoryDatagramIo
            val ep =
                QuicEndpoint.bind(
                    serverAddr,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            server =
                                QuicServerConfig
                                    .Builder(CoreFixtures.server())
                                    .apply { preferredAddress = PreferredAddress(v4, v6) }
                                    .build()
                            observability { logger = log }
                            runtime { crypto = NullCryptoProvider }
                            runtime {
                                io = { at ->
                                    when (at) {
                                        v4 -> ThrowingCloseIo(net.open(at)).also { first = it }
                                        v6 -> net.open(at).also { second = it }
                                        else -> net.open(at)
                                    }
                                }
                            }
                        }.build(),
                ) as EndpointLoop
            try {
                withTimeout(20.seconds) { withContext(ep.dispatcher) { ep.dropPreferred() } }
                assertEquals(1, first.closes)
                assertTrue(second.closed, "the other preferred-address socket")
                assertEquals(1, log.taken().size)
            } finally {
                ep.close()
            }
        }

    /** What an application attached to `closed` throws there: the coroutines library hands it to whoever completes the Deferred. */
    @OptIn(InternalCoroutinesApi::class)
    private fun Deferred<*>.failingHandler() {
        invokeOnCompletion { throw IllegalStateException("end handler (test)") }
    }

    @Test fun aConnectionWhoseEndHandlerThrowsStillEndsWhole() =
        withPair {
            val c = connect()
            val other = connect()
            val io = ThrowingCloseIo(net.open(InetSocketAddress("10.0.0.3", 3333)))
            c.migrate(io)
            val s = c.openBidi()
            val waiting = async(start = CoroutineStart.UNDISPATCHED) { runCatching { c.acceptStream() } }
            c.closed.failingHandler()
            s.sentFinalSize!!.failingHandler()
            c.close()
            assertFailsWith<QuicException.ConnectionLost> { withTimeout(20.seconds) { s.receivedFinalSize!!.await() } }
            assertIs<QuicException.ConnectionLost>(withTimeout(20.seconds) { waiting.await() }.exceptionOrNull())
            withTimeout(20.seconds) { (s as StreamRuntime).done.await() }
            withTimeout(20.seconds) { while (io.closes == 0) yield() }
            assertTimersRun()
            assertTrue(!other.closed.isCompleted)
            assertOneHandlerLine(failures = 2, others = 1) // the path's socket
        }

    /** `closed` and the streams' Deferreds alike: every failing handler is counted, and the peer that ends them all makes one line. */
    private fun Endpoints.assertOneHandlerLine(
        failures: Long,
        others: Int = 0,
    ) {
        assertEquals(failures, client.stats.uncaughtFailures, "every failing handler is counted")
        val lines = log.taken()
        assertEquals(1 + others, lines.size, "$lines")
        val (level, line) = lines.single { "the application's own code failed" in it.second }
        assertEquals(LogLevel.Error, level)
        assertTrue("end handler (test)" in line, line)
    }

    /** Every stream's half that ends with a reset completes a public Deferred on the loop: the handler's throw is not the loop's. */
    @Test fun aFinalSizeHandlerThatThrowsLeavesItsConnectionUp() =
        withPair {
            val c = connect()
            val s = c.openBidi()
            s.sentFinalSize!!.failingHandler()
            s.reset(5)
            assertEquals(0L, withTimeout(20.seconds) { s.sentFinalSize!!.await() })
            c.assertStillServes()
            assertOneHandlerLine(failures = 1)
        }

    /** Two such handlers in one turn of the loop: one packet of the peer's ends both halves. */
    @Test fun twoFinalSizeHandlersThatThrowInOneTurnLeaveTheEndpointUp() =
        withPair {
            val accepted = async { server.accept() }
            val c = client.connect(server.localAddress, clientConfig())
            val peer = accepted.await() as ConnectionRuntime
            val other = connect()
            val streams = List(2) { peer.openBidi() as StreamRuntime }
            for (s in streams) {
                s.output.writeFully(byteArrayOf(1))
                s.output.flush()
            }
            val got = List(2) { c.acceptStream() }
            for (s in got) {
                s.input.readByte()
                s.receivedFinalSize!!.failingHandler()
                s.receiveAborted!!.failingHandler()
            }
            withContext(peer.loopDispatcherForTest) {
                for (s in streams) peer.core.resetStream(s.id, 5)
                streams[0].loop.flush(peer.core)
            }
            for (s in got) assertEquals(1L, withTimeout(20.seconds) { s.receivedFinalSize!!.await() })
            c.assertStillServes()
            other.assertStillServes()
            assertTrue(!client.closing, "the endpoint goes on")
            assertOneHandlerLine(failures = 4)
        }

    /** A connection whose events cannot be taken, not even for its own end, ends alone, and its application is told. */
    @Test fun aConnectionThatFailsTwiceInOneFlushEndsAlone() =
        withPair {
            val c = connect() as ConnectionRuntime
            val other = connect()
            val waiting = async(start = CoroutineStart.UNDISPATCHED) { runCatching { c.acceptStream() } }
            withContext(client.dispatcher) {
                client.beforeDrainForTest = { if (it === c) throw IllegalStateException("drain fails (test)") }
            }
            runCatching { c.openBidi() } // the flush it asks for fails
            assertIs<QuicException.ConnectionLost.Internal>(withTimeout(20.seconds) { c.closed.await() })
            assertIs<QuicException.ConnectionLost.Internal>(withTimeout(20.seconds) { waiting.await() }.exceptionOrNull())
            withTimeout(20.seconds) { while (withContext(client.dispatcher) { c.core in client.runtimes }) yield() }
            other.assertStillServes()
            assertTrue(!client.closing, "the endpoint goes on")
        }

    private suspend fun QuicConnection.assertStillServes() {
        val s = openUni()
        s.output.writeFully(byteArrayOf(7))
        s.output.flushAndClose()
        withTimeout(20.seconds) { s.awaitFinished() } // acknowledged by the peer, or the connection ended
        assertTrue(!closed.isCompleted, "the connection goes on")
    }

    @Test fun anEndpointThatDiesTellsEveryConnectionAndConnectWhateverThrows() =
        withPair {
            val connections = List(3) { connect() }
            val ios = List(3) { ThrowingCloseIo(net.open(InetSocketAddress("10.0.0.3", 3330 + it))) }
            for ((i, c) in connections.withIndex()) {
                c.migrate(ios[i])
                c.closed.failingHandler()
            }
            val pending = async(start = CoroutineStart.UNDISPATCHED) { runCatching { client.connect(nobody, clientConfig()) } }
            while (withContext(client.dispatcher) { client.runtimes.size } < 4) yield()
            withContext(client.dispatcher) { client.fatal("test", IllegalStateException("dead (test)")) }
            assertTrue(client.closing, "the endpoint closes")
            assertIs<QuicException.ConnectionLost.Internal>(withTimeout(20.seconds) { pending.await() }.exceptionOrNull())
            for (c in connections) assertIs<QuicException.ConnectionLost.Internal>(withTimeout(20.seconds) { c.closed.await() })
            withTimeout(20.seconds) { client.closeAndJoin() }
            assertTrue(ios.all { it.inner.closed }, "every path socket")
            assertFailsWith<QuicException.EndpointClosing> { client.connect(nobody, clientConfig()) }
            assertTrue(log.taken().any { it.first == LogLevel.Error && "dead (test)" in it.second })
        }
}
