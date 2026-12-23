// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.DatagramIo
import io.kuicksilver.quic.IpFamily
import io.kuicksilver.quic.MemoryDatagramIo
import io.kuicksilver.quic.MemoryNetwork
import io.kuicksilver.quic.PREFERRED_SOCKET
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.PathId
import io.kuicksilver.quic.PathMtuRefusedException
import io.kuicksilver.quic.PreferredAddress
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.runtime.ConnectionRuntime
import io.kuicksilver.quic.runtime.EndpointLoop
import io.kuicksilver.quic.runtime.dropPreferred
import io.kuicksilver.quic.runtime.flush
import io.kuicksilver.tls.KslQuicCrypto
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.concurrent.Volatile
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * RFC 9000 section 14: an endpoint that learns that a path cannot carry 1200 bytes "MUST immediately cease sending QUIC packets ... on the
 * affected path". The refusals of a preferred-address socket (section 9.6) are placed on the paths that send there, as those of the
 * endpoint's own socket are ([PathMtuRefusedTest]): the active path ends the connection with NO_VIABLE_PATH, another one is given up.
 */
@OptIn(ExperimentalKuicksilverApi::class)
class PreferredSocketRefusalTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val clientAddr = InetSocketAddress("10.0.0.1", 1111)
    private val serverAddr = InetSocketAddress("10.0.0.2", 2222)
    private val preferred = InetSocketAddress("10.0.0.3", 4433)

    /** A socket that refuses, while [refusing], every batch with a datagram to [to]; it counts them. */
    private class Refusing(
        private val inner: MemoryDatagramIo,
        private val to: InetSocketAddress,
    ) : DatagramIo by inner {
        @Volatile var refusing = false

        @Volatile var refused = 0

        @Volatile var ecnDisabled = 0

        private fun check(batch: PacketBatch) {
            if (!refusing) return
            for (i in 0 until batch.count) {
                if (batch.address(i) != to) continue
                refused++
                throw PathMtuRefusedException(1200, to)
            }
        }

        override suspend fun send(batch: PacketBatch): Int {
            check(batch)
            return inner.send(batch)
        }

        override fun trySend(batch: PacketBatch): Int {
            check(batch)
            return inner.trySend(batch)
        }

        override fun disableEcnMarking() {
            ecnDisabled++
        }
    }

    /** A server with a preferred address and a client of it, each socket wrapped by a [Refusing] of the datagrams of interest. */
    private inner class Pair(
        serverRefuses: Boolean = false,
        clientRefuses: Boolean = false,
    ) {
        val net = MemoryNetwork()
        val prefInner = net.open(preferred)
        val clientIo = Refusing(net.open(clientAddr), to = preferred).also { it.refusing = clientRefuses }
        val mainIo = Refusing(net.open(serverAddr), to = clientAddr)
        val prefIo = Refusing(prefInner, to = clientAddr).also { it.refusing = serverRefuses }
        lateinit var server: QuicEndpoint
        lateinit var client: QuicEndpoint
        lateinit var c: ConnectionRuntime
        lateinit var s: ConnectionRuntime

        suspend fun run(block: suspend Pair.() -> Unit) {
            server =
                QuicEndpoint.bind(
                    serverAddr,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            this.server =
                                QuicServerConfig
                                    .Builder(CoreFixtures.server())
                                    .apply { preferredAddress = PreferredAddress(preferred, null) }
                                    .build()
                            runtime { crypto = KslQuicCrypto }
                            runtime { io = { at -> if (at == preferred) prefIo else mainIo } }
                        }.build(),
                )
            client =
                QuicEndpoint.bind(
                    clientAddr,
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            runtime { crypto = KslQuicCrypto }
                            runtime { io = { clientIo } }
                        }.build(),
                )
            try {
                withTimeout(30.seconds) {
                    coroutineScope {
                        val accepted = async { server.accept() }
                        c = client.connect(serverAddr, QuicClientConfig.Builder(CoreFixtures.client()).build()) as ConnectionRuntime
                        s = accepted.await() as ConnectionRuntime
                    }
                    block()
                }
            } finally {
                client.close()
                server.close()
            }
        }

        /** The path given up was reported as failed ([io.kuicksilver.quic.PathEvent.Failed]), once, not only removed. */
        suspend fun assertReportedAsFailed(e: QuicEndpoint) {
            val loop = loopOf(e)
            assertEquals(1, withContext(loop.dispatcher) { loop.observer.pathValidationFailures })
        }

        suspend fun awaitMoved() {
            while (withContext(loopOf(server).dispatcher) { s.core.path.socket } != PREFERRED_SOCKET) yield()
        }

        /** One byte there and back. */
        suspend fun ping() =
            coroutineScope {
                val echo =
                    launch {
                        val st = s.acceptStream()
                        st.output.writeFully(st.input.readExactly(1), 0, 1)
                        st.output.flushAndClose()
                    }
                val st = c.openBidi()
                st.output.writeFully(byteArrayOf(5), 0, 1)
                st.output.flushAndClose()
                assertTrue(st.input.readExactly(1).contentEquals(byteArrayOf(5)))
                echo.join()
            }
    }

    private fun loopOf(e: QuicEndpoint) = e as EndpointLoop

    /** The client writes one byte: the server answers it, at the latest with an acknowledgement. */
    private suspend fun poke(p: Pair) {
        val st = p.c.openBidi()
        st.output.writeFully(byteArrayOf(1), 0, 1)
        st.output.flush()
    }

    @Test fun negative_aRefusalOnThePreferredSocketEndsTheConnectionThatMovedThere() =
        runBlocking<Unit> {
            Pair().run {
                awaitMoved()
                prefIo.refusing = true
                poke(this)
                val e = assertIs<QuicException.ConnectionLost.TransportClosed>(s.closed.await())
                assertEquals(TransportError.NO_VIABLE_PATH, e.code)
            }
        }

    /** The same for a socket without DF for the client's address family, whether it throws or skips the datagram. */
    @Test fun negative_noDontFragmentOnThePreferredSocketEndsTheConnectionThatMovedThere() =
        runBlocking<Unit> {
            for (destination in listOf(null, clientAddr)) {
                Pair().run {
                    awaitMoved()
                    val noDf = QuicException.DontFragmentUnavailable(IpFamily.V4, "test: no DF")
                    if (destination == null) {
                        prefInner.sendFailure = noDf
                        poke(this)
                    } else {
                        withContext(loopOf(server).dispatcher) { s.onDontFragmentUnavailable(noDf, prefIo, destination) }
                        loopOf(server).let { l -> withContext(l.dispatcher) { l.flush(s.core) } }
                    }
                    val e = assertIs<QuicException.ConnectionLost.TransportClosed>(s.closed.await())
                    assertEquals(TransportError.NO_VIABLE_PATH, e.code)
                    assertSame(noDf, e.cause)
                }
            }
        }

    /** The client is still being validated there: that path is given up at once, and the connection goes on where it was. */
    @Test fun negative_aRefusalWhileTheClientIsValidatedThereGivesThatPathUp() =
        runBlocking<Unit> {
            Pair(serverRefuses = true).run {
                while (prefIo.refused == 0) yield()
                val left =
                    withContext(loopOf(server).dispatcher) {
                        s.core.paths.all
                            .map { it.socket }
                    }
                assertEquals(listOf(PathId.Initial), left)
                assertFalse(s.closed.isCompleted)
                ping()
                assertReportedAsFailed(server)
            }
        }

    /** The client's side of it: its probe of the preferred address is refused, so it stays with the original one and probes no more. */
    @Test fun negative_aRefusedProbeOfThePreferredAddressIsGivenUp() =
        runBlocking<Unit> {
            Pair(clientRefuses = true).run {
                while (clientIo.refused == 0) yield()
                val left =
                    withContext(loopOf(client).dispatcher) {
                        c.core.paths.all
                            .map { it.remote }
                    }
                assertEquals(listOf(serverAddr), left)
                ping()
                assertEquals(1, clientIo.refused, "nothing more was sent there")
                assertReportedAsFailed(client)
                assertEquals(serverAddr, c.paths.single().remoteAddress)
                assertFalse(c.closed.isCompleted)
            }
        }

    /** A refusal on the endpoint's own socket is not the moved connection's: no path of it sends there. */
    @Test fun aRefusalOnTheMainSocketIsNotTheMovedConnections() =
        runBlocking<Unit> {
            Pair().run {
                awaitMoved()
                withContext(loopOf(server).dispatcher) { s.onPathMtuRefused(1200, mainIo, clientAddr) }
                ping()
                assertFalse(s.closed.isCompleted)
            }
        }

    /**
     * The loss of the preferred-address socket closes the connection that moved there with the loop's time: its closing period
     * (RFC 9000 section 10.2) runs from the loss, however long the connection was quiet.
     */
    @Test fun theClosingPeriodAfterTheLossOfThePreferredSocketRunsFromTheLoss() =
        runBlocking<Unit> {
            Pair().run {
                awaitMoved()
                val loop = loopOf(server)
                withContext(loop.dispatcher) {
                    val core = s.core
                    core.now = TimeMark(1) // its last call into the core lies far back
                    val at = loop.now()
                    loop.dropPreferred()
                    val end = assertNotNull(core.timers.closeDeadline)
                    val pto = assertNotNull(core.timers.closePto)
                    assertTrue(end >= at + pto * 3, "the period ends $end, the socket was lost at $at, PTO $pto")
                }
            }
        }

    /** The other address of a handshake-time rebind, being validated beside the active path, is dropped as such. */
    @Test fun negative_aRefusalTowardsTheHandshakeTimeCandidateDropsIt() =
        runBlocking<Unit> {
            Pair().run {
                awaitMoved()
                val other = InetSocketAddress("10.0.0.9", 999)
                withContext(loopOf(server).dispatcher) {
                    val core = s.core
                    val k = core.paths.add(PathId.Initial, other, core.config.congestionController(), 100.milliseconds)!!
                    k.handshakeCandidate = true
                    core.handshakeCandidate = k
                    s.onPathMtuRefused(1200, mainIo, other)
                    assertNull(core.handshakeCandidate)
                    assertFalse(k in core.paths.all)
                }
                ping()
            }
        }

    /** A failed ECN validation there turns the marking off on that socket, not on the one all the other connections use. */
    @Test fun aFailedEcnValidationThereConcernsThatSocketOnly() =
        runBlocking<Unit> {
            Pair().run {
                awaitMoved()
                withContext(loopOf(server).dispatcher) { s.core.onEcnFailed!!(s.core.path.id) }
                assertEquals(1, prefIo.ecnDisabled)
                assertEquals(0, mainIo.ecnDisabled)
            }
        }
}
