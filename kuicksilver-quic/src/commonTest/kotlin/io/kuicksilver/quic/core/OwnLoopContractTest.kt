// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class)

package io.kuicksilver.quic.core

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.EndpointCore
import io.kuicksilver.quic.IoCapabilities
import io.kuicksilver.quic.LeakTrackingCrypto
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.PathId
import io.kuicksilver.quic.PathState
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.endpoint.EndpointPair
import io.kuicksilver.quic.endpoint.QuicLbFixtures
import io.kuicksilver.quic.runtime.KslRandomSource
import io.kuicksilver.quic.server
import io.kuicksilver.tls.EarlyDataState
import io.kuicksilver.tls.KslQuicCrypto
import kotlinx.coroutines.runBlocking
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** What a caller that drives [ConnectionCore] and [EndpointCore] from a loop of its own may rely on (docs/guide/quic.md, "The sans-IO core directly"). */
class OwnLoopContractTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val t0 = TimeMark(1_000_000_000)

    private fun clientEndpoint(crypto: LeakTrackingCrypto = LeakTrackingCrypto(NullCryptoProvider)) =
        EndpointCore(QuicEndpointConfig.Builder().apply { runtime { this.crypto = crypto } }.build(), Random(5))

    private fun clientConfig(early: EarlyDataState = EarlyDataState.Disabled) =
        QuicClientConfig.Builder(CoreFixtures.client()).apply { earlyData = early }.build()

    private fun runToClosed(c: ConnectionCore) {
        while (c.state != ConnectionState.Closed) c.onTimeout(c.nextTimeoutOrNever())
    }

    @Test fun negative_requiredEarlyDataNeedsATicketConnectCannotTake() {
        val ep = clientEndpoint()
        try {
            assertFailsWith<IllegalArgumentException> { ep.connect(clientConfig(EarlyDataState.Required), CoreFixtures.serverAddr, t0) }
            assertEquals(0, ep.connectionCount)
            ep.connect(clientConfig(EarlyDataState.Allowed), CoreFixtures.serverAddr, t0)
            assertEquals(1, ep.connectionCount)
        } finally {
            ep.close()
        }
    }

    @Test fun aStatelessAnswerKeepsNoMarkOrPathOfAnEarlierDatagram() {
        val ep = serverEndpoint()
        val batch = PacketBatch(4)
        val client =
            ConnectionCore.client(
                QuicConfig.Default,
                CoreFixtures.client(),
                NullCryptoProvider,
                CoreFixtures.serverAddr,
                Random(2),
                t0,
            )
        try {
            client.setPathCapabilities(
                PathId.Initial,
                IoCapabilities(ecnSend = true, ecnReceive = true, gsoMaxSegments = 1, gro = false, df = true, batch = 16),
            )
            client.poll(batch, t0)
            assertEquals(Ecn.Ect0, batch.ecn(0))
            batch.setPath(0, PathId(3)) // as the poll of a connection with another socket leaves it
            unknownVersion(ep)
            batch.clear()
            assertEquals(1, ep.pollStateless(batch))
            assertEquals(Ecn.NotEct, batch.ecn(0))
            assertEquals(PathId.Initial, batch.path(0))
        } finally {
            client.release()
            batch.close()
            ep.close()
        }
    }

    @Test fun aVerdictThatComesAfterTheEndIsIgnored() {
        for (end in listOf(ConnectionState.Closing, ConnectionState.Draining, ConnectionState.Closed)) {
            CorePair(clientTls = CoreFixtures.client(trust = CoreFixtures.accept), crypto = KslQuicCrypto).use { p ->
                p.autoVerify = false
                assertTrue(p.runUntil { p.clientEvents.any { it is ConnectionEvent.VerifyRequested } })
                val asked = p.clientEvents.filterIsInstance<ConnectionEvent.VerifyRequested>().single()
                when (end) {
                    ConnectionState.Closing -> {
                        p.client.close(7, "bye", p.now)
                    }

                    ConnectionState.Draining -> {
                        p.server!!.close(1, "x", p.now)
                        assertTrue(p.runUntil { p.client.cryptoReleasedForTest })
                    }

                    else -> {
                        while (p.client.state != ConnectionState.Closed) {
                            p.now = p.client.nextTimeoutOrNever()
                            p.client.onTimeout(p.now)
                        }
                    }
                }
                assertEquals(end, p.client.state)
                p.client.resumeVerify(runBlocking { asked.session.verifyPeer(asked.chain) }, p.now)
                assertEquals(end, p.client.state)
            }
        }
    }

    private fun serverEndpoint(crypto: LeakTrackingCrypto = LeakTrackingCrypto(NullCryptoProvider)) =
        EndpointCore(
            QuicEndpointConfig
                .Builder()
                .apply {
                    server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                    runtime { this.crypto = crypto }
                }.build(),
            Random(4),
        )

    /** A datagram of an unknown version: a server answers it with Version Negotiation. */
    private fun unknownVersion(ep: EndpointCore) {
        val d = ByteArray(1200)
        d[0] = 0xC0.toByte()
        for (i in 1..4) d[i] = (0x1a + 0x10 * (i - 1)).toByte()
        d[5] = 8
        d[14] = 8
        val b = PacketBuffer.of(d)
        try {
            assertNull(ep.handleDatagram(b, d.size, InetSocketAddress("192.0.2.1", 5000), Ecn.NotEct, t0))
        } finally {
            b.close()
        }
    }

    @Test fun negative_aClosedEndpointTakesNothing() {
        val crypto = LeakTrackingCrypto(NullCryptoProvider)
        val ep = serverEndpoint(crypto)
        val out = PacketBatch(16)
        val client =
            ConnectionCore.client(
                QuicConfig.Default,
                CoreFixtures.client(),
                NullCryptoProvider,
                CoreFixtures.serverAddr,
                Random(2),
                t0,
            )
        try {
            client.poll(out, t0)
            unknownVersion(ep)
            ep.close()
            assertEquals(false, ep.hasStateless)
            assertNull(ep.handleDatagram(out.buffer(0), out.length(0), CoreFixtures.clientAddr, Ecn.NotEct, t0))
            unknownVersion(ep) // its answer would be written into a freed buffer
            assertEquals(0, ep.pendingInitials)
            ep.processPending(t0)
            assertEquals(0, ep.connectionCount)
            assertEquals(0, ep.pollStateless(out))
            assertFailsWith<IllegalStateException> { ep.connect(clientConfig(), CoreFixtures.serverAddr, t0) }
            assertEquals(emptyList(), crypto.live)
            ep.close()
        } finally {
            client.release()
            out.close()
        }
    }

    @Test fun negative_aClosedEndpointTakesNoLoadBalancerConfiguration() {
        val ep = EndpointCore(QuicLbFixtures.endpointConfig(QuicLbFixtures.config()), Random(6))
        ep.updateLoadBalancer(null)
        ep.close()
        val e = assertFailsWith<IllegalStateException> { ep.updateLoadBalancer(QuicLbFixtures.config()) }
        assertContains(e.message.orEmpty(), "closed")
    }

    /** Connection IDs, PATH_CHALLENGE data and skipped packet numbers come from it (RFC 9000 sections 5.1, 21.4). */
    @Test fun withoutARandomSourceTheLibrarysCsprngIsUsed() {
        val now = t0
        val c = ConnectionCore.client(QuicConfig.Default, CoreFixtures.client(), NullCryptoProvider, CoreFixtures.serverAddr, now = now)
        val ep = EndpointCore(QuicLbFixtures.endpointConfig(null))
        val out = PacketBatch(1)
        try {
            assertIs<KslRandomSource>(c.random)
            assertIs<KslRandomSource>(ep.random)
            c.poll(out, now)
            @OptIn(DelicateKuicksilverApi::class)
            val s =
                ConnectionCore.server(
                    QuicConfig.Default,
                    CoreFixtures.server(),
                    NullCryptoProvider,
                    CoreFixtures.clientAddr,
                    now = now,
                    data = out.buffer(0),
                    length = out.length(0),
                )
            assertIs<KslRandomSource>(s?.random)
            s?.release()
        } finally {
            out.close()
            ep.close()
            c.release()
        }
    }

    @Test fun connectionsCanBeRemovedWhileTheirListIsWalked() {
        val ep = clientEndpoint()
        try {
            val cores = List(3) { ep.connect(clientConfig(), CoreFixtures.serverAddr, t0) }
            for (c in cores) {
                c.close(0, "", t0)
                runToClosed(c)
            }
            for (c in ep.dirtyConnections) ep.remove(c)
            assertEquals(0, ep.connectionCount)
            assertEquals(emptyList(), ep.dirtyConnections)
            repeat(3) { ep.connect(clientConfig(), CoreFixtures.serverAddr, t0) }
            for (c in ep.connections()) {
                c.close(0, "", t0)
                runToClosed(c)
                ep.remove(c)
            }
            assertEquals(0, ep.connectionCount)
        } finally {
            ep.close()
        }
    }

    @Test fun aConnectionMarkedDuringARoundIsInTheNext() {
        val ep = clientEndpoint()
        try {
            val (a, b) = List(2) { ep.connect(clientConfig(), CoreFixtures.serverAddr, t0) }
            val round = ep.dirtyConnections
            ep.clearDirty()
            assertEquals(listOf(a, b), round)
            ep.markDirty(a) // what serving b may do: a relay writes on another connection
            assertEquals(listOf(a), ep.dirtyConnections)
        } finally {
            ep.close()
        }
    }

    /** The peer's CONNECTION_CLOSE arrived with the events of a stream still queued before it: the calls a handler makes for them must not fail. */
    @Test fun streamCallsOnAnEndedConnectionTellSo() {
        CorePair().use { p ->
            assertTrue(p.handshake())
            val c = p.client
            val s = p.server!!
            val open = c.openStream(bidi = true)
            assertEquals(5, c.writeStream(open, ByteArray(5), 0, 5, fin = false))
            assertTrue(p.runUntil { p.serverEvents.any { it is ConnectionEvent.StreamReadable } })
            assertEquals(3, s.writeStream(open, ByteArray(3), 0, 3, fin = false))
            p.poll(s, p.toClient, CoreFixtures.serverAddr, toServer = false)
            s.close(9, "gone", p.now)
            p.poll(s, p.toClient, CoreFixtures.serverAddr, toServer = false)
            p.deliver(c, p.toClient)
            assertEquals(ConnectionState.Draining, c.state)

            // before the caller took Closed: nothing is taken and nothing throws, whatever event it handles; what arrived is readable
            val into = ByteArray(10)
            assertEquals(-1, c.openStream(bidi = true))
            assertEquals(0, c.writeStream(open, ByteArray(5), 0, 5, fin = false))
            assertEquals(3, c.readStream(open, into, 0, 10))
            assertEquals(0, c.readStream(open, into, 0, 10), "a stream cut off is not reported as ended")
            assertTrue(generateSequence { c.nextEvent() }.any { it is ConnectionEvent.Closed })

            // after it the caller knows, and a call that can do nothing says so
            assertEquals(-1, c.openStream(bidi = true))
            assertContains(
                assertFailsWith<IllegalStateException> { c.writeStream(open, ByteArray(5), 0, 5, fin = false) }.message.orEmpty(),
                "ended",
            )
            assertContains(assertFailsWith<IllegalStateException> { c.readStream(open, into, 0, 10) }.message.orEmpty(), "ended")
            assertContains(assertFailsWith<IllegalStateException> { c.addPath(CoreFixtures.serverAddr, p.now) }.message.orEmpty(), "ended")
            assertFailsWith<IllegalStateException> { c.probePath(PathId.Initial, p.now) }
            assertEquals(PathState.Validated, c.pathState(PathId.Initial))
            // the calls that give something up stay harmless
            c.resetStream(open, 1)
            c.stopSending(open, 1)
            c.close(1, "again", p.now)
        }
    }

    @Test fun whatArrivedBeforeTheEndIsReadableAfterIt() {
        CorePair().use { p ->
            assertTrue(p.handshake())
            val s = p.server!!
            val id = s.openStream(bidi = false)
            s.writeStream(id, ByteArray(4) { 7 }, 0, 4, fin = true)
            p.poll(s, p.toClient, CoreFixtures.serverAddr, toServer = false)
            s.close(0, "", p.now)
            p.poll(s, p.toClient, CoreFixtures.serverAddr, toServer = false)
            p.deliver(p.client, p.toClient)
            assertTrue(generateSequence { p.client.nextEvent() }.any { it is ConnectionEvent.Closed })
            val into = ByteArray(10)
            assertEquals(4, p.client.readStream(id, into, 0, 10))
            assertEquals(-1, p.client.readStream(id, into, 0, 10), "the FIN arrived")
        }
    }

    @Test fun negative_slotsBelow1200BytesAreRefused() {
        val c = ConnectionCore.client(QuicConfig.Default, CoreFixtures.client(), NullCryptoProvider, CoreFixtures.serverAddr, Random(2), t0)
        val ep = serverEndpoint()
        val small = PacketBatch(4, segmentSize = 1199)
        val enough = PacketBatch(4, segmentSize = 1200)
        try {
            assertContains(assertFailsWith<IllegalArgumentException> { c.poll(small, t0) }.message.orEmpty(), "1200")
            assertFailsWith<IllegalArgumentException> { ep.pollStateless(small) }
            assertTrue(c.poll(enough, t0) >= 1)
            assertEquals(1200, enough.length(0))
        } finally {
            small.close()
            enough.close()
            ep.close()
            c.release()
        }
    }
}
