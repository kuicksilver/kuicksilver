// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class)

package io.kuicksilver.quic.core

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
import io.kuicksilver.quic.LeakTrackingCrypto
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.PathId
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.TestCerts
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.endpoint.EndpointPair
import io.kuicksilver.quic.endpoint.ZeroRttReplayRegister
import io.kuicksilver.quic.nativeConnectionObjects
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.EarlyDataState
import io.kuicksilver.tls.KslQuicCrypto
import io.kuicksilver.tls.TrustConfig
import io.kuicksilver.tls.VerifyResult
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * [ConnectionCore.release], [io.kuicksilver.quic.EndpointCore.remove] and [io.kuicksilver.quic.EndpointCore.close] free every native
 * object of a connection whatever state it is in. Each case is judged before the fixtures' own cleanup: per object
 * ([LeakTrackingCrypto]) and by ksl's live-object counters.
 */
class ReleaseTest {
    @BeforeTest fun load() {
        KslLoader.ensureLoaded()
        lone(LeakTrackingCrypto(KslQuicCrypto)).release() // what a process makes once and keeps is made before counting
    }

    private fun lone(crypto: LeakTrackingCrypto): ConnectionCore =
        ConnectionCore.client(
            QuicConfig.Default,
            CoreFixtures.client(),
            crypto,
            CoreFixtures.serverAddr,
            Random(1),
            TimeMark(1_000_000_000),
        )

    /** Runs [scenario], releases both ends twice and checks that nothing is left. */
    private fun releasedAfter(
        pair: (LeakTrackingCrypto) -> CorePair = { CorePair(crypto = it) },
        scenario: (CorePair) -> Unit,
    ) {
        val before = nativeConnectionObjects()
        val crypto = LeakTrackingCrypto(KslQuicCrypto)
        val p = pair(crypto)
        p.use {
            scenario(p)
            assertTrue(crypto.live.isNotEmpty(), "the scenario leaves something to free")
            repeat(2) {
                p.client.release()
                p.server?.release()
                assertEquals(emptyList(), crypto.live)
                assertEquals(ConnectionState.Closed, p.client.state)
            }
        }
        assertEquals(before, nativeConnectionObjects())
    }

    @Test fun aClientThatSentNothing() = releasedAfter { }

    @Test fun aHandshakeCancelledBeforeAnAnswer() =
        releasedAfter { p ->
            p.poll(
                p.client,
                p.toServer,
                CoreFixtures.clientAddr,
                toServer = true,
            )
        }

    @Test fun aHandshakeCancelledWhileItsCertificateIsJudged() =
        releasedAfter({
            CorePair(clientTls = CoreFixtures.client(trust = CoreFixtures.accept), crypto = it)
        }) { p ->
            p.autoVerify = false
            assertTrue(p.runUntil { p.clientEvents.any { it is ConnectionEvent.VerifyRequested } })
            assertEquals(ConnectionState.Handshaking, p.client.state)
        }

    @Test fun negative_aFailedHandshake() =
        releasedAfter({
            CorePair(clientTls = CoreFixtures.client(trust = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.otherCa)))), crypto = it)
        }) { p ->
            assertTrue(p.runUntil(limit = 3.seconds) { p.closedReason(p.clientEvents) != null })
        }

    @Test fun establishedConnections() = releasedAfter { p -> assertTrue(p.handshake()) }

    @Test fun aClosingConnection() =
        releasedAfter { p ->
            assertTrue(p.handshake())
            p.client.close(0, "bye", p.now)
            assertEquals(ConnectionState.Closing, p.client.state)
        }

    /** Nobody took the events: the tickets in them are native memory too. */
    @Test fun ticketsNobodyTookGoWithTheConnection() {
        val before = nativeConnectionObjects()
        val crypto = LeakTrackingCrypto(KslQuicCrypto)
        val early = ServerEarlyData.of(QuicConfig.Default, CoreFixtures.server().alpn, null, ZeroRttReplayRegister(Random(5)))
        CorePair(crypto = crypto, clientEarly = EarlyDataState.Allowed, serverEarly = early).use { p ->
            // nothing reaches a client that completed its handshake until its application reads events no more
            p.filterToClient = { _, _ -> p.clientEvents.none { it is ConnectionEvent.HandshakeCompleted } }
            assertTrue(p.handshake())
            p.toClient.clear()
            p.filterToClient = { _, _ -> true }
            assertTrue(untilTicketWaits(p), "a ticket waits in the queue")
            val tickets =
                p.client.events
                    .filterIsInstance<ConnectionEvent.SessionTicket>()
                    .map { it.ticket }
            p.client.release()
            assertTrue(tickets.all { it.closed })
            assertNull(generateSequence { p.client.nextEvent() }.firstOrNull { it is ConnectionEvent.SessionTicket })
        }
        assertEquals(before, nativeConnectionObjects())
    }

    private fun untilTicketWaits(p: CorePair): Boolean {
        repeat(200) {
            p.now += 1.seconds / 100
            val s = assertNotNull(p.server)
            if (s.nextTimeoutOrNever() <= p.now) s.onTimeout(p.now)
            p.poll(s, p.toClient, CoreFixtures.serverAddr, toServer = false)
            while (true) {
                val d = p.toClient.removeFirstOrNull() ?: break
                feed(p.client, d.bytes, p.now)
            }
            if (p.client.events.any { it is ConnectionEvent.SessionTicket }) return true
            p.poll(p.client, p.toServer, CoreFixtures.clientAddr, toServer = true)
            while (true) {
                val d = p.toServer.removeFirstOrNull() ?: break
                feed(s, d.bytes, p.now)
            }
        }
        return false
    }

    private fun feed(
        c: ConnectionCore,
        bytes: ByteArray,
        now: TimeMark,
    ) {
        val b = PacketBuffer.of(bytes)
        try {
            c.handleDatagram(
                b,
                bytes.size,
                if (c.role ==
                    io.kuicksilver.tls.TlsRole.Client
                ) {
                    CoreFixtures.serverAddr
                } else {
                    CoreFixtures.clientAddr
                },
                Ecn.NotEct,
                now,
            )
        } finally {
            b.close()
        }
    }

    /** Every entry point after the release: an answer or an exception the KDoc names, never a use of freed memory. */
    @Test fun negative_aReleasedConnectionTakesEveryCall() {
        CorePair(crypto = KslQuicCrypto).use { p ->
            assertTrue(p.handshake())
            val c = p.client
            val id = c.openStream(bidi = true, StreamPriority.Default)
            c.writeStream(id, ByteArray(5000), 0, 5000, fin = false)
            p.poll(p.server!!, p.toClient, CoreFixtures.serverAddr, toServer = false)
            c.release()
            val now = p.now + 1.seconds
            for (d in p.toClient) feed(c, d.bytes, now)
            feed(c, ByteArray(1200) { 0x40 }, now)
            assertEquals(null, c.nextTimeout())
            c.onTimeout(now)
            PacketBatch(4).use { assertEquals(0, c.poll(it, now)) }
            c.resumeVerify(VerifyResult.Accepted(emptyList()), now)
            assertEquals(false, c.initiateKeyUpdate(now))
            assertEquals(-1, c.openStream(bidi = true, StreamPriority.Default))
            c.resetStream(id, 1)
            c.stopSending(id, 1)
            c.setPriority(id, StreamPriority.Default)
            c.close(0, "again", now)
            assertFailsWith<IllegalStateException> { c.writeStream(id, ByteArray(1), 0, 1, fin = true) }
            assertFailsWith<IllegalStateException> { c.readStream(id, ByteArray(1), 0, 1) }
            assertFailsWith<IllegalStateException> { c.probePath(PathId.Initial, now) }
            assertFailsWith<IllegalStateException> { c.exportKeyingMaterial("EXPORTER-x", ByteArray(0), 16) }
            assertTrue(c.peerCertificates.isNotEmpty())
            c.stats
            assertFailsWith<IllegalStateException> { c.closePath(PathId.Initial) }
            assertFailsWith<IllegalStateException> { c.addPath(CoreFixtures.serverAddr, now) }
            assertEquals(ConnectionState.Closed, c.state)
            assertEquals(null, c.nextTimeout())
            generateSequence { c.nextEvent() }.forEach { assertTrue(it !is ConnectionEvent.Closed, "a release raises no Closed") }
        }
    }

    @Test fun aLiveConnectionTakenOutOfItsEndpointIsReleased() {
        val before = nativeConnectionObjects()
        val crypto = LeakTrackingCrypto(KslQuicCrypto)
        EndpointPair(crypto = crypto).use { p ->
            val c = p.connect()
            assertTrue(p.confirmed(c))
            val keys = crypto.live.filter { "session" !in it && "Client" !in it && "Server" !in it }
            p.server.remove(p.server.connections().single())
            p.client.remove(c)
            assertEquals(keys, crypto.live, "only the endpoints' own keys stay")
            assertEquals(0, p.server.connectionCount)
        }
        assertEquals(before, nativeConnectionObjects())
    }

    @Test fun closingAnEndpointFreesItsEstablishedConnections() {
        val before = nativeConnectionObjects()
        val crypto = LeakTrackingCrypto(KslQuicCrypto)
        EndpointPair(crypto = crypto).use { p ->
            assertTrue(p.confirmed(p.connect()))
            p.connect() // and one whose handshake never began
            p.server.close()
            p.client.close()
            assertEquals(emptyList(), crypto.live)
        }
        assertEquals(before, nativeConnectionObjects())
    }
}
