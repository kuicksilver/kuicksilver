// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.endpoint

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.native.toByteArray
import io.kuicksilver.quic.AdmissionDecision
import io.kuicksilver.quic.ConnectionAdmission
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionListener
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.EndpointCore
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.RefusalReason
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.core.AddressClass
import io.kuicksilver.quic.wire.PacketHeaderCodec
import io.kuicksilver.quic.wire.PacketHeaderView
import io.kuicksilver.quic.wire.PacketType
import io.kuicksilver.tls.KslQuicCrypto
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The refusals of the admission path reach [ConnectionListener.onRefused] (api-B7): one reason per decision, the client's
 * address, bounded per second because peers trigger them, and nothing the client is sent changes with a listener (RFC 9000
 * sections 5.2.2, 6, 8.1 and 17.2.5).
 */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class RefusalReportTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val now = TimeMark(1_000_000_000L)
    private val a1 = InetSocketAddress("10.0.0.1", 1111)
    private val a2 = InetSocketAddress("10.0.0.2", 2222)

    /** A listener that only collects (the core keeps refusals only when there is one). */
    private class Collect : ConnectionListener

    private fun server(
        listener: ConnectionListener? = Collect(),
        configure: QuicEndpointConfig.Builder.() -> Unit = {},
    ): EndpointCore =
        EndpointCore(
            QuicEndpointConfig
                .Builder()
                .apply {
                    server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                    runtime { crypto = NullCryptoProvider }
                    observability { connectionListener = listener }
                    configure()
                }.build(),
            Random(5),
        )

    private val clients =
        EndpointCore(QuicEndpointConfig.Builder().apply { runtime { crypto = NullCryptoProvider } }.build(), Random(6))

    private fun initial(): ByteArray {
        val c: ConnectionCore = clients.connect(QuicClientConfig.Builder(CoreFixtures.client()).build(), a2, now)
        val b = PacketBatch(4)
        try {
            check(c.poll(b, now) >= 1)
            return b.buffer(0).toByteArray(b.length(0))
        } finally {
            b.close()
        }
    }

    private fun feed(
        ep: EndpointCore,
        bytes: ByteArray,
        from: InetSocketAddress,
        at: TimeMark = now,
    ) {
        val b = PacketBuffer.of(bytes)
        try {
            ep.handleDatagram(b, bytes.size, from, Ecn.NotEct, at)
        } finally {
            b.close()
        }
        ep.processPending(at)
    }

    private fun drained(ep: EndpointCore): List<Pair<InetSocketAddress, RefusalReason>> {
        val out = ArrayList<Pair<InetSocketAddress, RefusalReason>>()
        ep.refusals?.drain { r, why -> out += r to why }
        return out
    }

    private fun stateless(ep: EndpointCore): List<ByteArray> {
        val b = PacketBatch(4)
        try {
            return List(ep.pollStateless(b)) { b.buffer(it).toByteArray(b.length(it)) }
        } finally {
            b.close()
        }
    }

    /**
     * A Version Negotiation packet asks the client to come back with another version (RFC 9000 section 6): no refusal, only
     * counted. Scanners and GREASE versions send such Initials all day, and they must not spend the budget of real refusals.
     */
    @Test fun negative_anUnknownVersionIsNotReported() {
        val srv = server()
        val d = initial()
        for (i in 1..4) d[i] = 0x0a
        feed(srv, d, a1)
        assertEquals(1, stateless(srv).size, "answered with Version Negotiation")
        assertEquals(1L, srv.stats.versionNegotiations)
        assertTrue(drained(srv).isEmpty())
    }

    @Test fun negative_theHardLimitsAreReportedWithTheirOwnReason() {
        val full = server { maxConnections = 1 }
        full.slots.acquireUnchecked()
        feed(full, initial(), a2)
        assertEquals(listOf(a2 to RefusalReason.ConnectionLimit), drained(full))

        val perIp = server { maxConnectionsPerIp = 1 }
        perIp.slots.acquire(AddressClass.ipKey(a1), Int.MAX_VALUE, null)
        val sameIp = InetSocketAddress("10.0.0.1", 1112)
        feed(perIp, initial(), sameIp)
        assertEquals(listOf(sameIp to RefusalReason.PerIpLimit), drained(perIp))

        val queue = server { acceptQueue = 1 }
        feed(queue, initial(), a1)
        feed(queue, initial(), a2)
        assertEquals(listOf(a2 to RefusalReason.AcceptQueueFull), drained(queue))
    }

    @Test fun negative_shutdownAndPolicyRefusalsAreReported() {
        val down = server()
        down.shuttingDown = true
        feed(down, initial(), a1)
        assertEquals(listOf(a1 to RefusalReason.ShuttingDown), drained(down))

        val dropped = server { admission = ConnectionAdmission { AdmissionDecision.Drop } }
        feed(dropped, initial(), a1)
        val closed = server { admission = ConnectionAdmission { AdmissionDecision.Close(TransportError.CONNECTION_REFUSED) } }
        feed(closed, initial(), a2)
        val failing = server { admission = ConnectionAdmission { error("a policy bug") } }
        feed(failing, initial(), a1)
        assertEquals(listOf(a1 to RefusalReason.AdmissionPolicy), drained(dropped))
        assertEquals(listOf(a2 to RefusalReason.AdmissionPolicy), drained(closed))
        assertEquals(listOf(a1 to RefusalReason.AdmissionPolicy), drained(failing), "an exception out of admit is a Drop")

        // a Retry asks the client to come back with the token (RFC 9000 section 8.1.2): no refusal, only counted
        val retried = server { admission = ConnectionAdmission.AlwaysRetry }
        feed(retried, initial(), a1)
        assertEquals(1L, retried.stats.retriesSent)
        assertTrue(drained(retried).isEmpty(), "a Retry is reported as a refusal")
    }

    /** Under `AlwaysRetry` a client that completes its handshake after the Retry was never refused. */
    @Test fun negative_aClientServedAfterARetryIsNotReported() {
        val seen = ArrayList<RefusalReason>()
        val listener =
            object : ConnectionListener {
                override fun onRefused(
                    remote: InetSocketAddress,
                    reason: RefusalReason,
                ) {
                    seen += reason
                }
            }
        val p =
            EndpointPair(crypto = KslQuicCrypto) {
                admission = ConnectionAdmission.AlwaysRetry
                observability { connectionListener = listener }
            }
        p.use { _ ->
            val c = p.connect()
            assertTrue(p.confirmed(c), "handshake: ${p.closed(c)}")
            assertTrue(p.server.stats.retriesSent >= 1)
            p.server.refusals?.drain { _, why -> seen += why }
            assertTrue(seen.isEmpty(), "$seen")
        }
    }

    /** An admitted client is no refusal, and the reports are drained once. */
    @Test fun negative_anAdmittedClientIsNotReported() {
        val srv = server()
        feed(srv, initial(), a1)
        assertEquals(1, srv.connectionCount)
        assertTrue(drained(srv).isEmpty())
    }

    /**
     * A flood is reported at most [ConnectionListener.MAX_REFUSALS_REPORTED_PER_SECOND] times a second of the loop's
     * clock, the rest counted in `connectionsRefusedUnreported`; the next second has a budget of its own. The counters see
     * every refusal.
     */
    @Test fun negative_aFloodOfRefusalsIsBoundedPerSecond() {
        val srv = server { maxConnections = 1 }
        srv.slots.acquireUnchecked() // the one connection
        val d = initial()
        val budget = ConnectionListener.MAX_REFUSALS_REPORTED_PER_SECOND
        repeat(budget * 3) { feed(srv, d, InetSocketAddress("10.0.1.${it % 250}", 1000 + it)) }
        assertEquals(budget, drained(srv).size)
        assertEquals(budget * 2L, srv.stats.connectionsRefusedUnreported)
        assertEquals(budget * 3L, srv.stats.connectionsRefusedLimits)
        val later = TimeMark(now.nanos + 999_999_999L)
        feed(srv, d, a1, later)
        assertTrue(drained(srv).isEmpty(), "still the same second")
        val next = TimeMark(now.nanos + 1_000_000_000L)
        repeat(2) { feed(srv, d, a2, next) }
        assertEquals(listOf(a2 to RefusalReason.ConnectionLimit, a2 to RefusalReason.ConnectionLimit), drained(srv))
    }

    /** Without a listener nothing is kept or counted. */
    @Test fun negative_noListenerKeepsNothing() {
        val srv = server(listener = null) { maxConnections = 1 }
        srv.slots.acquireUnchecked()
        repeat(3) { feed(srv, initial(), a1) }
        assertNull(srv.refusals)
        assertEquals(0L, srv.stats.connectionsRefusedUnreported)
        assertEquals(3L, srv.stats.connectionsRefusedLimits)
    }

    /**
     * Reporting only: the stateless answers (Version Negotiation, Retry, CONNECTION_REFUSED) are the same bytes with and
     * without a listener, from the same random source.
     */
    @Test fun negative_theWireIsTheSameWithAListener() {
        val d = initial()
        val second = initial()
        val vn = d.copyOf().also { for (i in 1..4) it[i] = 0x0a }
        for (configure in listOf<QuicEndpointConfig.Builder.() -> Unit>(
            {},
            { admission = ConnectionAdmission.AlwaysRetry },
            { acceptQueue = 1 },
            { admission = ConnectionAdmission { AdmissionDecision.Close(TransportError.CONNECTION_REFUSED) } },
        )) {
            val withOut = server(listener = null, configure = configure)
            val with = server(configure = configure)
            for (ep in listOf(withOut, with)) {
                feed(ep, vn, a1)
                feed(ep, d, a2)
                feed(ep, second, InetSocketAddress("10.0.0.3", 3333))
            }
            val a = stateless(withOut)
            val b = stateless(with)
            assertEquals(a.size, b.size)
            for (i in a.indices) assertContentEquals(a[i], b[i])
        }
    }

    /** RFC 9000 section 8.1.2: a Retry token that does not open under our DCID is INVALID_TOKEN, reported as InvalidToken. */
    @Test fun negative_aDamagedRetryTokenIsReportedAsInvalidToken() {
        val seen = ArrayList<RefusalReason>()
        val listener =
            object : ConnectionListener {
                override fun onRefused(
                    remote: InetSocketAddress,
                    reason: RefusalReason,
                ) {
                    seen += reason
                }
            }
        val p =
            EndpointPair(crypto = KslQuicCrypto) {
                admission = ConnectionAdmission.AlwaysRetry
                observability { connectionListener = listener }
            }
        p.filterToServer =
            { _, b ->
                val v = PacketHeaderView()
                val buf = PacketBuffer.of(b)
                try {
                    if (PacketHeaderCodec.parse(buf, 0, b.size, 8, v) && v.type == PacketType.Initial && v.tokenLen > 0) {
                        b[v.tokenOff + 12] = (b[v.tokenOff + 12].toInt() xor 1).toByte()
                    }
                } finally {
                    buf.close()
                }
                true
            }
        p.use { _ ->
            val c = p.connect()
            assertTrue(p.runUntil { p.closed(c) != null })
            p.server.refusals?.drain { _, why -> seen += why }
            assertTrue(seen.isNotEmpty() && seen.all { it == RefusalReason.InvalidToken }, "$seen")
        }
    }
}
