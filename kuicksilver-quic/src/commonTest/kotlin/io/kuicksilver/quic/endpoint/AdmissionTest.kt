// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.endpoint

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.quic.AdmissionDecision
import io.kuicksilver.quic.CapturingLogger
import io.kuicksilver.quic.ConnectionAdmission
import io.kuicksilver.quic.ConnectionAttempt
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.EndpointCore
import io.kuicksilver.quic.LeakTrackingCrypto
import io.kuicksilver.quic.LogLevel
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.core.AddressClass
import io.kuicksilver.quic.wire.PacketHeaderCodec
import io.kuicksilver.quic.wire.PacketHeaderView
import io.kuicksilver.quic.wire.PacketType
import io.kuicksilver.tls.KslQuicCrypto
import io.kuicksilver.tls.TlsRole
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/** `ConnectionAdmission`, the bounded Initial queue and the endpoint limits (threat-model 3.2, 5 items 4, 5, 7). */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class AdmissionTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Records every attempt it sees and answers with [decision]. */
    private class Recording(
        val decision: AdmissionDecision = AdmissionDecision.Allow,
    ) : ConnectionAdmission {
        val attempts = ArrayList<ConnectionAttempt>()

        override fun admit(attempt: ConnectionAttempt): AdmissionDecision {
            attempts += attempt
            return decision
        }
    }

    private fun packetType(b: ByteArray): PacketType? {
        val v = PacketHeaderView()
        val buf = PacketBuffer.of(b)
        try {
            return if (PacketHeaderCodec.parse(buf, 0, b.size, 8, v)) v.type else null
        } finally {
            buf.close()
        }
    }

    private fun attempt(
        inflight: Int = 0,
        buffer: Long = 0,
        validated: Boolean = false,
    ) = ConnectionAttempt(InetSocketAddress("10.0.0.1", 1), inflight, inflight, 1, buffer, validated)

    /** [firstInitial] of a client that never answers. */
    private fun silentInitial(p: EndpointPair): ByteArray {
        val before = p.client.connections().toList()
        val d = firstInitial(p)
        (p.client.connections() - before.toSet()).forEach { p.remove(p.client, it) }
        return d
    }

    /** First datagram of a fresh client core on [p]'s client endpoint. */
    private fun firstInitial(p: EndpointPair): ByteArray {
        val c = p.connect()
        val b = PacketBatch(4)
        try {
            check(c.poll(b, p.now) >= 1)
            return b.buffer(0).toByteArray(b.length(0))
        } finally {
            b.close()
        }
    }

    private fun io.kuicksilver.native.PacketBuffer.toByteArray(n: Int): ByteArray = ByteArray(n).also { copyTo(it, 0, 0, n) }

    private fun addr(
        i: Int,
        port: Int = 40000,
    ) = InetSocketAddress("10.1.${i / 256}.${i % 256}", port)

    // ---- the default policy ----
    @Test fun defaultAllowsBelowThresholds() {
        assertEquals(AdmissionDecision.Allow, ConnectionAdmission.default().admit(attempt(inflight = 255, buffer = 8_388_608)))
    }

    @Test fun negative_inflightHandshakeRetry() {
        // Retry above 256 handshakes in flight (the 257th attempt), connection not created
        assertEquals(
            AdmissionDecision.Retry,
            ConnectionAdmission.default().admit(attempt(inflight = 256)),
            "the 257th attempt sees 256 in flight",
        )
        val p = EndpointPair { admission = ConnectionAdmission.default(maxInflightHandshakes = 2) }
        p.use { _ ->
            repeat(2) { p.feed(p.server, firstInitial(p), addr(it)) }
            assertEquals(2, p.server.connectionCount)
            assertEquals(0, p.stateless(p.server).size)
            assertNull(p.feed(p.server, firstInitial(p), addr(7)))
            assertEquals(2, p.server.connectionCount, "the third handshake in flight is not created")
            val out = p.stateless(p.server)
            assertEquals(1, out.size)
            assertEquals(PacketType.Retry, packetType(out[0]))
            assertEquals(1L, p.server.stats.retriesSent)
        }
    }

    @Test fun defaultAllowsValidatedAttemptsAboveThresholds() {
        // the address is already proven (a Retry token or a NEW_TOKEN token): a Retry would only add a round trip, and for a
        // Retry-token holder it would be a contract violation the endpoint drops
        assertEquals(
            AdmissionDecision.Allow,
            ConnectionAdmission.default().admit(attempt(inflight = 10_000, buffer = Long.MAX_VALUE, validated = true)),
        )
    }

    @Test fun defaultUnderLoadAdmitsRetryTokenAndNewTokenHolders() {
        // maxInflightHandshakes = 0: every unvalidated client gets a Retry; the one that answers it, and one with a NEW_TOKEN, get in
        val p = EndpointPair(crypto = KslQuicCrypto) { admission = ConnectionAdmission.default(maxInflightHandshakes = 0) }
        p.use { _ ->
            val c = p.connect()
            assertTrue(p.confirmed(c), "the Retry-token holder connects: ${p.closed(c)}")
            assertEquals(0L, p.server.stats.admissionContractViolations, "no Retry asked of a client that answered one")
            val retries = p.server.stats.retriesSent
            assertTrue(retries >= 1)
            val s = p.server.connections().single()
            assertTrue(p.runUntil { s.newTokenSendsForTest.isNotEmpty() })
            val c2 = p.connect()
            c2.initialToken = s.newTokenSendsForTest[0]
            assertTrue(p.confirmed(c2), "the NEW_TOKEN holder connects: ${p.closed(c2)}")
            assertEquals(retries, p.server.stats.retriesSent, "without a Retry")
            assertEquals(1L, p.server.stats.newTokensAccepted)
        }
    }

    @Test fun handshakeBufferBytesTriggersRetry() {
        assertEquals(AdmissionDecision.Retry, ConnectionAdmission.default().admit(attempt(buffer = 8_388_609)))
        assertEquals(AdmissionDecision.Retry, ConnectionAdmission.default(maxHandshakeBufferBytes = 10).admit(attempt(buffer = 11)))
        // the endpoint reports the handshake buffers of its unfinished handshakes: a Handshake packet buffered before its keys counts
        val rec = Recording()
        val p = EndpointPair(crypto = KslQuicCrypto) { admission = rec }
        p.use { _ ->
            p.feed(p.server, firstInitial(p), addr(1))
            val s = p.server.connections().single()
            val hs = ByteArray(300) { 0x33 }
            hs[0] = 0xe0.toByte()
            hs[1] = 0
            hs[2] = 0
            hs[3] = 0
            hs[4] = 1
            hs[5] = 8
            s.localCid.toByteArray().copyInto(hs, 6)
            hs[14] =
                8
            hs[23] = 0x41
            hs[24] = 0x10 // Handshake long header to our CID, length 272
            assertEquals(s, p.feed(p.server, hs, addr(1)))
            assertTrue(s.handshakeBufferBytes > 0L, "undecryptable Handshake bytes are buffered against the connection")
            p.feed(p.server, firstInitial(p), addr(2))
            assertEquals(s.handshakeBufferBytes, rec.attempts.last().handshakeBufferBytes)
            assertEquals(1, rec.attempts.last().inflightHandshakes)
        }
    }

    // ---- the Initial queue ----
    @Test fun negative_initialQueueCap() {
        // at most 1024 Initials wait for admit; the rest are dropped and counted
        val p = EndpointPair()
        p.use { _ ->
            val initial = firstInitial(p)
            for (i in 0 until 1100) {
                val d = initial.copyOf()
                d[6] = (i and 0xff).toByte()
                d[7] = (i shr 8).toByte()
                p.feedNoAdmit(p.server, d, addr(i))
            }
            assertEquals(1024, p.server.pendingInitials)
            assertEquals(76L, p.server.stats.initialsDropped)
            assertEquals(0, p.server.connectionCount)
        }
    }

    @Test fun secondInitialOfAQueuedFlightReachesTheNewConnection() {
        // a flight of two Initial datagrams is queued whole; processPending creates the connection from the first and routes the second to it
        val p = EndpointPair(crypto = KslQuicCrypto)
        p.use { _ ->
            val c = p.connect()
            val b = PacketBatch(4)
            val flight = ArrayList<ByteArray>()
            try {
                val n = c.poll(b, p.now)
                for (i in 0 until
                    n) {
                    flight += b.buffer(i).toByteArray(b.length(i))
                }
            } finally {
                b.close()
            }
            assertEquals(2, flight.size, "ksl ClientHello spans two Initial datagrams")
            for (d in flight) assertNull(p.feedNoAdmit(p.server, d, p.clientAddr))
            assertEquals(2, p.server.pendingInitials)
            assertEquals(1, p.server.processPending(p.now))
            assertEquals(0, p.server.pendingInitials)
            assertEquals(1, p.server.connectionCount)
            assertEquals(
                2L,
                p.server
                    .connections()
                    .single()
                    .stats.packetsReceived,
            )
        }
    }

    @Test fun cheapChecksBeforeAdmit() {
        // only the cheap checks run before admit: a 1199-byte Initial and a 7-byte DCID never reach it
        val rec = Recording()
        val p = EndpointPair { admission = rec }
        p.use { _ ->
            val initial = firstInitial(p)
            assertNull(p.feed(p.server, wellFormedInitial(ByteArray(8) { 0x21 }, size = 1199), addr(1)))
            assertNull(p.feed(p.server, wellFormedInitial(ByteArray(7) { 0x21 }), addr(2)))
            assertEquals(0, rec.attempts.size)
            assertEquals(2L, p.server.stats.datagramsDroppedStateless, "dropped by the checks, not as packets that do not parse")
            assertEquals(0L, p.server.stats.initialsDropped, "sub-1200 and short-DCID datagrams are noise, not admission drops")
            assertNotNull(p.feed(p.server, initial, addr(3)))
            assertEquals(1, rec.attempts.size)
            val a = rec.attempts[0]
            assertEquals(addr(3), a.remote)
            assertEquals(0, a.inflightHandshakes)
            assertEquals(0, a.connections)
            assertEquals(0, a.connectionsFromAddress)
            assertFalse(a.addressValidated)
            // the same Initial with 1200 bytes and an 8-byte DCID does reach it
            p.feed(p.server, wellFormedInitial(ByteArray(8) { 0x21 }), addr(4))
            assertEquals(2, rec.attempts.size)
        }
    }

    // ---- decisions ----
    @Test fun negative_admitRetryForValidatedAttemptRejected() {
        // fail closed: a Retry decision for an attempt that already carries a valid token is a contract violation (quinn CVE-2024-45311); neither a second Retry nor a connection
        val p = EndpointPair(crypto = KslQuicCrypto) { admission = ConnectionAdmission { AdmissionDecision.Retry } }
        p.use { _ ->
            var retries = 0
            p.filterToClient = { _, b ->
                if (packetType(b) == PacketType.Retry) retries++
                true
            }
            val c = p.connect()
            p.runUntil(2.seconds) { retries >= 1 && p.server.stats.admissionContractViolations >= 1L }
            assertTrue(p.server.stats.admissionContractViolations >= 1L)
            assertEquals(0, p.server.connectionCount)
            assertTrue(retries <= 2, "no Retry answers the token-bearing Initial: $retries")
            assertTrue(c.state == ConnectionState.Handshaking)
        }
    }

    @Test fun negative_noTokenHandlerDoesNotValidate() {
        // a token we did not mint (not a Retry token) validates nothing: the attempt is unvalidated and the amplification limit stays
        val rec = Recording()
        val p = EndpointPair { admission = rec }
        p.use { _ ->
            val c = p.connect()
            c.initialToken = ByteArray(50) { 0x7f }
            val b = PacketBatch(4)
            val initial =
                try {
                    check(c.poll(b, p.now) >= 1)
                    b.buffer(0).toByteArray(b.length(0))
                } finally {
                    b.close()
                }
            val s = assertNotNull(p.feed(p.server, initial, p.clientAddr))
            assertFalse(rec.attempts.single().addressValidated)
            var sent = 0L
            val out = PacketBatch(8)
            try {
                val n = s.poll(out, p.now)
                for (i in 0 until n) sent += out.length(i)
            } finally {
                out.close()
            }
            assertTrue(sent in 1..(3L * initial.size), "amplification limit holds for an unvalidated address: $sent")
        }
    }

    @Test fun acceptQueueFullRefusesStatelessly() {
        // RFC 9000 section 5.2.2: a server that will not take the connection answers with an Initial CONNECTION_CLOSE
        // (quic-go sendConnectionRefused) instead of leaving the client to its handshake timeout
        val p = EndpointPair { acceptQueue = 2 }
        p.use { _ ->
            repeat(3) { p.feed(p.server, firstInitial(p), addr(it)) }
            assertEquals(2, p.server.connectionCount)
            assertEquals(0L, p.server.stats.initialsDropped)
            assertEquals(1L, p.server.acceptQueueRefusals)
            val answers = p.stateless(p.server)
            assertEquals(1, answers.size)
            assertEquals(PacketType.Initial, packetType(answers.single()))
        }
    }

    @Test fun initialWhileAcceptQueueFullIsRefusedStatelessly() {
        // a handshaken connection waits for accept(): the next client learns CONNECTION_REFUSED from its first Initial, no
        // connection (and so no TLS handshake) is created for it, and its connect fails at once, not at the handshake timeout
        val p = EndpointPair(crypto = KslQuicCrypto) { acceptQueue = 1 }
        p.use { _ ->
            val first = p.connect()
            assertTrue(p.confirmed(first))
            val created = p.server.stats.connectionsCreated
            var serverCores = 0
            p.onServerCreated = { serverCores++ }
            val second = p.connect()
            assertTrue(p.runUntil(200.milliseconds) { p.closed(second) != null }, "refused within a round trip")
            val lost = assertIs<QuicException.ConnectionLost.TransportClosed>(p.closed(second))
            assertEquals(TransportError.CONNECTION_REFUSED, lost.code)
            assertEquals(1, p.server.connectionCount)
            assertEquals(created, p.server.stats.connectionsCreated, "no connection state for the refused client")
            assertEquals(0, serverCores)
            assertTrue(p.server.acceptQueueRefusals >= 1, "every datagram of its first flight is refused alike")
            assertNull(p.closed(first), "the waiting connection is untouched")
        }
    }

    /**
     * After a crash the clients of the process before it still send to their old connection IDs: the resets they get (which
     * no longer match, the key being new) spend a budget of their own, so the Retry of a new client goes out at once.
     */
    @Test fun negative_resetsDoNotSpendTheRetryBudget() {
        EndpointPair { admission = io.kuicksilver.quic.ConnectionAdmission.AlwaysRetry }.use { p ->
            fun oldPacket(i: Int) = QuicLbFixtures.shortTo(byteArrayOf(1, 0, 9, 9, 9, 9, (i shr 8).toByte(), i.toByte()), 60)

            fun flood() {
                for (i in 0 until 3000) {
                    p.feedNoAdmit(p.server, oldPacket(i), InetSocketAddress("10.1.${i / 250}.${i % 250}", 5000))
                    p.stateless(p.server)
                }
            }
            flood()
            assertEquals(1000L, p.server.stats.statelessResets, "the resets keep a limit: 1000 in this second")
            assertEquals(2000L, p.server.stats.statelessRateLimited)
            val c = p.connect()
            p.step()
            assertTrue(p.server.stats.retriesSent > 0, "the Retry goes out in the same second")
            assertEquals(2000L, p.server.stats.statelessRateLimited, "nothing of the new client was withheld")
            assertTrue(p.confirmed(c))
        }
    }

    /** The other way round: spent Retry and refusal budgets leave the resets of this process's own IDs their own. */
    @Test fun negative_retriesDoNotSpendTheResetBudget() {
        EndpointPair {
            admission = io.kuicksilver.quic.ConnectionAdmission.AlwaysRetry
            expert { statelessTotalPerSecond = 3 }
        }.use { p ->
            for (i in 0 until 8) p.feed(p.server, firstInitial(p), addr(i + 1))
            assertEquals(3, p.stateless(p.server).size)
            val own = QuicLbFixtures.shortTo(byteArrayOf(1, 0, 9, 9, 9, 9, 9, 9), 60)
            for (i in 0 until 8) p.feedNoAdmit(p.server, own, addr(20 + i))
            assertEquals(3L, p.server.stats.statelessResets)
        }
    }

    @Test fun negative_refusalIsAmplificationLimited() {
        // threat-model 3.1, RFC 9000 section 8.1: a refusal answers a spoofable datagram, so it is small (far below 3x the
        // Initial) and goes through the stateless rate limits like Retry, Version Negotiation and INVALID_TOKEN
        val p =
            EndpointPair {
                acceptQueue = 1
                expert { statelessPerAddressPerSecond = 2 }
                expert { statelessTotalPerSecond = 3 }
            }
        p.use { _ ->
            p.server.acceptBacklog = { 1 }
            val received = HashMap<Int, Long>()
            for (i in 0 until 8) {
                val from = if (i < 5) 1 else i
                val initial = firstInitial(p)
                received[from] = (received[from] ?: 0L) + initial.size
                assertNull(p.feed(p.server, initial, addr(from)))
            }
            val answers = p.stateless(p.server)
            assertEquals(3, answers.size, "the total limit")
            assertEquals(5L, p.server.stats.statelessRateLimited)
            assertEquals(0, p.server.connectionCount)
            val sent = answers.sumOf { it.size.toLong() }
            assertTrue(
                answers.all { 3L * it.size <= 1200 },
                "each answer is under a third of a minimum Initial: ${answers.map { it.size }}",
            )
            assertTrue(sent <= 3L * received.values.sum(), "amplification: $sent for ${received.values.sum()}")
        }
    }

    /**
     * RFC 9000 section 5.2.2: "If a server refuses to accept a new connection, it SHOULD send an Initial packet containing a
     * CONNECTION_CLOSE frame with error code CONNECTION_REFUSED": a client over `maxConnectionsPerIp` or `maxConnections`
     * is told at once, statelessly, and the policy is not asked.
     */
    @Test fun negative_theHardLimitsRefuseStatelessly() {
        for (perIp in listOf(true, false)) {
            val rec = Recording()
            val p =
                EndpointPair(crypto = KslQuicCrypto) {
                    admission = rec
                    if (perIp) maxConnectionsPerIp = 4 else maxConnections = 4
                }
            p.use { _ ->
                val held = List(4) { p.connect() }
                assertTrue(p.runUntil { held.all { it.state == ConnectionState.Confirmed } }, "four clients of one address are served")
                assertEquals(1, rec.attempts[1].connectionsFromAddress)
                val asked = rec.attempts.size
                val fifth = p.connect()
                assertTrue(p.runUntil(200.milliseconds) { p.closed(fifth) != null }, "refused within a round trip (perIp $perIp)")
                val lost = assertIs<QuicException.ConnectionLost.TransportClosed>(p.closed(fifth))
                assertEquals(TransportError.CONNECTION_REFUSED, lost.code)
                assertEquals(4, p.server.connectionCount)
                assertEquals(asked, rec.attempts.size, "the hard limits are checked before admit")
                val st = p.server.stats
                assertTrue(st.connectionsRefusedLimits >= 1, "$st")
                assertEquals(0L, st.initialsDropped, "refused with an answer, not dropped: $st")
                if (perIp) {
                    val other = p.connect()
                    p.clientSource = InetSocketAddress("10.0.0.77", 40000)
                    assertTrue(p.runUntil { other.state == ConnectionState.Confirmed }, "another address is not affected")
                    p.clientSource = p.clientAddr
                }
                p.server
                    .connections()
                    .first()
                    .let { p.remove(p.server, it) }
                val sixth = p.connect()
                assertTrue(p.runUntil { sixth.state == ConnectionState.Confirmed }, "a removed connection frees its slot")
            }
        }
    }

    /** The refusal of a hard limit answers a spoofable datagram: far below 3x the Initial and under the stateless rate limits. */
    @Test fun negative_limitRefusalsAreRateLimited() {
        val p =
            EndpointPair {
                maxConnections = 4
                expert { statelessPerAddressPerSecond = 2 }
                expert { statelessTotalPerSecond = 3 }
            }
        p.use { _ ->
            repeat(4) { p.server.slots.acquireUnchecked() } // the endpoint is full
            for (i in 0 until 8) assertNull(p.feed(p.server, firstInitial(p), addr(if (i < 5) 1 else i)))
            val answers = p.stateless(p.server)
            assertEquals(3, answers.size, "two to one address, three in all")
            assertTrue(answers.all { packetType(it) == PacketType.Initial && 3 * it.size <= 1200 }, "${answers.map { it.size }}")
            assertEquals(5L, p.server.stats.statelessRateLimited)
            assertEquals(8L, p.server.stats.connectionsRefusedLimits)
            assertEquals(0, p.server.connectionCount)
            assertEquals(4, p.server.slots.total, "a refused Initial takes no slot")
        }
    }

    /**
     * Handshakes whose address nobody proved never take the last places of a limit: whoever asks for one of those gets a
     * Retry first, whatever the policy says, so a client that answers it is served while they are in flight.
     */
    @Test fun negative_unvalidatedHandshakesNeverFillALimit() {
        for (perIp in listOf(true, false)) {
            for (limit in listOf(1, 2, 4, 8)) {
                val rec = Recording()
                val p =
                    EndpointPair(crypto = KslQuicCrypto) {
                        admission = rec
                        if (perIp) maxConnectionsPerIp = limit else maxConnections = limit
                    }
                p.use { _ ->
                    // as many first Initials as the limit has places, from ports that never answer
                    repeat(limit * 2) {
                        p.feed(p.server, silentInitial(p), if (perIp) InetSocketAddress("10.0.0.1", 1000 + it) else addr(it))
                    }
                    val halfOpen = p.server.connectionCount
                    assertTrue(halfOpen < limit, "limit $limit: $halfOpen unvalidated handshakes hold every place (perIp $perIp)")
                    val retries = p.stateless(p.server)
                    assertEquals(limit * 2 - halfOpen, retries.size)
                    assertTrue(retries.all { packetType(it) == PacketType.Retry })
                    val c = p.connect()
                    assertTrue(p.runUntil(1.seconds) { c.state == ConnectionState.Confirmed }, "limit $limit: ${p.closed(c)}")
                    assertEquals(0L, p.server.stats.connectionsRefusedLimits)
                    assertEquals(0L, p.server.stats.admissionContractViolations)
                    assertEquals(1, rec.attempts.count { it.addressValidated }, "the policy decides about the client that answered")
                }
            }
        }
    }

    /**
     * Beside clients an address already has, handshakes that never go on take only the places before the last ones, and give
     * them back at their timeout: the address's own clients are what it holds then.
     */
    @Test fun negative_unvalidatedHandshakesGiveTheirPlacesBack() {
        val p = EndpointPair(crypto = KslQuicCrypto) { maxConnectionsPerIp = 8 } // two places for proven addresses
        p.use { _ ->
            val real = List(3) { p.connect() }
            assertTrue(p.runUntil { real.all { it.state == ConnectionState.Confirmed } })
            repeat(10) { p.feed(p.server, silentInitial(p), InetSocketAddress("10.0.0.1", 1000 + it)) }
            assertEquals(6, p.server.connectionCount, "three clients and three half-open handshakes")
            val more = List(2) { p.connect() }
            assertTrue(p.runUntil(1.seconds) { more.all { it.state == ConnectionState.Confirmed } }, "${more.map { p.closed(it) }}")
            assertEquals(8, p.server.connectionCount, "a proven address gets the last places too")
            val ended = { p.server.connections().filter { p.closed(it) != null } }
            assertTrue(p.runUntil(11.seconds) { ended().size == 3 }, "the handshake timeout ends the half-open ones")
            ended().forEach { p.remove(p.server, it) } // as the loop does
            assertEquals(5, p.server.slots.total)
            assertTrue((real + more).all { it.state == ConnectionState.Confirmed })
            val direct = p.server.stats.retriesSent
            val sixth = p.connect()
            assertTrue(p.runUntil { sixth.state == ConnectionState.Confirmed })
            assertEquals(direct, p.server.stats.retriesSent, "back below the last places: no Retry")
        }
    }

    /** A NEW_TOKEN token proves the address too: its holder takes one of the last places without a Retry. */
    @Test fun aNewTokenHolderTakesTheLastPlaceWithoutARetry() {
        val p = EndpointPair(crypto = KslQuicCrypto) { maxConnectionsPerIp = 2 }
        p.use { _ ->
            val c = p.connect()
            assertTrue(p.confirmed(c))
            val s = p.server.connections().single()
            assertTrue(p.runUntil { s.newTokenSendsForTest.isNotEmpty() })
            assertEquals(0L, p.server.stats.retriesSent, "the first place needs no proof")
            val c2 = p.connect()
            c2.initialToken = s.newTokenSendsForTest[0]
            assertTrue(p.runUntil { c2.state == ConnectionState.Confirmed }, "${p.closed(c2)}")
            assertEquals(0L, p.server.stats.retriesSent)
            assertEquals(2, p.server.connectionCount)
        }
    }

    /** The Retry of the last places replaces only an Allow: a policy that refuses or drops the attempt still does. */
    @Test fun negative_theLastPlacesKeepThePolicysRefusal() {
        for (decision in listOf(AdmissionDecision.Drop, AdmissionDecision.Close(TransportError.CONNECTION_REFUSED))) {
            val p =
                EndpointPair {
                    admission = Recording(decision)
                    maxConnectionsPerIp = 1
                }
            p.use { _ ->
                assertNull(p.feed(p.server, firstInitial(p), addr(1)))
                assertEquals(0L, p.server.stats.retriesSent, "$decision")
                assertEquals(1L, p.server.stats.connectionsRefusedAdmission)
                assertEquals(0, p.server.slots.total)
            }
        }
    }

    /**
     * A connection that cannot be set up (its TLS session, its transport parameters or its first keys fail) costs its own
     * Initial: the client is told CONNECTION_REFUSED, nothing of it stays, the other connections and the next client go on.
     */
    @Test fun negative_aConnectionThatCannotBeSetUpCostsOnlyItsInitial() {
        for (failing in listOf("session", "transport parameters", "initial keys", "transport parameters again")) {
            for (retry in listOf(false, true)) {
                val crypto = LeakTrackingCrypto(KslQuicCrypto)
                val log = CapturingLogger()
                val p =
                    EndpointPair(crypto = crypto) {
                        if (retry) admission = ConnectionAdmission.AlwaysRetry
                        observability { logger = log }
                    }
                p.use { _ ->
                    val first = p.connect()
                    assertTrue(p.confirmed(first))
                    val routed = p.server.registry.size
                    val attachedAtFailure = mutableListOf<Int>()
                    crypto.onTransportParametersFailure = { attachedAtFailure += p.server.connectionCount }
                    val second = p.connect()
                    when (failing) {
                        "session" -> {
                            crypto.failNewSession = TlsRole.Server
                        }

                        "transport parameters" -> {
                            crypto.failTransportParameters = TlsRole.Server
                        }

                        "initial keys" -> {
                            crypto.failInitialKeysOf = TlsRole.Server
                        }

                        else -> {
                            // after a Retry they are encoded in the constructor, again with the IDs of the Retry, and, for the
                            // hook, a third time once the connection is attached and routes: that call fails
                            if (!retry) return@use
                            p.server.testForgeRetryScidInTp = true
                            crypto.transportParametersToPass = 2
                            crypto.failTransportParameters = TlsRole.Server
                        }
                    }
                    val told = p.runUntil(1.seconds) { p.closed(second) != null }
                    // the refusal is protected with the server's initial keys too: without them it cannot be made either
                    assertEquals(failing != "initial keys", told, "$failing, retry $retry")
                    if (told) {
                        val lost = assertIs<QuicException.ConnectionLost.TransportClosed>(p.closed(second))
                        assertEquals(TransportError.CONNECTION_REFUSED, lost.code)
                    }
                    when (failing) {
                        "transport parameters" -> assertEquals(1, attachedAtFailure.first(), "it failed before it was attached")
                        "transport parameters again" -> assertEquals(2, attachedAtFailure.first(), "it failed once it was attached")
                        else -> assertEquals(emptyList(), attachedAtFailure)
                    }
                    assertEquals(1, p.server.connectionCount, "$failing: only the first connection")
                    assertEquals(1, p.server.slots.total, "$failing: its slot is back")
                    assertEquals(routed, p.server.registry.size, "$failing: none of its IDs routes")
                    assertTrue(p.server.stats.initialsDropped >= 1, "${p.server.stats}")
                    log.assertLogged(LogLevel.Warn, "could not be set up", "(test)")
                    assertEquals(1, log.lines.size, "one line for the refused datagrams: ${log.lines}")
                    crypto.failNewSession = null
                    crypto.failTransportParameters = null
                    crypto.failInitialKeysOf = null
                    p.server.testForgeRetryScidInTp = false
                    assertNull(p.closed(first), "the first connection goes on")
                    val id = first.openStream(bidi = true)
                    assertEquals(4, first.writeStream(id, "ping".encodeToByteArray(), 0, 4, fin = true))
                    val s = p.server.connections().first()
                    assertTrue(p.runUntil { p.events[s]!!.any { it is ConnectionEvent.StreamReadable && it.id == id } })
                    val third = p.connect()
                    assertTrue(p.runUntil { third.state == ConnectionState.Confirmed }, "$failing: the next client is served")
                }
            }
        }
    }

    /** One batch with a client that cannot be set up between two that can: the other two are served by the same call. */
    @Test fun negative_aFailedSetUpDoesNotStopTheBatch() {
        val crypto = LeakTrackingCrypto(NullCryptoProvider)
        var asked = 0
        val p =
            EndpointPair(crypto = crypto) {
                // the policy runs right before the connection is made
                admission =
                    ConnectionAdmission {
                        crypto.failNewSession = if (asked++ == 1) TlsRole.Server else null
                        AdmissionDecision.Allow
                    }
                observability { logger = CapturingLogger() }
            }
        p.use { _ ->
            repeat(3) { p.feedNoAdmit(p.server, firstInitial(p), addr(it)) }
            assertEquals(2, p.server.processPending(p.now))
            assertEquals(0, p.server.pendingInitials)
            assertEquals(2, p.server.connectionCount)
            assertEquals(2, p.server.slots.total)
        }
    }

    /**
     * The per-address limit says why it refuses (ADR-0026): one Warn line, at most once per 5 minutes, naming the address and
     * the option to change behind NAT; the limit of the whole endpoint says nothing of the kind.
     */
    @Test fun perIpLimitWarnsAtMostOncePerFiveMinutes() {
        val lines = mutableListOf<String>()
        val capture =
            object : io.kuicksilver.quic.KuicksilverLogger {
                override fun isEnabled(level: io.kuicksilver.quic.LogLevel): Boolean = true

                override fun log(
                    level: io.kuicksilver.quic.LogLevel,
                    message: String,
                    cause: Throwable?,
                ) {
                    if ("per-IP" in message) lines += "$level $message"
                }
            }
        val p =
            EndpointPair {
                maxConnectionsPerIp = 1
                observability { logger = capture }
            }
        p.use { _ ->
            // the address holds its one connection
            p.server.slots.acquire(AddressClass.ipKey(InetSocketAddress("10.9.9.9", 1)), Int.MAX_VALUE, null)
            assertNull(p.feed(p.server, firstInitial(p), InetSocketAddress("10.9.9.9", 2)))
            assertEquals(
                listOf(
                    "Warn QUIC per-IP limit (1) reached for 10.9.9.9; behind NAT or kube-proxy set " +
                        "http3 { endpoint { maxConnectionsPerIp = null } }",
                ),
                lines,
            )
            assertNull(p.feed(p.server, firstInitial(p), InetSocketAddress("10.9.9.9", 3)))
            p.now += 4.minutes
            assertNull(p.feed(p.server, firstInitial(p), InetSocketAddress("10.9.9.9", 4)))
            assertEquals(1, lines.size, "once per 5 minutes")
            p.now += 1.minutes
            assertNull(p.feed(p.server, firstInitial(p), InetSocketAddress("10.9.9.9", 5)))
            assertEquals(2, lines.size, "again after 5 minutes")
        }
    }

    @Test fun maxConnectionLifetimeClosesWithNoError() {
        val p = EndpointPair(crypto = KslQuicCrypto) { maxConnectionLifetime = 3.seconds }
        p.use { _ ->
            val c = p.connect()
            assertTrue(p.confirmed(c))
            val s = p.server.connections().single()
            assertTrue(p.runUntil(10.seconds) { p.closed(c) != null }, "the server closes at the lifetime")
            val lost = assertIs<QuicException.ConnectionLost.TransportClosed>(p.closed(c))
            assertEquals(TransportError.NO_ERROR, lost.code)
            assertTrue(s.state == ConnectionState.Closing || s.state == ConnectionState.Closed)
            val lifetime =
                p.now - s.createdAtForTest
            assertTrue(lifetime >= 3.seconds && lifetime < 4.seconds, "closed at the lifetime, not the idle timer: $lifetime")
        }
    }

    @Test fun reflectiveSourcePortsDropped() {
        // an Initial "from" port 53/123/1900/5353/11211 is a reflection attempt: silence (threat-model 3.1)
        for (port in intArrayOf(53, 123, 1900, 5353, 11211)) {
            val rec = Recording()
            val p = EndpointPair { admission = rec }
            p.use { _ ->
                assertNull(p.feed(p.server, firstInitial(p), InetSocketAddress("10.0.0.5", port)))
                assertEquals(0, rec.attempts.size)
                assertEquals(0, p.stateless(p.server).size)
                assertEquals(0, p.server.connectionCount)
                assertEquals(1L, p.server.stats.initialsDropped)
            }
        }
        val p = EndpointPair { expert { rejectInitialFromReflectivePorts = false } }
        p.use { _ ->
            assertNotNull(p.feed(p.server, firstInitial(p), InetSocketAddress("10.0.0.5", 53)), "the option opens the ports")
        }
    }

    @Test fun closeDecisionSendsInitialConnectionClose() {
        val p =
            EndpointPair(crypto = KslQuicCrypto) {
                admission =
                    ConnectionAdmission { AdmissionDecision.Close(TransportError.CONNECTION_REFUSED) }
            }
        p.use { _ ->
            val c = p.connect()
            assertTrue(p.runUntil(2.seconds) { p.closed(c) != null })
            assertEquals(0, p.server.connectionCount)
            val lost = assertIs<QuicException.ConnectionLost.TransportClosed>(p.closed(c))
            assertEquals(TransportError.CONNECTION_REFUSED, lost.code)
        }
    }

    @Test fun dropDecisionIsSilent() {
        val p = EndpointPair { admission = ConnectionAdmission { AdmissionDecision.Drop } }
        p.use { _ ->
            assertNull(p.feed(p.server, firstInitial(p), addr(1)))
            assertEquals(0, p.stateless(p.server).size)
            assertEquals(1L, p.server.stats.initialsDropped)
        }
    }

    @Test fun alwaysRetryUsedByInteropRetryCase() {
        // the interop `retry` case runs the server with ConnectionAdmission.AlwaysRetry: one Retry, then a validated handshake
        val p = EndpointPair(crypto = KslQuicCrypto) { admission = ConnectionAdmission.AlwaysRetry }
        p.use { _ ->
            var retries = 0
            p.filterToClient = { _, b ->
                if (packetType(b) == PacketType.Retry) retries++
                true
            }
            val c = p.connect()
            assertTrue(p.confirmed(c))
            assertTrue(retries in 1..2, "retries: $retries")
            assertEquals(retries.toLong(), p.server.stats.retriesSent)
            assertEquals(0L, p.server.stats.admissionContractViolations)
            assertTrue(
                p.server
                    .connections()
                    .single()
                    .validatedByToken,
            )
        }
    }

    @Test fun statsSnapshotCountsStatelessAnswers() {
        val p = EndpointPair { expert { statelessPerAddressPerSecond = 1 } }
        p.use { _ ->
            val initial = firstInitial(p)
            val vn = initial.copyOf()
            vn[1] = 0x1a
            vn[2] = 0x2a
            vn[3] = 0x3a
            vn[4] = 0x4a
            assertNull(p.feed(p.server, vn, addr(1)))
            assertNull(p.feed(p.server, vn, addr(1)))
            val st = p.server.stats
            assertEquals(1L, st.versionNegotiations)
            assertEquals(1L, st.statelessRateLimited)
            assertEquals(1, p.stateless(p.server).size)
        }
    }

    @Test fun configDefaults() {
        val c = QuicEndpointConfig.Default
        assertEquals(1024, c.initialQueueCap)
        assertEquals(256, c.maxConnectionsPerIp)
        assertNull(c.maxConnectionLifetime)
        assertTrue(c.rejectInitialFromReflectivePorts)
        assertEquals(8, c.statelessPerAddressPerSecond)
        assertEquals(128, c.acceptQueue)
        assertEquals(1000, c.statelessTotalPerSecond)
        assertEquals(AdmissionDecision.Allow, c.admission.admit(attempt()))
        assertEquals(AdmissionDecision.Retry, ConnectionAdmission.AlwaysRetry.admit(attempt()))
        assertEquals(AdmissionDecision.Allow, ConnectionAdmission.AlwaysRetry.admit(attempt(validated = true)))
    }

    @Test fun processPendingHonoursMax() {
        val p = EndpointPair()
        p.use { _ ->
            repeat(5) { p.feedNoAdmit(p.server, firstInitial(p), addr(it)) }
            assertEquals(2, p.server.processPending(p.now, max = 2))
            assertEquals(3, p.server.pendingInitials)
            assertEquals(3, p.server.processPending(p.now))
            assertEquals(5, p.server.connectionCount)
        }
    }
}
