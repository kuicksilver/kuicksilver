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
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.EndpointCore
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.core.ConnectionIdManager
import io.kuicksilver.quic.core.NoopRegistrar
import io.kuicksilver.quic.wire.ConnectionId
import io.kuicksilver.tls.KslQuicCrypto
import io.kuicksilver.tls.QuicCrypto
import kotlinx.coroutines.runBlocking
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds

/** RFC 9000 section 10.3: stateless reset with keyed tokens, constant-time matching and rate limits (threat-model item 6). */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class StatelessResetTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Each test starts with no nonce space of an earlier one (and frees their plaintext keys). */
    @kotlin.test.AfterTest fun forgetNonceSpaces() = QuicLbNonceSpaces.forgetForTest()

    private val clientAddr = InetSocketAddress("10.0.0.1", 40000)
    private val serverAddr = InetSocketAddress("10.0.0.2", 443)

    /** Two endpoint cores joined in memory under virtual time. */
    private inner class Pair(
        crypto: QuicCrypto = NullCryptoProvider,
        serverSeed: Long = 5,
        loopIndex: Int = 0,
        /** The server's address as the client dials it (and as the server's packets arrive). */
        val serverAddr: InetSocketAddress = this@StatelessResetTest.serverAddr,
    ) {
        var now = TimeMark(1_000_000_000L)
        val server =
            EndpointCore(
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        this.server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                        runtime { this.crypto = crypto }
                    }.build(),
                Random(serverSeed),
                loopIndex,
            )
        val client = EndpointCore(QuicEndpointConfig.Builder().apply { runtime { this.crypto = crypto } }.build(), Random(6))
        val events = HashMap<ConnectionCore, MutableList<ConnectionEvent>>()
        val batch = PacketBatch(16)

        fun connect(quic: io.kuicksilver.quic.QuicConfig = io.kuicksilver.quic.QuicConfig.Default): ConnectionCore =
            client.connect(QuicClientConfig.Builder(CoreFixtures.client()).apply { this.quic = quic }.build(), serverAddr, now)

        private fun drain(c: ConnectionCore) {
            val l = events.getOrPut(c) { ArrayList() }
            while (true) {
                val e =
                    c.nextEvent() ?: break
                l += e
                if (e is ConnectionEvent.VerifyRequested) c.resumeVerify(runBlocking { e.session.verifyPeer(e.chain) }, now)
            }
        }

        private fun move(
            from: EndpointCore,
            to: EndpointCore,
            fromAddr: InetSocketAddress,
        ) {
            for (c in from.connections().toList()) {
                batch.clear()
                val n = c.poll(batch, now)
                for (i in 0 until n) {
                    val b = PacketBuffer.of(batch.buffer(i).toByteArray(batch.length(i)))
                    try {
                        to.handleDatagram(b, batch.length(i), fromAddr, Ecn.NotEct, now)
                    } finally {
                        b.close()
                    }
                }
            }
            batch.clear()
            val n = from.pollStateless(batch)
            for (i in 0 until n) {
                val b = PacketBuffer.of(batch.buffer(i).toByteArray(batch.length(i)))
                try {
                    to.handleDatagram(b, batch.length(i), fromAddr, Ecn.NotEct, now)
                } finally {
                    b.close()
                }
            }
            to.processPending(now)
        }

        fun step() {
            now += 10.milliseconds
            for (c in client.connections().toList() + server.connections().toList()) if (c.nextTimeoutOrNever() <= now) c.onTimeout(now)
            move(client, server, clientAddr)
            for (c in server.connections()) drain(c)
            move(server, client, serverAddr)
            for (c in client.connections()) drain(c)
            for (c in server.connections()) drain(c)
        }

        fun handshake(c: ConnectionCore): Boolean {
            repeat(400) {
                step()
                if (c.state == ConnectionState.Confirmed &&
                    server.connections().any { it.state == ConnectionState.Confirmed }
                ) {
                    return true
                }
            }
            return false
        }

        fun closed(c: ConnectionCore): QuicException.ConnectionLost? =
            events[c]?.filterIsInstance<ConnectionEvent.Closed>()?.firstOrNull()?.reason

        fun feed(
            ep: EndpointCore,
            bytes: ByteArray,
            from: InetSocketAddress,
        ): ConnectionCore? {
            val before = ep.connectionCount
            val b = PacketBuffer.of(bytes)
            try {
                ep.handleDatagram(b, bytes.size, from, Ecn.NotEct, now)?.let { return it }
            } finally {
                b.close()
            }
            ep.processPending(now)
            return if (ep.connectionCount >
                before
            ) {
                ep.connections().last()
            } else {
                null
            }
        }

        fun stateless(ep: EndpointCore): List<ByteArray> {
            batch.clear()
            val n = ep.pollStateless(batch)
            return List(n) { batch.buffer(it).toByteArray(batch.length(it)) }
        }

        fun close() {
            batch.close()
            client.close()
            server.close()
        }
    }

    private fun nullToken(cid: ByteArray): ByteArray {
        val out = ByteArray(16)
        val b = PacketBuffer.of(cid)
        try {
            NullCryptoProvider.newResetKey().token(b, 0, cid.size, out, 0)
        } finally {
            b.close()
        }
        return out
    }

    /** A short-header datagram of [size] bytes addressed to [dcid]. */
    private fun shortTo(
        dcid: ByteArray,
        size: Int,
        seed: Int = 1,
    ): ByteArray {
        val r = Random(seed)
        val b = ByteArray(size) { r.nextInt().toByte() }
        b[0] =
            (0x40 or (b[0].toInt() and 0x3f)).toByte()
        dcid.copyInto(b, 1)
        return b
    }

    private fun serverFormatCid(
        routing: Int,
        seed: Int = 1,
    ): ByteArray =
        ByteArray(8) { (it * 17 + seed).toByte() }.also {
            it[0] = 0x01
            it[1] =
                routing.toByte()
        }

    /**
     * 0.3.0 cross-review, RFC 9000 section 10.3: "the endpoint SHOULD ensure that all packets it sends are at least 22 bytes longer
     * than the minimum connection ID length that it requests the peer to include in its packets, adding PADDING frames as
     * necessary". With 20-byte IDs of its own, a client's ACK-only and PING-only packets to a server with 8-byte IDs were about
     * 30 bytes; the server's Stateless Reset in reply (one byte shorter) could then not look like a packet with the client's ID.
     */
    @Test fun shortHeaderPacketsAreAtLeastOurIdLengthPlus22() {
        val p =
            io.kuicksilver.quic.CorePair(
                clientQuic =
                    io.kuicksilver.quic.quicConfig {
                        connectionIdLength = 20
                        keepAlive = 100.milliseconds
                    },
            )
        p.use { _ ->
            val sizes = ArrayList<Int>()
            p.filterToServer = { _, bytes ->
                if (bytes[0].toInt() and 0x80 == 0) sizes += bytes.size // short header only (nothing coalesced behind it)
                true
            }
            assertTrue(p.handshake())
            p.runUntil(limit = 2_000.milliseconds) { false } // ACKs, PING-only keep-alives, NEW_CONNECTION_IDs
            assertTrue(sizes.size >= 3, "short-header datagrams sent: $sizes")
            assertTrue(sizes.all { it >= 20 + 22 }, "every short-header packet is at least 42 bytes: $sizes")
        }
    }

    /**
     * The short ACK-only packets of a pure download reach that length with longer varints in their ACK frame, not with PADDING, which
     * would put them in flight (RFC 9002 section 2) past the window: against a server that acknowledges only ack-eliciting packets
     * (as quic-go, RFC 9000 section 13.2.1) they left flight only when an ack-eliciting packet of ours drew an ACK: a long run of them
     * fills the window and holds back the very MAX_STREAM_DATA or MAX_DATA that would draw one.
     */
    @Test fun ackOnlyPacketsGrowWithoutGoingInFlight() {
        // large windows: the client's first MAX_STREAM_DATA (ack-eliciting) is due only after megabytes of ACK-only packets
        val p =
            io.kuicksilver.quic.CorePair(
                clientQuic =
                    io.kuicksilver.quic.quicConfig {
                        connectionIdLength = 20
                        flowControl { initialStreamWindow = 8_000_000 }
                        flowControl { maxStreamWindow = 8_000_000 }
                        flowControl { initialConnectionWindow = 12_000_000 }
                        flowControl { maxConnectionWindow = 12_000_000 }
                    },
            )
        p.use { _ ->
            val sizes = ArrayList<Int>()
            p.filterToServer = { _, bytes ->
                if (bytes[0].toInt() and 0x80 == 0) sizes += bytes.size
                true
            }
            assertTrue(p.handshake())
            val s = p.server!!
            s.testAckOnlyAfterAckEliciting = true
            val c = p.client
            val id = c.openStream(true)
            c.writeStream(id, byteArrayOf(1), 0, 1, true)
            assertTrue(p.runUntil { p.serverEvents.any { it is ConnectionEvent.StreamOpened && it.id == id } })
            val total = 12_000_000
            var sent = 0
            var got = 0
            val chunk = ByteArray(16384)
            assertTrue(
                p.runUntil(limit = 60_000.milliseconds) {
                    while (sent < total) {
                        val n = s.writeStream(id, chunk, 0, minOf(chunk.size, total - sent), sent + chunk.size >= total)
                        if (n <= 0) break
                        sent += n
                    }
                    while (true) {
                        val n = c.readStream(id, chunk, 0, chunk.size)
                        if (n <= 0) break
                        got += n
                    }
                    got == total
                },
                "the download completes: $got of $total bytes, client in flight ${c.stats.bytesInFlight}",
            )
            assertTrue(sizes.all { it >= 20 + 22 }, "every short-header packet is at least 42 bytes: ${sizes.filter { it < 42 }}")
            p.runUntil(limit = 2_000.milliseconds) { false } // the last ACK-only packets went out; nothing ack-eliciting follows
            assertEquals(0L, c.stats.bytesInFlight, "no ACK-only packet stays in flight with a peer that never acknowledges it")
        }
    }

    @Test fun serverTransportParametersCarryResetToken() {
        val p = Pair()
        try {
            val c = p.connect()
            assertTrue(p.handshake(c))
            val s = p.server.connections().single()
            assertContentEquals(
                nullToken(s.localCid.toByteArray()),
                c.peerResetTokenForTest(0),
                "stateless_reset_token = ResetKey.token(server SCID)",
            )
        } finally {
            p.close()
        }
    }

    @Test fun newConnectionIdTokensFromResetKey() {
        val p = Pair()
        try {
            val c = p.connect()
            assertTrue(p.handshake(c))
            repeat(20) { p.step() }
            val peers = c.peerCidsForTest()
            assertTrue(peers.size >= 2, "server issued more IDs: ${peers.size}")
            for ((cid, token) in peers) assertContentEquals(nullToken(cid.toByteArray()), token, "token of ${cid.toByteArray().toList()}")
        } finally {
            p.close()
        }
    }

    @Test fun resetSentForUnknownShortHeaderDcid() {
        val p = Pair()
        try {
            val dcid = serverFormatCid(routing = 0)
            assertNull(p.feed(p.server, shortTo(dcid, 100), clientAddr))
            val out = p.stateless(p.server)
            assertEquals(1, out.size)
            val r = out[0]
            assertTrue(r.size in 21..99, "smaller than the trigger, at least 21 bytes: ${r.size}")
            assertEquals(0x40, r[0].toInt() and 0xc0, "fixed bit set, long header bit clear")
            assertContentEquals(nullToken(dcid), r.copyOfRange(r.size - 16, r.size), "the last 16 bytes are the token of the DCID")
        } finally {
            p.close()
        }
    }

    /**
     * Review finding 19, RFC 9000 section 10.3: "An endpoint that sends a Stateless Reset in response to a packet that is 43 bytes or
     * shorter SHOULD send a Stateless Reset that is one byte shorter than the packet it responds to." A random length down to 21
     * bytes made small resets stand out (section 10.3.3); longer triggers get at least 43 bytes.
     */
    @Test fun resetForSmallTriggerIsOneByteShorter() {
        val out = PacketBuffer.allocate(1500)
        try {
            val token = ByteArray(16) { 1 }
            for (seed in 0 until 50) {
                for (size in 22..43) assertEquals(size - 1, StatelessReset.write(out, token, size, Random(seed)), "trigger of $size bytes")
                for (size in 44..120) {
                    val n = StatelessReset.write(out, token, size, Random(seed))
                    assertTrue(n in 43 until size, "trigger of $size bytes: reset of $n")
                }
            }
        } finally {
            out.close()
        }
    }

    /** Fuzzing finding (endpointRoute, packetRecvServer): a trigger larger than the 1500-byte answer buffer overflowed it. */
    @Test fun negative_resetForJumboDatagramFitsItsBuffer() {
        val p = Pair()
        try {
            val dcid = serverFormatCid(routing = 0)
            for ((i, size) in listOf(1501, 1600, 9000, 65_527).withIndex()) {
                assertNull(p.feed(p.server, shortTo(dcid, size, seed = i), InetSocketAddress("10.0.1.${i + 1}", 7)))
                val out = p.stateless(p.server)
                assertEquals(1, out.size, "a reset for a datagram of $size bytes")
                assertTrue(out[0].size in 21..1500, "the reset fits the answer buffer: ${out[0].size}")
                assertContentEquals(nullToken(dcid), out[0].copyOfRange(out[0].size - 16, out[0].size))
            }
        } finally {
            p.close()
        }
    }

    @Test fun noResetForLongHeader() {
        val p = Pair()
        try {
            val dcid = serverFormatCid(0)
            val b = ByteArray(1300) { 7 }
            b[0] = 0xe0.toByte()
            b[1] = 0
            b[2] = 0
            b[3] = 0
            b[4] = 1
            b[5] =
                8
            dcid.copyInto(b, 6)
            b[14] = 8 // Handshake-type long header
            p.feed(p.server, b, clientAddr)
            assertEquals(0, p.stateless(p.server).size)
        } finally {
            p.close()
        }
    }

    @Test fun noResetForDatagramOf21BytesOrLess() {
        val p = Pair()
        try {
            p.feed(p.server, shortTo(serverFormatCid(0), 21), clientAddr)
            p.feed(p.server, shortTo(serverFormatCid(0), 15), clientAddr)
            assertEquals(0, p.stateless(p.server).size)
        } finally {
            p.close()
        }
    }

    @Test fun resetResponsesRateLimited() {
        val p = Pair()
        try {
            repeat(100) { p.feed(p.server, shortTo(serverFormatCid(0, seed = it), 100, seed = it), clientAddr) }
            assertTrue(p.stateless(p.server).size <= 8, "at most 8 per second per address")
            val other = InetSocketAddress("10.0.0.9", 9)
            p.feed(p.server, shortTo(serverFormatCid(0, 3), 100), other)
            assertEquals(1, p.stateless(p.server).size, "another address has its own budget")
        } finally {
            p.close()
        }
    }

    @Test fun validResetDrainsWithStatelessReset() {
        val p = Pair()
        try {
            val c = p.connect()
            assertTrue(p.handshake(c))
            repeat(5) { p.step() }
            // the server "restarts": a fresh endpoint with the same (deterministic Null) reset key knows nothing about the connection
            val restarted =
                EndpointCore(
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            server =
                                QuicServerConfig.Builder(CoreFixtures.server()).build()
                            ; runtime { crypto = NullCryptoProvider }
                        }.build(),
                    Random(99),
                )
            try {
                val id = c.openStream(true)
                c.writeStream(id, ByteArray(100), 0, 100, false)
                p.batch.clear()
                val n = c.poll(p.batch, p.now)
                assertTrue(n >= 1)
                val dg = p.batch.buffer(0).toByteArray(p.batch.length(0))
                assertNull(p.feed(restarted, dg, clientAddr))
                val reset = p.stateless(restarted).single()
                assertNotNull(p.feed(p.client, reset, serverAddr), "the reset is matched to the connection by the peer address and token")
                val r =
                    p.closed(c) ?: run {
                        p.step()
                        p.closed(c)
                    }
                assertIs<QuicException.ConnectionLost.StatelessReset>(r)
                assertEquals(ConnectionState.Draining, c.state)
                p.batch.clear()
                assertEquals(0, c.poll(p.batch, p.now), "draining: no CONNECTION_CLOSE, nothing at all")
            } finally {
                restarted.close()
            }
        } finally {
            p.close()
        }
    }

    /**
     * A traced client that ends by a stateless reset (RFC 9000 section 10.3) logs one connection_closed with the trigger
     * "stateless_reset" (quic-events-04 section 4.3), drains, and its trace ends when the draining period is over.
     */
    @Test fun aStatelessResetEndsTheTraceAfterTheDrainingPeriod() {
        val traces =
            io.kuicksilver.quic.qlog.QlogLifecycleTest
                .Traces()
        val p = Pair()
        try {
            val c = p.connect(io.kuicksilver.quic.quicConfig { qlog = traces })
            assertTrue(p.handshake(c))
            repeat(5) { p.step() }
            val restarted =
                EndpointCore(
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                            runtime { crypto = NullCryptoProvider }
                        }.build(),
                    Random(99),
                )
            try {
                val id = c.openStream(true)
                c.writeStream(id, ByteArray(100), 0, 100, false)
                p.batch.clear()
                assertTrue(c.poll(p.batch, p.now) >= 1)
                assertNull(p.feed(restarted, p.batch.buffer(0).toByteArray(p.batch.length(0)), clientAddr))
                p.feed(p.client, p.stateless(restarted).single(), serverAddr)
                val t = traces.all.single()
                assertEquals(0, t.closed, "the draining period is still traced")
                repeat(400) { if (c.state != ConnectionState.Closed) p.step() }
                assertEquals(ConnectionState.Closed, c.state)
                assertEquals(1, t.closed, "released after the draining period")
                val closes = t.records.filter { "connectivity:connection_closed" in it }
                assertEquals(1, closes.size)
                assertTrue("\"trigger\":\"stateless_reset\"" in closes.single(), closes.single())
            } finally {
                restarted.close()
            }
        } finally {
            p.close()
        }
    }

    /**
     * Found by the connection fuzzer (`connectionNull`, a server that lost its state): RFC 9000 section 10.3.1 counts "the server's
     * transport parameters" among the tokens to compare, and "If the last 16 bytes of the datagram are identical in value to a
     * stateless reset token, the endpoint MUST enter the draining period". The client marked its handshake-time server ID as used
     * only once a NEW_CONNECTION_ID arrived; a server that issued no other ID (here its `preferred_address` ID fills the client's
     * limit of 2, and the client stays on the original address) had its reset ignored, and the client waited for its idle timeout.
     */
    @Test fun negative_resetForTheHandshakeIdEndsAClientThatGotNoOtherId() {
        val p =
            EndpointPair(
                serverPreferred =
                    io.kuicksilver.quic.PreferredAddress(InetSocketAddress("10.0.0.3", 4433), null),
            )
        p.use { _ ->
            val c =
                p.connect(
                    io.kuicksilver.quic.QuicConfig
                        .Builder()
                        .apply {
                            expert { activeConnectionIdLimit = 2 }
                            migration { followPreferredAddress = false }
                        }.build(),
                )
            assertTrue(p.confirmed(c))
            repeat(5) { p.step() }
            assertEquals(listOf(0L, 1L), c.cids.peerSeqsForTest(), "the server issued no ID beyond its preferred-address one")
            val restarted =
                EndpointCore(
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                            runtime { crypto = NullCryptoProvider }
                        }.build(),
                    Random(99),
                )
            try {
                val id = c.openStream(true)
                c.writeStream(id, ByteArray(100), 0, 100, false)
                p.batch.clear()
                assertTrue(c.poll(p.batch, p.now) >= 1)
                val dg = p.batch.buffer(0).toByteArray(p.batch.length(0))
                assertNull(p.feed(restarted, dg, p.clientAddr))
                val reset = p.stateless(restarted).single()
                p.feed(p.client, reset, p.serverAddr)
                p.drain(c)
                assertIs<QuicException.ConnectionLost.StatelessReset>(p.closed(c))
                assertEquals(ConnectionState.Draining, c.state)
            } finally {
                restarted.close()
            }
        }
    }

    /**
     * Review finding 16, RFC 9000 section 10.3: "endpoints MUST treat any packet ending in a valid stateless reset token as a
     * Stateless Reset, as other QUIC versions might allow the use of a long header." Only short-header datagrams were checked.
     */
    @Test fun resetWithLongHeaderIsDetected() {
        for (variant in 0 until 2) {
            val p = Pair()
            try {
                val c = p.connect()
                assertTrue(p.handshake(c))
                repeat(5) { p.step() }
                val restarted =
                    EndpointCore(
                        QuicEndpointConfig
                            .Builder()
                            .apply {
                                server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                                runtime { crypto = NullCryptoProvider }
                            }.build(),
                        Random(99),
                    )
                try {
                    val id = c.openStream(true)
                    c.writeStream(id, ByteArray(100), 0, 100, false)
                    p.batch.clear()
                    assertTrue(c.poll(p.batch, p.now) >= 1)
                    val dg = p.batch.buffer(0).toByteArray(p.batch.length(0))
                    assertNull(p.feed(restarted, dg, clientAddr))
                    val reset = p.stateless(restarted).single()
                    reset[0] = 0xc3.toByte()
                    if (variant == 0) {
                        // a version-1 Handshake header for a connection ID the client does not know
                        reset[1] = 0
                        reset[2] = 0
                        reset[3] = 0
                        reset[4] = 1
                        reset[5] = 8
                    } else {
                        // another version's long header that QUIC v1 cannot even parse
                        reset[1] = 0x7a
                        reset[5] = 0xff.toByte()
                    }
                    assertNotNull(p.feed(p.client, reset, serverAddr), "variant $variant: the long-header reset reaches the connection")
                    val r =
                        p.closed(c) ?: run {
                            p.step()
                            p.closed(c)
                        }
                    assertIs<QuicException.ConnectionLost.StatelessReset>(r, "variant $variant")
                } finally {
                    restarted.close()
                }
            } finally {
                p.close()
            }
        }
    }

    @Test fun resetDetectedWhenPeerAddressTextDiffers() {
        // the client dialled "::1"; the reset comes from the same address written out in full: one peer, so the reset is found
        // (Kotlin/Native's InetSocketAddress compares the text, so the reset candidates are keyed by the address bytes)
        val p = Pair(serverAddr = InetSocketAddress("::1", 443))
        try {
            val c = p.connect()
            assertTrue(p.handshake(c))
            repeat(5) { p.step() }
            val restarted =
                EndpointCore(
                    QuicEndpointConfig
                        .Builder()
                        .apply {
                            server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                            runtime { crypto = NullCryptoProvider }
                        }.build(),
                    Random(99),
                )
            try {
                val id = c.openStream(true)
                c.writeStream(id, ByteArray(100), 0, 100, false)
                p.batch.clear()
                assertTrue(c.poll(p.batch, p.now) >= 1)
                val dg = p.batch.buffer(0).toByteArray(p.batch.length(0))
                assertNull(p.feed(restarted, dg, clientAddr))
                val reset = p.stateless(restarted).single()
                assertNotNull(
                    p.feed(p.client, reset, InetSocketAddress("0:0:0:0:0:0:0:1", 443)),
                    "the reset is matched by the address bytes",
                )
                val r =
                    p.closed(c) ?: run {
                        p.step()
                        p.closed(c)
                    }
                assertIs<QuicException.ConnectionLost.StatelessReset>(r)
            } finally {
                restarted.close()
            }
        } finally {
            p.close()
        }
    }

    /**
     * Found by the connection fuzzer (`connectionTls`, a reset from a stranger): RFC 9000 section 10.3.1, "An endpoint remembers all
     * stateless reset tokens associated with the connection IDs and remote addresses for datagrams it has recently sent ... The
     * endpoint identifies a received datagram as a Stateless Reset by comparing the last 16 bytes of the datagram with all stateless
     * reset tokens associated with the remote address on which the datagram was received." A datagram routed to the connection by our
     * own ID (so the endpoint's per-address lookup was skipped) was matched against every used token, whatever its source.
     */
    @Test fun negative_resetFromAnAddressTheIdWasNeverUsedTowardsIsIgnored() {
        val p = Pair()
        try {
            val c = p.connect()
            assertTrue(p.handshake(c))
            val s = p.server.connections().single()
            // the client retires its earlier IDs for one with a token of its own choosing: the server moves to it and uses it
            // towards the client's address (clients give no token for their handshake ID)
            val token = ByteArray(16) { 0x5a }
            c.testInjectFrames += 3 to (byteArrayOf(0x18, 9, 9, 8) + ByteArray(8) { 0x77 } + token)
            repeat(6) { p.step() }
            assertEquals(ConnectionState.Confirmed, s.state)

            fun reset(seed: Int): ByteArray = shortTo(s.localCid.toByteArray(), 60, seed).also { token.copyInto(it, it.size - 16) }
            // routed to the server's connection by its own ID from an address the client never had: not a reset of it
            p.feed(p.server, reset(1), InetSocketAddress("10.0.0.9", 40000))
            assertEquals(ConnectionState.Confirmed, s.state, "a token is matched only for the addresses its ID was used towards")
            assertEquals(1L, s.stats.invalidResets)
            p.feed(p.server, reset(2), clientAddr)
            assertEquals(ConnectionState.Draining, s.state)
        } finally {
            p.close()
        }
    }

    /**
     * Found by the connection fuzzer (`connectionTls`, a client that moved to the server's preferred address): RFC 9000 section
     * 10.3.1, "the comparison MUST be performed when the first packet in an incoming datagram either cannot be associated with a
     * connection or cannot be decrypted". The endpoint dropped any datagram of an unknown ID on the preferred-address socket before
     * comparing it with the tokens of the connections there, so a client's reset never reached a connection that had moved.
     */
    @Test fun negative_aResetToThePreferredAddressIsRecognised() {
        val pref = InetSocketAddress("10.0.0.3", 4433)
        val p = EndpointPair(serverPreferred = io.kuicksilver.quic.PreferredAddress(pref, null))
        p.use { _ ->
            val c = p.connect()
            assertTrue(p.confirmed(c))
            repeat(20) { p.step() }
            val s = p.server.connections().single()
            assertEquals(io.kuicksilver.quic.PREFERRED_SOCKET, s.paths.active.socket, "the connection moved to the preferred address")
            val token = ByteArray(16) { 0x5a }
            c.testInjectFrames += 3 to (byteArrayOf(0x18, 9, 9, 8) + ByteArray(8) { 0x77 } + token)
            repeat(6) { p.step() }
            val reset = shortTo(ByteArray(8) { 0x33 }, 60).also { token.copyInto(it, it.size - 16) }
            val b = PacketBuffer.of(reset)
            try {
                p.server.handleDatagram(b, reset.size, p.clientAddr, Ecn.NotEct, p.now, io.kuicksilver.quic.PREFERRED_SOCKET)
            } finally {
                b.close()
            }
            assertEquals(ConnectionState.Draining, s.state)
        }
    }

    @Test fun negative_wrongStatelessResetToken() {
        val p = Pair()
        try {
            val c = p.connect()
            assertTrue(p.handshake(c))
            val bogus = ByteArray(100) { 0x55 }
            bogus[0] = 0x41
            c.localCid.toByteArray().copyInto(bogus, 1) // routes to the client's connection, token is garbage
            p.feed(p.client, bogus, serverAddr)
            assertNull(p.closed(c))
            assertEquals(1L, c.stats.invalidResets)
        } finally {
            p.close()
        }
    }

    @Test fun negative_resetTokenOfRetiredCid() {
        val m =
            ConnectionIdManager(
                localLimit = 4,
                retiredCap = 32,
                cidLength = 8,
                random = Random(1),
                registrar = NoopRegistrar,
                resetKey = null,
            )
        m.adoptInitialPeerCid(ConnectionId(ByteArray(8)))

        fun add(
            seq: Long,
            retire: Long,
            token: Byte,
        ) {
            val b = PacketBuffer.of(ByteArray(8) { seq.toByte() } + ByteArray(16) { token })
            try {
                m.onNewConnectionId(seq, retire, b, 0, 8, 8)
            } finally {
                b.close()
            }
        }
        add(1, 0, 0x11)
        add(2, 2, 0x22) // retire_prior_to = 2 retires sequences 0 and 1
        m.markUsedForTest(1, serverAddr)
        m.markUsedForTest(2, serverAddr)
        val dg1 = PacketBuffer.of(ByteArray(40) { 0x11 })
        val dg2 = PacketBuffer.of(ByteArray(40) { 0x22 })
        try {
            assertFalse(m.matchesPeerToken(dg1, 40, serverAddr), "token of a retired ID never matches")
            assertTrue(m.matchesPeerToken(dg2, 40, serverAddr))
        } finally {
            dg1.close()
            dg2.close()
        }
    }

    @Test fun negative_zeroResetToken() {
        val m =
            ConnectionIdManager(
                localLimit = 4,
                retiredCap = 32,
                cidLength = 8,
                random = Random(1),
                registrar = NoopRegistrar,
                resetKey = null,
            )
        m.adoptInitialPeerCid(ConnectionId(ByteArray(8)))
        m.setPeerResetToken(0, ByteArray(16))
        m.markUsedForTest(0, serverAddr)
        val dg = PacketBuffer.of(ByteArray(40))
        try {
            assertFalse(m.matchesPeerToken(dg, 40, serverAddr), "all-zero token advertised by the peer never matches")
        } finally {
            dg.close()
        }
    }

    @Test fun unusedPeerCidTokenNotChecked() {
        val m =
            ConnectionIdManager(
                localLimit = 4,
                retiredCap = 32,
                cidLength = 8,
                random = Random(1),
                registrar = NoopRegistrar,
                resetKey = null,
            )
        // the handshake ID is used from the start (every packet carries it); an ID from NEW_CONNECTION_ID only once a packet does
        m.adoptInitialPeerCid(ConnectionId(ByteArray(8)))
        val ncid = PacketBuffer.of(ByteArray(8) { 1 } + ByteArray(16) { 9 })
        try {
            m.onNewConnectionId(1, 0, ncid, 0, 8, 8)
        } finally {
            ncid.close()
        }
        val dg = PacketBuffer.of(ByteArray(40) { 9 })
        try {
            assertFalse(m.matchesPeerToken(dg, 40, serverAddr), "RFC 9000 section 10.3.1: tokens of IDs we never used are not checked")
            m.markUsedForTest(1, serverAddr)
            assertTrue(m.matchesPeerToken(dg, 40, serverAddr))
        } finally {
            dg.close()
        }
    }

    @Test fun negative_resetNotFromOtherLoop() {
        val p = Pair(loopIndex = 1)
        try {
            p.feed(p.server, shortTo(serverFormatCid(routing = 0), 100), clientAddr)
            assertEquals(0, p.stateless(p.server).size, "a DCID of another loop is that loop's business")
        } finally {
            p.close()
        }
    }

    @Test fun negative_resetConstantTime() {
        val token = ByteArray(16) { (it + 1).toByte() }
        val same = PacketBuffer.of(ByteArray(4) + token)
        val first =
            PacketBuffer.of(ByteArray(4) + token.copyOf().also { it[0] = 0 })
        ; val last = PacketBuffer.of(ByteArray(4) + token.copyOf().also { it[15] = 0 })
        try {
            assertTrue(ConstantTime.equals(same, 4, token, 0, 16))
            assertFalse(ConstantTime.equals(first, 4, token, 0, 16))
            assertFalse(ConstantTime.equals(last, 4, token, 0, 16))
        } finally {
            same.close()
            first.close()
            last.close()
        }
    }

    /**
     * No DF towards the peer's address family (RFC 9000 section 14): a Stateless Reset to it is neither queued nor charged to
     * the reset limiter, as no answer to that family goes out. The positive control answers the same datagram.
     */
    @Test fun negative_noStatelessResetToAFamilyWithoutDf() {
        val control = Pair(crypto = KslQuicCrypto, serverSeed = 7)
        val p = Pair(crypto = KslQuicCrypto, serverSeed = 7)
        try {
            val dcid = serverFormatCid(0)
            control.feed(control.server, shortTo(dcid, 100), clientAddr)
            assertEquals(1, control.stateless(control.server).size, "the positive control: a reset")
            p.server.noDfFamily = io.kuicksilver.quic.IpFamily.V4 // clientAddr is IPv4
            p.feed(p.server, shortTo(dcid, 100), clientAddr)
            assertEquals(0, p.stateless(p.server).size, "no reset to a family without DF")
            assertEquals(0L, p.server.stats.statelessResets)
            assertEquals(0L, p.server.stats.statelessRateLimited, "no limiter budget spent")
            assertEquals(1L, p.server.stats.datagramsDroppedStateless)
        } finally {
            control.close()
            p.close()
        }
    }

    @Test fun tokenNotDerivableFromCidGenerator() {
        val a = Pair(crypto = KslQuicCrypto, serverSeed = 5)
        val b = Pair(crypto = KslQuicCrypto, serverSeed = 5)
        try {
            val dcid = serverFormatCid(0)
            a.feed(a.server, shortTo(dcid, 100), clientAddr)
            b.feed(b.server, shortTo(dcid, 100), clientAddr)
            val ta = a.stateless(a.server).single().takeLast(16)
            val tb = b.stateless(b.server).single().takeLast(16)
            assertFalse(ta == tb, "same CID generator seed, different reset keys: different tokens")
        } finally {
            a.close()
            b.close()
        }
    }

    // ---- QUIC-LB: the reset gate (draft-ietf-quic-load-balancers-21; threat-model 3.4) ----

    /** A short header to an unknown ID of [cfg] with our server ID: answered, the positive control for the negatives below. */
    @Test fun quicLbResetForOwnUnknownCid() {
        val cfg = QuicLbFixtures.config()
        val p = LbPair(cfg)
        try {
            p.feed(p.server, QuicLbFixtures.shortTo(QuicLbFixtures.cidOf(cfg, byteArrayOf(1, 2, 3, 4))))
            assertEquals(1, p.stateless(), "a Stateless Reset")
            assertEquals(1L, p.server.stats.statelessResets)
        } finally {
            p.close()
        }
    }

    @Test fun negative_quicLbNoResetForOtherServerId() {
        val cfg = QuicLbFixtures.config()
        val other = QuicLbFixtures.config(sid = byteArrayOf(0xed.toByte(), 0x79, 0x3b)) // sid + 1, same configuration and key
        val p = LbPair(cfg)
        try {
            p.feed(p.server, QuicLbFixtures.shortTo(QuicLbFixtures.cidOf(other, byteArrayOf(1, 2, 3, 4))))
            assertEquals(0, p.stateless())
            assertEquals(0L, p.server.stats.statelessResets)
            assertEquals(1L, p.server.stats.datagramsDroppedStateless)
        } finally {
            p.close()
        }
    }

    @Test fun negative_quicLbNoResetForUnknownConfigId() {
        val p = LbPair(QuicLbFixtures.config(configId = 2))
        try {
            p.feed(p.server, QuicLbFixtures.shortTo(QuicLbFixtures.cidOf(QuicLbFixtures.config(configId = 5), byteArrayOf(1, 2, 3, 4))))
            assertEquals(0, p.stateless())
            assertEquals(0L, p.server.stats.statelessResets)
            assertEquals(1L, p.server.stats.datagramsDroppedStateless)
        } finally {
            p.close()
        }
    }

    /** An unroutable ID carries no server ID to check: never answered. */
    @Test fun negative_quicLbNoResetForUnroutableCid() {
        val p = LbPair(QuicLbFixtures.config())
        try {
            val cid =
                p.server.route
                    .newCid(Random(3), client = true)
                    .toByteArray()
            assertEquals(7, (cid[0].toInt() and 0xff) ushr 5)
            p.feed(p.server, QuicLbFixtures.shortTo(cid))
            assertEquals(0, p.stateless())
            assertEquals(0L, p.server.stats.statelessResets)
        } finally {
            p.close()
        }
    }

    @Test fun negative_quicLbNoResetFromNonOwnerLoop() {
        val cfg = QuicLbFixtures.config()
        val ec = QuicLbFixtures.endpointConfig(cfg, loops = 2)
        val state = QuicLbState(LbNullCrypto, Random(1), cfg, 2, 8)
        val loop0 = EndpointCore(ec, Random(10), 0, null, state)
        val loop1 = EndpointCore(ec, Random(11), 1, null, state)
        val batch = PacketBatch(4)
        try {
            val cid = loop1.route.newCid(Random(1), client = false).toByteArray() // loop 1's
            for ((ep, want) in listOf(loop0 to 0, loop1 to 1)) {
                val b = PacketBuffer.of(QuicLbFixtures.shortTo(cid))
                try {
                    assertNull(ep.handleDatagram(b, 100, clientAddr, Ecn.NotEct, TimeMark(1_000_000_000L)))
                } finally {
                    b.close()
                }
                batch.clear()
                assertEquals(want, ep.pollStateless(batch), "loop ${ep.loopIndex}")
            }
            assertEquals(0L, loop0.stats.statelessResets, "never a stranger's reset")
            assertEquals(0L, loop0.stats.datagramsDroppedStateless, "forwarded to its owner, not dropped")
            assertEquals(1, QuicLbFixtures.owner(loop0, QuicLbFixtures.shortTo(cid)))
        } finally {
            batch.close()
            loop0.close()
            loop1.close()
            state.close()
        }
    }

    /** Decryptions for the reset gate have their own budget: a flood of IDs of ours with another server ID costs at most that many. */
    @Test fun negative_quicLbDecryptionsAreRateLimited() {
        val cfg = QuicLbFixtures.config()
        val stranger = QuicLbFixtures.config(sid = byteArrayOf(0xed.toByte(), 0x79, 0x3b))
        val p = LbPair(cfg)
        try {
            repeat(20) { p.feed(p.server, QuicLbFixtures.shortTo(QuicLbFixtures.cidOf(stranger, byteArrayOf(1, 2, 3, it.toByte())))) }
            assertEquals(0L, p.server.stats.statelessResets)
            assertEquals(12L, p.server.stats.statelessRateLimited, "8 decryptions a second from one address, the rest refused")
        } finally {
            p.close()
        }
    }

    /** Over the reset limit, an ID of ours is counted as rate limited, as before the QUIC-LB gate. */
    @Test fun negative_quicLbResetsOverTheLimitAreCountedRateLimited() {
        val cfg = QuicLbFixtures.config()
        val p = LbPair(cfg)
        try {
            repeat(20) { p.feed(p.server, QuicLbFixtures.shortTo(QuicLbFixtures.cidOf(cfg, byteArrayOf(1, 2, 3, it.toByte())))) }
            assertEquals(8L, p.server.stats.statelessResets)
            assertEquals(12L, p.server.stats.statelessRateLimited)
        } finally {
            p.close()
        }
    }
}
