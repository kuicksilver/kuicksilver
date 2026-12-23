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
import io.kuicksilver.quic.ConnectionAdmission
import io.kuicksilver.quic.ConnectionAttempt
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.EndpointCore
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.VersionProfile
import io.kuicksilver.quic.wire.ConnectionId
import io.kuicksilver.quic.wire.PacketHeaderCodec
import io.kuicksilver.quic.wire.PacketHeaderView
import io.kuicksilver.quic.wire.PacketType
import io.kuicksilver.tls.KslQuicCrypto
import kotlin.random.Random
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Duration.Companion.seconds

/** RFC 9000 sections 8.1.3, 8.1.4 and 19.7: the server issues NEW_TOKEN tokens and admits their holders without a Retry. */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class NewTokenTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Records every attempt and answers like [ConnectionAdmission.AlwaysRetry]. */
    private class Recording(
        val inner: ConnectionAdmission = ConnectionAdmission.AlwaysRetry,
    ) : ConnectionAdmission {
        val attempts = ArrayList<ConnectionAttempt>()

        override fun admit(attempt: ConnectionAttempt): AdmissionDecision {
            attempts += attempt
            return inner.admit(attempt)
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

    private fun EndpointPair.serverCore(c: Int = -1): ConnectionCore = server.connections().let { if (c < 0) it.last() else it[c] }

    /** A full connection whose server issued a token; returns that token. */
    private fun EndpointPair.tokenFromNewConnection(): ByteArray {
        val c = connect()
        assertTrue(confirmed(c), "handshake: ${closed(c)}")
        val s = server.connections().last()
        assertTrue(runUntil { s.newTokenSendsForTest.isNotEmpty() }, "the server sent no NEW_TOKEN")
        return s.newTokenSendsForTest.first()
    }

    @Test fun serverIssuesOneTokenAfterHandshake() {
        val p = EndpointPair(crypto = KslQuicCrypto)
        var dropped = false
        var lostToken: ByteArray? = null
        p.filterToClient = { _, _ ->
            // every datagram of the round that carried the first NEW_TOKEN is lost
            val s = p.server.connections().firstOrNull()
            if (s != null && s.newTokenSendsForTest.size == 1 && (!dropped || lostToken != null)) {
                if (!dropped) lostToken = s.newTokenSendsForTest[0]
                dropped = true
                false
            } else {
                true
            }
        }
        p.use { _ ->
            val c = p.connect()
            assertTrue(p.confirmed(c), "${p.closed(c)}")
            val s = p.serverCore()
            assertTrue(p.runUntil { s.newTokenSendsForTest.size >= 2 }, "the lost NEW_TOKEN is sent again: ${s.newTokenSendsForTest.size}")
            lostToken = null
            p.runUntil(2.seconds) { false }
            assertTrue(s.newTokenAfterHandshakeDoneForTest, "NEW_TOKEN only goes out after HANDSHAKE_DONE")
            val sent = s.newTokenSendsForTest
            for (t in sent) assertContentEquals(sent[0], t, "a repeat carries the same token bytes")
            assertEquals(1L, p.server.stats.newTokensIssued, "one token for the connection")
            assertEquals(33, sent[0].size, "type, nonce(8), issuedAt(8) and the tag(16)")
            assertEquals(0x02, sent[0][0].toInt())
            assertEquals(ConnectionState.Confirmed, c.state)
        }
    }

    @Test fun noTokenWhenLifetimeIsNull() {
        val p = EndpointPair(crypto = KslQuicCrypto, newTokenLifetime = null)
        p.use { _ ->
            val c = p.connect()
            assertTrue(p.confirmed(c))
            p.runUntil(1.seconds) { false }
            assertTrue(p.serverCore().newTokenSendsForTest.isEmpty())
            assertEquals(0L, p.server.stats.newTokensIssued)
        }
    }

    @Test fun validTokenSkipsRetryAndLiftsAmplification() {
        val rec = Recording()
        val p = EndpointPair(crypto = KslQuicCrypto) { admission = rec }
        p.use { _ ->
            val token = p.tokenFromNewConnection()
            val retriesBefore = p.server.stats.retriesSent
            assertTrue(retriesBefore >= 1, "the first connection went through a Retry")
            rec.attempts.clear()
            // the second client goes silent after its first flight: the server keeps sending (PTO) past three times what it got
            var received = 0L
            var firstFlight = true
            p.filterToServer = { _, b ->
                if (firstFlight && packetType(b) == PacketType.Initial) {
                    received += b.size
                    true
                } else {
                    false
                }
            }
            val c2 = p.connect()
            c2.initialToken = token
            p.step()
            firstFlight = false
            p.runUntil(10.seconds) { false }
            assertEquals(retriesBefore, p.server.stats.retriesSent, "no Retry for a token holder")
            assertTrue(rec.attempts.isNotEmpty() && rec.attempts.all { it.addressValidated }, "${rec.attempts}")
            assertEquals(1L, p.server.stats.newTokensAccepted)
            val s2 = p.serverCore()
            assertTrue(s2.validatedByToken, "the token validated the address")
            val sent = s2.stats.bytesSent
            assertTrue(sent > 3 * received, "the anti-amplification limit is lifted: $sent bytes sent for $received received")
        }
    }

    @Test fun tokenBoundToIpNotPort() {
        val rec = Recording()
        val p = EndpointPair(crypto = KslQuicCrypto) { admission = rec }
        p.use { _ ->
            val a = p.tokenFromNewConnection()
            val b = p.tokenFromNewConnection()
            rec.attempts.clear()
            p.clientSource = InetSocketAddress("10.0.0.1", 40001)
            val samePort = p.connect()
            samePort.initialToken = a
            assertTrue(p.confirmed(samePort), "${p.closed(samePort)}")
            assertTrue(rec.attempts.first().addressValidated, "another port of the same IP: still validated")
            rec.attempts.clear()
            p.clientSource = InetSocketAddress("10.0.0.9", 40000)
            p.clientListens += p.clientSource
            val otherIp = p.connect()
            otherIp.initialToken = b
            assertTrue(p.confirmed(otherIp), "${p.closed(otherIp)}")
            assertFalse(rec.attempts.first().addressValidated, "another IP: the token does not validate it")
            // counted per Initial: the first flight of a post-quantum ClientHello spans two datagrams, each answered by a Retry
            assertTrue(p.server.stats.newTokensRejected >= 1, "${p.server.stats}")
            assertEquals(1L, p.server.stats.newTokensAccepted)
        }
    }

    /**
     * 0.3.0 cross-review, RFC 9000 section 8.1.3: a token another server issued (behind the same name) whose first byte happens
     * to be our Retry type got a stateless INVALID_TOKEN close; it is no answer to a Retry of ours (that Initial's DCID is our Retry
     * SCID), so it is treated as absent and the client connects.
     */
    @Test fun foreignTokenThatReadsAsARetryTokenIsTreatedAsAbsent() {
        val rec = Recording(ConnectionAdmission.default())
        val p = EndpointPair(crypto = KslQuicCrypto) { admission = rec }
        p.use { _ ->
            val c = p.connect()
            // a DCID not in our format (no 0x01 format byte): this Initial answers no Retry of ours, so the token is someone else's
            assertTrue(c.odcid.toByteArray()[0].toInt() != 0x01, "the client's first DCID is not in our format")
            c.initialToken = ByteArray(60) { (it * 7 + 3).toByte() }.also { it[0] = 0x01 }
            assertTrue(p.confirmed(c), "the client connects: ${p.closed(c)}")
            assertEquals(0L, p.server.stats.invalidTokens, "no INVALID_TOKEN")
            assertFalse(rec.attempts.first().addressValidated)
        }
    }

    @Test fun negative_invalidNewTokenIsTreatedAsAbsent() {
        // RFC 9000 section 8.1.3: "If the server cannot validate the token, the server ... MUST NOT" close with INVALID_TOKEN for a
        // NEW_TOKEN token: it treats the Initial as one without a token (a Retry here, the policy's answer to an unvalidated client)
        for (case in listOf("corrupted", "expired", "otherIp")) {
            val rec = Recording()
            val p = EndpointPair(crypto = KslQuicCrypto) { admission = rec }
            p.use { _ ->
                var token = p.tokenFromNewConnection()
                when (case) {
                    "corrupted" -> {
                        token = token.copyOf().also { it[20] = (it[20].toInt() xor 1).toByte() }
                    }

                    "expired" -> {
                        p.now += 24.hours + 1.nanoseconds
                    }

                    "otherIp" -> {
                        p.clientSource = InetSocketAddress("10.0.0.9", 40000)
                        p.clientListens += p.clientSource
                    }
                }
                rec.attempts.clear()
                val retries = p.server.stats.retriesSent
                val c = p.connect()
                c.initialToken = token
                assertTrue(p.confirmed(c), "$case: the client connects as one without a token: ${p.closed(c)}")
                assertFalse(rec.attempts.first().addressValidated, case)
                assertTrue(p.server.stats.retriesSent > retries, "$case: a Retry, as for a client without a token")
                assertEquals(0L, p.server.stats.invalidTokens, "$case: no INVALID_TOKEN")
                assertTrue(p.server.stats.newTokensRejected >= 1, "$case: ${p.server.stats}")
                assertEquals(0L, p.server.stats.newTokensAccepted, case)
            }
        }
    }

    @Test fun tokenAcceptedUpToItsLifetime() {
        val rec = Recording()
        val p = EndpointPair(crypto = KslQuicCrypto) { admission = rec }
        p.use { _ ->
            val token = p.tokenFromNewConnection()
            p.now += 23.hours // 24 rotations of the hourly key later the token still opens
            rec.attempts.clear()
            val c = p.connect()
            c.initialToken = token
            assertTrue(p.confirmed(c), "${p.closed(c)}")
            assertTrue(rec.attempts.first().addressValidated)
        }
    }

    @Test fun negative_replayedNewTokenValidatesOnce() {
        // RFC 9000 section 8.1.4: "Servers SHOULD ensure that tokens sent in Retry packets are only accepted for a short time" and
        // a NEW_TOKEN token "SHOULD" not validate more than one connection: the replay register lets it through once
        val rec = Recording()
        val p = EndpointPair(crypto = KslQuicCrypto) { admission = rec }
        p.use { _ ->
            val token = p.tokenFromNewConnection()
            rec.attempts.clear()
            val first = p.connect()
            first.initialToken = token
            assertTrue(p.confirmed(first), "${p.closed(first)}")
            assertTrue(rec.attempts.first().addressValidated)
            rec.attempts.clear()
            val replay = p.connect()
            replay.initialToken = token
            assertTrue(p.confirmed(replay), "${p.closed(replay)}")
            assertFalse(rec.attempts.first().addressValidated, "the same token a second time validates nothing")
            assertEquals(1L, p.server.stats.newTokensAccepted)
            assertTrue(p.server.stats.newTokensRejected >= 1, "${p.server.stats}")
        }
    }

    @Test fun negative_tokenOfAnInitialThatMadeNoConnectionCanBeUsedAgain() {
        // the register entry is released when the Initial that carried the token creates no connection (here: the policy drops it), so
        // a client whose first Initial was refused is not turned into a replay of itself
        var drop = true
        val rec = Recording(ConnectionAdmission { a -> if (drop) AdmissionDecision.Drop else ConnectionAdmission.AlwaysRetry.admit(a) })
        val p = EndpointPair(crypto = KslQuicCrypto) { admission = rec }
        p.use { _ ->
            drop = false
            val token = p.tokenFromNewConnection()
            drop = true
            rec.attempts.clear()
            val c = p.connect()
            c.initialToken = token
            p.step()
            assertTrue(rec.attempts.isNotEmpty())
            drop = false
            rec.attempts.clear()
            assertTrue(p.confirmed(c), "${p.closed(c)}")
            assertTrue(rec.attempts.first().addressValidated, "the retransmitted Initial is still validated by the token")
        }
    }

    @Test fun negative_retryTokenNotAcceptedAsNewTokenAndViceVersa() {
        val tokens = AddressTokens(KslQuicCrypto, Random(1))
        val client = InetSocketAddress("10.0.0.1", 40000)
        val t0 = TimeMark(1_000_000_000L)
        try {
            val retry = assertNotNull(tokens.mint(ConnectionId(ByteArray(8) { 1 }), ConnectionId(ByteArray(8) { 2 }), client, 1, t0))
            val newToken = assertNotNull(tokens.mintNewToken(client, 1, t0))

            fun check(t: ByteArray): TokenCheck {
                val b = PacketBuffer.of(t)
                try {
                    return tokens.check(b, 0, t.size, client, 1, t0 + 1.seconds)
                } finally {
                    b.close()
                }
            }
            assertIs<TokenCheck.Valid>(check(retry))
            assertIs<TokenCheck.NewTokenValid>(check(newToken))
            assertEquals(TokenCheck.NewTokenRejected, check(retry.copyOf().also { it[0] = 0x02 }), "a Retry token retagged as NEW_TOKEN")
            assertEquals(TokenCheck.Unauthenticated, check(newToken.copyOf().also { it[0] = 0x01 }), "a NEW_TOKEN token retagged as Retry")
            assertEquals(TokenCheck.NewTokenRejected, check(newToken.copyOf(newToken.size - 1)), "truncated")
            assertEquals(TokenCheck.NewTokenRejected, check(newToken + 0), "extended")
        } finally {
            tokens.close()
        }
    }

    /**
     * RFC 9369 section 5: "Servers MUST validate the originating version of any session ticket or token and not accept one
     * issued from a different version." A token a version 2 connection issued does not validate in a version 1 Initial, nor
     * the other way round; it is then treated as no token (RFC 9000 section 8.1.3), never as a reason to refuse.
     */
    @Test fun negative_newTokenFromOtherVersionIsNotAccepted() {
        val tokens = AddressTokens(KslQuicCrypto, Random(1))
        val client = InetSocketAddress("10.0.0.1", 40000)
        val t0 = TimeMark(1_000_000_000L)
        val v1 = VersionProfile.V1.version
        val v2 = VersionProfile.V2.version
        try {
            fun check(
                t: ByteArray,
                version: Int,
            ): TokenCheck {
                val b = PacketBuffer.of(t)
                try {
                    return tokens.check(b, 0, t.size, client, version, t0 + 1.seconds)
                } finally {
                    b.close()
                }
            }
            val fromV2 = assertNotNull(tokens.mintNewToken(client, v2, t0))
            val fromV1 = assertNotNull(tokens.mintNewToken(client, v1, t0))
            assertEquals(TokenCheck.NewTokenRejected, check(fromV2, v1), "a version 2 token in a version 1 Initial")
            assertEquals(TokenCheck.NewTokenRejected, check(fromV1, v2), "a version 1 token in a version 2 Initial")
            assertEquals(TokenCheck.NewTokenRejected, check(fromV1, 0), "nor under any other version number")
            assertEquals(TokenCheck.NewTokenRejected, check(fromV2, v2 xor 1))
            assertIs<TokenCheck.NewTokenValid>(check(fromV2, v2), "in its own version it validates")
            assertIs<TokenCheck.NewTokenValid>(check(fromV1, v1))
            assertEquals(fromV1.size, fromV2.size, "the version is bound, not carried: the token is no longer")
        } finally {
            tokens.close()
        }
    }

    @Test fun negative_fullReplayRegisterFailsClosed() {
        // a register at its load limit admits nothing more: the token holder is treated as a client without a token (at worst a Retry)
        val r = Random(4)
        val tokens = AddressTokens(KslQuicCrypto, r, register = ZeroRttReplayRegister(r, stripeCount = 1, slots = 4, halfSpan = 24.hours))
        val client = InetSocketAddress("10.0.0.1", 40000)
        val t0 = TimeMark(1_000_000_000L)
        try {
            val admitted =
                List(4) {
                    val t = assertNotNull(tokens.mintNewToken(client, 1, t0))
                    val b = PacketBuffer.of(t)
                    val check =
                        try {
                            tokens.check(b, 0, t.size, client, 1, t0)
                        } finally {
                            b.close()
                        }
                    tokens.admitNewToken(assertIs<TokenCheck.NewTokenValid>(check).nonce, t0)
                }
            assertEquals(listOf(true, true, true, false), admitted, "three of four slots, then fail closed")
        } finally {
            tokens.close()
        }
    }

    private fun nonceOf(t: ByteArray): Long {
        var n = 0L
        for (i in 0 until 8) n = (n shl 8) or (t[1 + i].toLong() and 0xff)
        return n
    }

    @Test fun negative_eachTokenKindHasItsOwnKeyAndCounter() {
        // AES-GCM under one key must never see a nonce twice (a repeat gives away the GHASH key: forged tokens for any IP). A
        // random 56-bit nonce passes NIST's 2^-32 collision bound at about 6000 tokens per key; a counter never repeats. Each kind
        // counts on its own key, so two Retry tokens do not tell how many NEW_TOKEN tokens (handshakes) came in between
        val tokens = AddressTokens(KslQuicCrypto, Random(1))
        val client = InetSocketAddress("10.0.0.1", 40000)
        val t0 = TimeMark(1_000_000_000L)
        try {
            val n = (1 shl 16) * 3 / 2 + 30 // over 2^16 of NEW_TOKEN, a third as many Retry
            val retry = ArrayList<Long>()
            val newToken = ArrayList<Long>()
            for (i in 0 until n) {
                if (i % 3 == 0) {
                    retry +=
                        nonceOf(
                            assertNotNull(tokens.mint(ConnectionId(ByteArray(8) { 1 }), ConnectionId(ByteArray(8) { 2 }), client, 1, t0)),
                        )
                } else {
                    newToken += nonceOf(assertNotNull(tokens.mintNewToken(client, 1, t0)))
                }
            }
            for (l in listOf(retry, newToken)) {
                for (i in 1 until l.size) {
                    assertEquals(
                        l[i - 1] + 1,
                        l[i],
                        "+1 per token of the same kind, whatever the other kind minted ($i)",
                    )
                }
                assertTrue(l.all { it ushr 56 == 0L }, "generation 0 in the top byte")
            }
            assertTrue(newToken.size > (1 shl 16), "over 2^16 NEW_TOKEN nonces, all distinct")
            // the next generation: new keys and counters, named in the top byte
            val later = nonceOf(assertNotNull(tokens.mintNewToken(client, 1, t0 + 1.hours + 1.seconds)))
            assertEquals(1L, later ushr 56)
        } finally {
            tokens.close()
        }
    }

    @Test fun negative_counterNeverWraps() {
        // a generation that would run out of nonces mints nothing more: no token rather than a repeated nonce
        val tokens = AddressTokens(KslQuicCrypto, Random(1))
        val client = InetSocketAddress("10.0.0.1", 40000)
        val t0 = TimeMark(1_000_000_000L)
        try {
            assertNotNull(tokens.mintNewToken(client, 1, t0))
            tokens.setCounterForTest(AddressTokens.NEW_TOKEN_KIND, AddressTokens.COUNTER_LIMIT - 1)
            tokens.setCounterForTest(AddressTokens.RETRY_KIND, AddressTokens.COUNTER_LIMIT - 1)
            assertNotNull(tokens.mintNewToken(client, 1, t0))
            assertNotNull(tokens.mint(ConnectionId(ByteArray(8) { 1 }), ConnectionId(ByteArray(8) { 2 }), client, 1, t0))
            assertNull(tokens.mintNewToken(client, 1, t0), "the NEW_TOKEN counter is spent")
            assertNull(tokens.mint(ConnectionId(ByteArray(8) { 1 }), ConnectionId(ByteArray(8) { 2 }), client, 1, t0), "and the Retry one")
            assertNotNull(tokens.mintNewToken(client, 1, t0 + 1.hours + 1.seconds), "a new key, a new counter")
        } finally {
            tokens.close()
        }
    }

    @Test fun replayRegisterHoldsItsProductionCapacity() {
        // the default capacity (QuicServerConfig.newTokenReplayCapacity): every one of that many distinct tokens is admitted
        // within one lifetime, in the documented memory
        val tokens = AddressTokens(KslQuicCrypto, Random(8))
        val t0 = TimeMark(1_000_000_000L)
        try {
            val n = AddressTokens.DEFAULT_REPLAY_CAPACITY
            assertEquals(1_048_576, n)
            var admitted = 0
            for (i in 0 until n) if (tokens.admitNewToken(i.toLong() * 0x9E3779B97F4A7C15uL.toLong(), t0)) admitted++
            assertEquals(n, admitted, "every distinct token up to the capacity")
            assertEquals(32L * 1024 * 1024, tokens.replayMemoryBytesForTest, "32 MiB")
            assertFalse(tokens.admitNewToken(0, t0), "and still none twice")
        } finally {
            tokens.close()
        }
    }

    @Test fun replayCapacitySizesTheRegister() {
        assertEquals(64L * 4 * 16, AddressTokens.replayLayout(1).let { (stripes, slots) -> stripes.toLong() * slots * 16 })
        val (stripes, slots) = AddressTokens.replayLayout(4_000_000)
        assertTrue(stripes * (slots * 3 / 4) >= 4_000_000 * 11 / 10, "10 % headroom over an even spread: $stripes x $slots")
        assertFailsWith<IllegalArgumentException> {
            QuicServerConfig
                .Builder(
                    CoreFixtures.server(),
                ).apply { newTokenReplayCapacity = 0 }
                .build()
        }
        assertFailsWith<IllegalArgumentException> {
            QuicServerConfig.Builder(CoreFixtures.server()).apply { newTokenReplayCapacity = (1 shl 24) + 1 }.build()
        }
    }

    @Test fun negative_newTokenNonceIsUniqueAndCarriesNoConnectionData() {
        // RFC 9000 section 8.1.3: a token MUST NOT carry anything that links it to the connection it was issued on; each one is unique
        val tokens = AddressTokens(KslQuicCrypto, Random(1))
        val client = InetSocketAddress("10.0.0.1", 40000)
        try {
            val seen = HashSet<String>()
            repeat(200) { seen += assertNotNull(tokens.mintNewToken(client, 1, TimeMark(1_000_000_000L))).toHexForTest() }
            assertEquals(200, seen.size)
        } finally {
            tokens.close()
        }
    }

    @Test fun tokenFromOneLoopValidOnAnother() {
        // the loops of a group share one AddressTokens: a client the kernel hashes onto another loop next time is still validated
        // this test's own reference (each endpoint core takes one more): dropped at the end, as LoopGroup drops its own
        val shared = AddressTokens(KslQuicCrypto, Random(3))
        val rec = Recording()
        val p = EndpointPair(crypto = KslQuicCrypto, sharedTokens = shared) { admission = rec }
        val other =
            EndpointCore(
                QuicEndpointConfig
                    .Builder()
                    .apply {
                        server = QuicServerConfig.Builder(CoreFixtures.server()).build()
                        runtime { crypto = KslQuicCrypto }
                        admission = rec
                    }.build(),
                Random(9),
                1,
                shared,
            )
        try {
            val token = p.tokenFromNewConnection()
            val c = p.connect()
            c.initialToken = token
            rec.attempts.clear()
            val batch = io.kuicksilver.quic.PacketBatch(16)
            try {
                val n = c.poll(batch, p.now)
                assertTrue(n > 0)
                for (i in 0 until n) {
                    val bytes = ByteArray(batch.length(i)).also { batch.buffer(i).copyTo(it, 0, 0, it.size) }
                    p.feedNoAdmit(other, bytes, p.clientAddr)
                }
                other.processPending(p.now)
            } finally {
                batch.close()
            }
            assertEquals(1, other.connectionCount, "loop 1 admitted the client")
            assertTrue(rec.attempts.first().addressValidated, "with the token loop 0 issued")
            assertEquals(0L, other.stats.retriesSent)
            assertEquals(1L, other.stats.newTokensAccepted)
        } finally {
            other.close()
            p.close()
            shared.close()
        }
    }

    @Test fun secondTokenAfterMigrationToNewIp() {
        // ngtcp2's NGTCP2_PATH_VALIDATION_FLAG_NEW_TOKEN: a client validated on a new IP gets a token for that IP; at most four per connection
        val p = EndpointPair(crypto = KslQuicCrypto)
        p.use { _ ->
            val c = p.connect()
            assertTrue(p.confirmed(c))
            val s = p.serverCore()
            assertTrue(p.runUntil { s.newTokenSendsForTest.isNotEmpty() })
            for (i in 1..6) {
                val addr = InetSocketAddress("10.0.1.$i", 40000)
                p.clientSource = addr
                p.clientListens += addr
                val id = c.openStream(true)
                c.writeStream(id, ByteArray(100) { 0x41 }, 0, 100, true)
                assertTrue(
                    p.runUntil { s.remoteAddressForTest == addr && s.path.state == io.kuicksilver.quic.PathState.Validated },
                    "migration $i",
                )
                p.runUntil(1.seconds) { false }
            }
            val distinct = s.newTokenSendsForTest.map { it.toHexForTest() }.distinct()
            assertEquals(4, distinct.size, "one token at the handshake, then one per new IP, four at most")
            assertEquals(4L, p.server.stats.newTokensIssued)
            assertNotNull(c)
        }
    }

    /** Opens a path of [c] from [addr], as a client that probes before it moves, until both sides validated it. */
    private fun EndpointPair.probedPath(
        c: ConnectionCore,
        s: ConnectionCore,
        addr: InetSocketAddress,
    ): io.kuicksilver.quic.PathId {
        val id = c.addPath(serverAddr, now)
        clientSocketSources[id] = addr
        clientListens += addr
        c.probePath(id, now)
        assertTrue(
            runUntil {
                c.pathState(id) == io.kuicksilver.quic.PathState.Validated &&
                    s.paths.all.any { it.isRemote(addr) && it.state == io.kuicksilver.quic.PathState.Validated }
            },
            "both sides validated the path from $addr",
        )
        runUntil(1.seconds) { false }
        return id
    }

    private fun EndpointPair.moveTo(
        c: ConnectionCore,
        s: ConnectionCore,
        id: io.kuicksilver.quic.PathId,
        addr: InetSocketAddress,
    ) {
        c.switchPath(id, now)
        val st = c.openStream(true)
        c.writeStream(st, ByteArray(100) { 0x41 }, 0, 100, true)
        assertTrue(runUntil { s.remoteAddressForTest == addr }, "the server followed to $addr")
        runUntil(1.seconds) { false }
    }

    private fun ConnectionCore.distinctTokens() = newTokenSendsForTest.map { it.toHexForTest() }.distinct()

    /**
     * RFC 9000 section 9.3: "After verifying a new client address, the server SHOULD send new address validation tokens (Section 8) to the
     * client." A client that probes its new path first (section 9.1) and moves there once it is validated gets a token for the new
     * IP when it moves, and that token validates a later connection from there.
     */
    @Test fun aClientThatProbesFirstGetsATokenForItsNewIp() {
        val rec = Recording()
        val p = EndpointPair(crypto = KslQuicCrypto) { admission = rec }
        p.use { _ ->
            p.tokenFromNewConnection()
            val c = p.client.connections().last()
            val s = p.serverCore()
            val addr = InetSocketAddress("10.0.1.1", 40000)
            val id = p.probedPath(c, s, addr)
            assertEquals(1, s.distinctTokens().size, "a probe alone moves nothing and earns no token")
            p.moveTo(c, s, id, addr)
            val tokens = s.distinctTokens()
            assertEquals(2, tokens.size)
            val token = s.newTokenSendsForTest.first { it.toHexForTest() == tokens[1] }
            rec.attempts.clear()
            p.clientSource = InetSocketAddress("10.0.1.1", 40009)
            val next = p.connect()
            next.initialToken = token
            assertTrue(p.confirmed(next), "${p.closed(next)}")
            assertTrue(rec.attempts.first().addressValidated, "the token is bound to the new IP")
        }
    }

    /** One token per IP: a probed path from another port of a known IP, and moves back and forth, earn no further one. */
    @Test fun aClientThatProbesFirstGetsOneTokenPerIp() {
        val p = EndpointPair(crypto = KslQuicCrypto)
        p.use { _ ->
            val c = p.connect()
            assertTrue(p.confirmed(c))
            val s = p.serverCore()
            assertTrue(p.runUntil { s.newTokenSendsForTest.isNotEmpty() })
            val samePeer = InetSocketAddress("10.0.0.1", 40001)
            val first = p.probedPath(c, s, samePeer)
            p.moveTo(c, s, first, samePeer)
            assertEquals(1, s.distinctTokens().size, "another port of the same IP")
            val other = InetSocketAddress("10.0.1.1", 40000)
            val second = p.probedPath(c, s, other)
            p.moveTo(c, s, second, other)
            assertEquals(2, s.distinctTokens().size)
            p.moveTo(c, s, first, samePeer)
            p.moveTo(c, s, second, other)
            assertEquals(2, s.distinctTokens().size, "both IPs have theirs")
            assertEquals(2L, p.server.stats.newTokensIssued)
        }
    }
}

internal fun ByteArray.toHexForTest(): String = joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
