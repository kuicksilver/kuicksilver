// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.quic.ConnectionEvent
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TestCerts
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.ksl
import io.kuicksilver.quic.nullDatagramHasAckElicitingInitial
import io.kuicksilver.quic.wire.QuicWireException
import io.kuicksilver.tls.CertificateCompression
import io.kuicksilver.tls.TrustConfig
import io.kuicksilver.tls.VerifyResult
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)
class HandshakeLimitsTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    // a plain chain: these tests need a first flight larger than the 3x budget, which the big chain is only uncompressed (RFC 8879)
    private fun bigServer() =
        CoreFixtures.server(chain = listOf(TestCerts.serverBigChain, TestCerts.intermediate), key = TestCerts.serverBigChainKey) {
            certificateCompression = false
        }

    @Test fun negative_amplificationLimit() {
        var received = 0L
        var sent = 0L
        var violated = false
        val p = CorePair(serverTls = bigServer(), crypto = ksl)
        p.filterToServer = { _, b ->
            received += b.size
            true
        }
        p.filterToClient = { _, b ->
            sent += b.size
            if (!p.server!!.addressValidated && sent > 3 * received) violated = true
            true
        }
        p.use { _ ->
            assertTrue(p.handshake())
            assertTrue(!violated, "server sent $sent after receiving $received before validation")
        }
    }

    /**
     * RFC 9000 section 8.1 with TLS certificate compression (RFC 8879): only the client's first flight (its ClientHello) reaches
     * the server, and every later client datagram is dropped, so the server's address check never completes and it may send
     * three times those bytes. The big chain (13.7 KB) does not fit plain: the client never gets the server's whole flight
     * (Finished) until its datagrams get through again; compressed (brotli, or zlib on Android and iOS) it fits, and the client completes its handshake
     * from that one flight. Both finish once the network lets the client through, the compressed one with brotli.
     */
    @Test fun compressedChainFitsTheFirstFlightInsideTheAmplificationLimit() = firstFlight(compressed = true)

    @Test fun negative_plainBigChainIsHeldByTheAmplificationLimit() = firstFlight(compressed = false)

    private fun firstFlight(compressed: Boolean) {
        val server =
            CoreFixtures.server(chain = listOf(TestCerts.serverBigChain, TestCerts.intermediate), key = TestCerts.serverBigChainKey) {
                certificateCompression = compressed
            }
        val p = CorePair(serverTls = server, crypto = ksl)
        var serverSpoke = false
        var released = false
        var received = 0L
        var sent = 0L
        p.filterToServer = { _, b ->
            val keep = released || !serverSpoke
            if (keep && !released) received += b.size
            keep
        }
        p.filterToClient = { _, b ->
            serverSpoke = true
            if (!released) sent += b.size
            true
        }
        p.use { _ ->
            val whole = p.runUntil(limit = 3.seconds) { p.clientEvents.any { it is ConnectionEvent.HandshakeCompleted } }
            println("first flight, big chain ${if (compressed) "compressed" else "plain"}: the server sent $sent bytes for $received")
            assertTrue(sent <= 3 * received, "inside the limit: $sent after $received")
            assertEquals(compressed, whole, "the client completed from the server's first flight alone")
            released = true
            assertTrue(p.handshake(), "the handshake completes once the client gets through")
            // zlib where the library has brotli's decoder only (Android, iOS; ADR-0025): 3,680 bytes, still inside the 3x of the
            // two-datagram ClientHello
            val sent =
                if (CertificateCompression.Brotli in
                    CertificateCompression.compressors()
                ) {
                    CertificateCompression.Brotli
                } else {
                    CertificateCompression.Zlib
                }
            assertEquals(if (compressed) sent else null, p.client.peerCertificateCompression)
        }
    }

    /**
     * Interop amplificationlimit (quic-go server, big chain; the network drops the client's datagrams 2 to 7): the server
     * only has the first half of the ClientHello and answers with an ACK-only Initial from its real SCID, then sends the
     * ServerHello from the same SCID once the second half arrives, its flight held to 3x what it received. The client takes
     * the ACK-only Initial (RFC 9000 section 7.2: the first Initial fixes the SCID): its ACK gives an RTT sample, so the lost
     * half is resent on a short PTO and reaches the server well inside quic-go's 5 s handshake idle timeout. Dropping that
     * Initial left the client on the 1 s initial PTO (1 + 2 + 4 s until a resend got through), quic-go's connection timed
     * out and each later half ClientHello made a new one with another SCID (3 handshakes in the runner's count).
     */
    @Test fun ackOnlyFirstInitialUnderAmplificationLimitKeepsOneQuickHandshake() {
        val p = CorePair(serverTls = bigServer(), crypto = ksl)
        var last: TimeMark? = null
        var maxGap = kotlin.time.Duration.ZERO
        var firstToClient = -1
        var received = 0L
        var sent = 0L
        var violated = false
        p.filterToServer = { i, b ->
            val keep = i !in 1..6
            if (keep) {
                received += b.size
                last?.let { if (p.now - it > maxGap) maxGap = p.now - it }
                last = p.now
            }
            keep
        }
        p.filterToClient = { i, b ->
            if (i == 0) firstToClient = b.size
            sent += b.size
            if (!p.server!!.addressValidated && sent > 3 * received) violated = true
            true
        }
        p.use { _ ->
            assertTrue(p.runUntil { p.sentToClient > 0 && p.toClient.isEmpty() }, "the server answered the half ClientHello")
            assertTrue(firstToClient in 1..100, "its first datagram is an ACK-only Initial: $firstToClient bytes")
            assertTrue(p.client.rtt.hasSample, "the client took its ACK")
            assertEquals(p.server!!.localCid, p.client.remoteCid, "and the SCID it came from")
            val dropped = p.client.stats.datagramsDropped
            assertTrue(p.handshake())
            assertEquals(dropped, p.client.stats.datagramsDropped, "no server datagram was discarded for its SCID")
            assertTrue(maxGap < 5.seconds, "the client's Initials reach the server within its handshake idle timeout: $maxGap")
            assertTrue(!violated, "server sent $sent after receiving $received before validation")
        }
    }

    @Test fun negative_amplificationCountsDiscarded() {
        val p = CorePair(serverTls = bigServer(), crypto = ksl)
        p.use { _ ->
            p.step() // the first Initial made the server
            val s = p.server!!
            val before = s.stats.bytesReceived
            val junk = ByteArray(700) { 0x7f }
            val b = PacketBuffer.of(junk)
            try {
                s.handleDatagram(b, junk.size, CoreFixtures.clientAddr, Ecn.NotEct, p.now)
            } finally {
                b.close()
            }
            assertEquals(before + 700, s.stats.bytesReceived, "undecodable bytes still count toward the budget")
        }
    }

    @Test fun negative_duplicateDatagramCountedOnce() {
        val p = CorePair(crypto = ksl)
        p.use { _ ->
            p.step()
            val s = p.server!!
            val credit = s.paths.active.amplification

            fun arrive(bytes: ByteArray) {
                val b = PacketBuffer.of(bytes)
                try {
                    s.handleDatagram(b, bytes.size, CoreFixtures.clientAddr, Ecn.NotEct, p.now)
                } finally {
                    b.close()
                }
            }
            val initial = p.toServer.first().bytes
            p.step()
            assertTrue(s.hasHandshakeKeys, "the server processed the Initials")
            // RFC 9000 section 8.1 counts the bytes received from the address: a duplicate arrived once more, and counts once more
            val before = s.stats.bytesReceived
            val budget = credit.budget()
            arrive(initial)
            assertEquals(before + initial.size, s.stats.bytesReceived, "the duplicate's bytes, once")
            assertEquals(budget + 3L * initial.size, credit.budget(), "three times the duplicate's bytes, once")
            // a packet kept for its keys counts as it arrives, not again when the keys let it be processed
            val sent = ArrayList<ByteArray>()
            p.filterToServer = { _, b ->
                sent += b
                false
            }
            assertTrue(p.runUntil { p.client.state != ConnectionState.Handshaking })
            p.client.writeStream(p.client.openStream(true), ByteArray(3000), 0, 3000, false)
            p.step()
            val early = sent.first { it[0].toInt() and 0x80 == 0 }
            val rest = sent.filter { it !== early }
            val received = s.stats.bytesReceived
            val credited = credit.received
            arrive(early)
            assertEquals(1, s.receiver.bufferedCount, "a 1-RTT packet ahead of the client's Finished waits for its keys")
            assertEquals(received + early.size, s.stats.bytesReceived)
            rest.forEach(::arrive)
            p.step()
            assertEquals(0, s.receiver.bufferedCount, "the keys came")
            assertEquals(received + early.size + rest.sumOf { it.size }, s.stats.bytesReceived, "the kept packet counted once")
            assertEquals(credited + early.size + rest.sumOf { it.size }, credit.received, "and was credited once")
        }
    }

    @Test fun addressValidatedOnlyByHandshakePacket() {
        val p = CorePair(crypto = ksl)
        // once the client could send Handshake packets, drop everything from it
        p.filterToServer = { _, _ -> !p.client.hasHandshakeKeys || p.server!!.addressValidated }
        p.use { _ ->
            p.step()
            assertTrue(!p.server!!.addressValidated, "Initial packets do not validate the address")
            p.runUntil(limit = 2000.milliseconds) { false }
            assertTrue(!p.server!!.addressValidated, "without a Handshake packet the address stays unvalidated")
            p.filterToServer = { _, _ -> true }
            assertTrue(p.runUntil { p.server!!.addressValidated })
        }
    }

    @Test fun negative_cryptoBufferLimit() {
        val p = CorePair()
        p.use { _ ->
            p.step()
            p.client.testInjectCrypto = Triple(2, 70_000L, 10)
            p.runUntil(limit = 300.milliseconds) {
                p.closedReason(p.serverEvents) !=
                    null
            }
            val r = p.closedReason(p.serverEvents)
            assertIs<QuicException.ConnectionLost.TransportClosed>(r)
            assertEquals(0x0dL, r.code)
        }
    }

    @Test fun negative_cryptoHighOffset() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.client.testInjectCrypto = Triple(3, 1L shl 40, 10)
            p.runUntil(limit = 300.milliseconds) {
                p.closedReason(p.serverEvents) !=
                    null
            }
            val r = p.closedReason(p.serverEvents)
            assertIs<QuicException.ConnectionLost.TransportClosed>(r)
            assertEquals(0x0dL, r.code)
            assertTrue(p.server!!.stats.memoryCeiling < (1L shl 40))
        }
    }

    @Test fun negative_cryptoPostHandshakeCap() {
        val p = CorePair()
        p.use { _ ->
            assertTrue(p.handshake())
            p.client.testInjectCrypto = Triple(3, 1L, 70_000) // a gap at 0: TLS can read none of it
            p.runUntil(limit = 500.milliseconds) {
                p.closedReason(p.serverEvents) !=
                    null
            }
            val r = p.closedReason(p.serverEvents)
            assertIs<QuicException.ConnectionLost.TransportClosed>(r)
            assertEquals(0x0dL, r.code)
        }
    }

    /**
     * 0.3.0 cross-review, RFC 9000 section 7.5: the post-handshake CRYPTO budget counted every byte received, duplicates
     * included, and never refilled, so a long-lived client was closed with CRYPTO_BUFFER_EXCEEDED after 64 KiB of tickets and
     * retransmissions over its life. Only bytes TLS has not read count; past the cap it is still CRYPTO_BUFFER_EXCEEDED.
     */
    @Test fun postHandshakeCryptoCapCountsOnlyUnreadBytes() {
        // a post-handshake cap below the out-of-order one, so the test sees the post-handshake rule itself
        val c = CryptoStreams(io.kuicksilver.quic.QuicLimits(cryptoPostHandshake = 8192))
        val frame = PacketBuffer.of(ByteArray(1000))
        try {
            var read = 0L
            for (i in 0 until 100) {
                repeat(3) { c.onData(3, i * 1000L, frame, 0, 1000, handshakeDone = true) } // and two retransmissions
                c.deliver(3) { _, n -> read += n }
            }
            assertEquals(100_000L, read, "100 KB of tickets and their retransmissions, each read by TLS")
            for (i in 0 until 8) c.onData(3, 100_000L + i * 1000L, frame, 0, 1000, handshakeDone = true) // 8,000 bytes unread
            val e = assertFailsWith<QuicWireException> { c.onData(3, 108_000L, frame, 0, 1000, handshakeDone = true) }
            assertEquals(0x0dL, e.code, "past 8 KiB unread: CRYPTO_BUFFER_EXCEEDED")
            c.onData(2, 0L, frame, 0, 1000, handshakeDone = true) // the Handshake level keeps the out-of-order cap
        } finally {
            frame.close()
        }
    }

    /** RFC 9001 section 4.1.3: once the server reads Handshake, Initial CRYPTO past what it received is a PROTOCOL_VIOLATION, not buffered. */
    @Test fun negative_cryptoPastEndOfPreviousLevel() {
        val p = CorePair(crypto = ksl)
        p.use { _ ->
            p.filterToClient = { _, _ -> false } // the client stays in Initial and keeps sending there
            p.step()
            p.step()
            val s = p.server!!
            assertTrue(s.readKeys[2] != null, "the server read the ClientHello and installed its Handshake keys")
            p.client.testInjectCrypto = Triple(0, 0L, 6000) // overlaps the ClientHello, then runs past its end
            p.runUntil(limit = 300.milliseconds) { p.closedReason(p.serverEvents) != null }
            val r = p.closedReason(p.serverEvents)
            assertIs<QuicException.ConnectionLost.TransportClosed>(r)
            assertEquals(0x0aL, r.code)
            assertEquals(0L, s.handshakeBufferBytes)
        }
    }

    /** RFC 9001 section 4.1.3: Initial data still waiting for a gap when TLS moves to Handshake will never be consumed. */
    @Test fun negative_cryptoGapAtKeyChange() {
        val p = CorePair(crypto = ksl)
        p.use { _ ->
            p.client.testInjectCrypto = Triple(0, 3000L, 10)
            p.runUntil(limit = 300.milliseconds) { p.closedReason(p.serverEvents) != null }
            val r = p.closedReason(p.serverEvents)
            assertIs<QuicException.ConnectionLost.TransportClosed>(r)
            assertEquals(0x0aL, r.code)
        }
    }

    /** ngtcp2-style absolute end of the Initial CRYPTO stream, independent of the out-of-order window. */
    @Test fun negative_cryptoInitialLevelCap() {
        val cs = CryptoStreams(1 shl 20, 65_536, longArrayOf(65_536, 0, 262_144, Long.MAX_VALUE))
        val b = PacketBuffer.of(ByteArray(1000))
        try {
            val e = assertFailsWith<QuicWireException> { cs.onData(0, 65_000L, b, 0, 1000, false) }
            assertEquals(TransportError.CRYPTO_BUFFER_EXCEEDED, e.code)
            cs.onData(2, 65_000L, b, 0, 1000, false) // the Handshake level ends later
        } finally {
            b.close()
        }
    }

    /** The CRYPTO streams share the reassembler: at their 1024-gap limit a frame at the read offset is still taken (review). */
    @Test fun cryptoFrameAtTheReadOffsetIsTakenAtTheGapLimit() {
        val cs = CryptoStreams(1 shl 20, 65_536, longArrayOf(65_536, 0, 262_144, Long.MAX_VALUE))
        val b = PacketBuffer.of(ByteArray(2))
        try {
            for (i in 1..1024) cs.onData(2, 2L * i, b, 0, 1, false)
            cs.onData(2, 0, b, 0, 1, false)
            var delivered = 0
            assertTrue(cs.deliver(2) { _, n -> delivered += n })
            assertEquals(1, delivered)
        } finally {
            b.close()
        }
    }

    /** CRYPTO bytes TLS holds unread count toward the handshake's buffers (admission). */
    @Test fun unreadTlsInputCountsTowardHandshakeBuffer() {
        val p =
            CorePair(
                clientTls = CoreFixtures.client(trust = TrustConfig.Custom { chain, _, _ -> VerifyResult.Accepted(chain) }),
                crypto = ksl,
            )
        p.autoVerify = false
        p.use { _ ->
            assertTrue(p.runUntil(limit = 500.milliseconds) { p.clientEvents.any { it is ConnectionEvent.VerifyRequested } })
            val c = p.client
            assertEquals(0L, c.cryptoStreams.bufferedBytes)
            val tls = c.handshakeBufferBytes - c.receiver.bufferedBytes
            assertTrue(tls > 0, "the paused TLS holds the server's Handshake flight: $tls")
        }
    }

    @Test fun serverDropsInitialBelow1200() {
        val p = CorePair(crypto = ksl)
        p.use { _ ->
            p.step()
            val s = p.server!!
            val short = p.lastClientInitial!!.copyOf(1100)
            val b = PacketBuffer.of(short)
            val before = s.stats.packetsReceived
            try {
                s.handleDatagram(b, short.size, CoreFixtures.clientAddr, Ecn.NotEct, p.now)
            } finally {
                b.close()
            }
            assertEquals(before, s.stats.packetsReceived)
            assertNull(p.closedReason(p.serverEvents))
        }
    }

    /** RFC 9002 section 6.2.2.1: a server that spent its 3x budget and cannot send arms no PTO until the client sends again; the client's next datagram re-arms it. */
    @Test fun ptoNotArmedWhileAmplificationBlocked() {
        val p = CorePair(serverTls = bigServer(), crypto = ksl)
        p.use { _ ->
            // only the client's first flight (a two-datagram ClientHello) arrives: the server's large flight exhausts its budget
            p.filterToServer = { i, _ -> i <= 1 }
            p.runUntil(3.seconds) { false }
            val s = p.server!!
            assertTrue(!s.addressValidated && s.amplification.budget() < 64, "the server is blocked: budget ${s.amplification.budget()}")
            assertEquals(0, s.stats.ptoCount, "no PTO while nothing can be sent")
            assertEquals(TimeMark.NEVER, s.loss.timeout(), "and none armed")
            p.filterToServer = {
                _,
                _,
                ->
                true
            }
            assertTrue(p.handshake(), "the client's retransmission unblocks the server and the handshake completes")
        }
    }

    /**
     * RFC 9000 section 8.1 with budget left after the first flight (the default chain): the server's PTO probes, which resend
     * CRYPTO since probes cycle through outstanding data, spend the rest of the 3x budget and then stop; no datagram ever crosses
     * the limit (the interop runner's amplificationlimit check counts every server datagram against 3x the client's Initials).
     * Less than 1200 bytes of budget can carry no Initial probe (section 14.1), so up to 1199 bytes may stay unspent.
     */
    @Test fun ptoProbesStayWithinAmplificationBudget() {
        var received = 0L
        var sent = 0L
        var violated = false
        val p = CorePair(crypto = ksl)
        p.filterToServer = { i, b ->
            // only the client's first flight reaches the server; its Handshake packets (which would validate the address) are lost
            if (i <= 1) received += b.size
            i <= 1
        }
        p.filterToClient = { _, b ->
            sent += b.size
            if (!p.server!!.addressValidated && sent > 3 * received) violated = true
            true
        }
        p.use { _ ->
            p.runUntil(10.seconds) { false }
            val s = p.server!!
            assertTrue(!s.addressValidated, "the address stays unvalidated")
            assertTrue(s.stats.ptoCount > 0, "the server probed: ptoCount ${s.stats.ptoCount}, sent $sent of ${3 * received}")
            assertTrue(!violated, "server sent $sent after receiving $received before validation")
            // an Initial probe needs a 1200-byte datagram (RFC 9000 section 14.1): what is left below that is never sent as one
            assertTrue(s.amplification.budget() < 1200, "the probes spent the budget: ${s.amplification.budget()} left of ${3 * received}")
            assertEquals(TimeMark.NEVER, s.loss.timeout(), "no PTO armed once the budget cannot carry a probe (RFC 9002 section 6.2.2.1)")
        }
    }

    /**
     * RFC 9000 sections 8.1 and 14.1: a server MUST expand every datagram carrying an ack-eliciting Initial to 1200 bytes and
     * MUST NOT send more than 3x the bytes received, so with a budget below 1200 it sends no Initial probe at all. Only the
     * client's first Initial (plus [extra] undecodable bytes, which count toward the budget) reaches the server; its PTO probes
     * spend the budget in 1200-byte datagrams, the rest goes at most to Handshake probes, and the Initial probe waits. More bytes
     * from the client let it go out, padded.
     */
    @Test fun negative_noUndersizedAckElicitingServerInitial() {
        for (extra in listOf(100, 500, 1000)) {
            var received = 0L
            var sent = 0L
            val undersized = ArrayList<Int>()
            var fullInitials = 0
            val p = CorePair()
            p.filterToServer = { i, b ->
                if (i == 0) received += b.size
                i == 0
            }
            p.filterToClient = { _, b ->
                sent += b.size
                if (nullDatagramHasAckElicitingInitial(b)) {
                    if (b.size < 1200) undersized += b.size else fullInitials++
                }
                true
            }
            p.use { _ ->
                p.step() // the ClientHello makes the server
                p.step() // the server answers it
                val s = p.server!!
                feedJunk(p, s, extra)
                received += extra
                val waited = p.runUntil(8.seconds) { s.amplification.budget() < 1200 && s.probePending[0] > 0 }
                p.runUntil(1.seconds) { false }
                assertEquals(emptyList(), undersized, "extra $extra: ack-eliciting Initial datagrams below 1200 bytes")
                assertTrue(sent <= 3 * received, "extra $extra: server sent $sent after receiving $received")
                assertTrue(
                    waited && s.probePending[0] > 0,
                    "extra $extra: an Initial probe waits for budget (${s.amplification.budget()} left)",
                )
                assertTrue(!s.addressValidated && s.state == ConnectionState.Handshaking, "extra $extra: ${s.state}, unvalidated")
                val before = fullInitials
                feedJunk(p, s, 400) // 1200 more bytes of budget
                assertTrue(
                    p.runUntil(1.seconds) { fullInitials > before },
                    "extra $extra: the Initial probe goes out once 1200 bytes may be sent",
                )
                assertTrue(sent <= 3 * (received + 400), "extra $extra: server sent $sent after receiving ${received + 400}")
                assertEquals(emptyList(), undersized, "extra $extra: ack-eliciting Initial datagrams below 1200 bytes")
            }
        }
    }

    private fun feedJunk(
        p: CorePair,
        s: io.kuicksilver.quic.ConnectionCore,
        size: Int,
    ) {
        val junk = ByteArray(size) { 0x7f }
        val b = PacketBuffer.of(junk)
        try {
            s.handleDatagram(b, junk.size, CoreFixtures.clientAddr, Ecn.NotEct, p.now)
        } finally {
            b.close()
        }
    }
}
