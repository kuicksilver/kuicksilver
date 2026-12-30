// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.native.toByteArray
import io.kuicksilver.quic.CollectingHandler
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.Ecn
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.TestFrame
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.recovery.SpaceId
import io.kuicksilver.quic.wire.FrameDecoder
import io.kuicksilver.quic.wire.PacketHeaderCodec
import io.kuicksilver.quic.wire.PacketHeaderView
import io.kuicksilver.quic.wire.PacketType
import io.kuicksilver.quic.wire.WireReader
import io.kuicksilver.tls.KeyExchangeGroups
import io.kuicksilver.tls.KslQuicCrypto
import io.kuicksilver.tls.QuicCrypto
import io.kuicksilver.tls.TlsRole
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * A client's Initial packets that only acknowledge are in flight for their PADDING (RFC 9000 section 14.1, RFC 9002 section 2), and
 * a server owes them no acknowledgment. Whatever that server sends, they must not keep a lost ClientHello from going again, nor put
 * the PTO off, nor make the client send more than one datagram for one that asks for an acknowledgment, beside its probes.
 */
class PaddedAckTest {
    /** One Initial packet the client sent. */
    private class Sent(
        val at: Duration,
        val size: Int,
        val frames: List<TestFrame>,
    ) {
        val crypto get() = frames.any { it is TestFrame.Crypto }
        val ping get() = frames.any { it is TestFrame.Ping }
        val cryptoOffset get() = frames.filterIsInstance<TestFrame.Crypto>().firstOrNull()?.offset ?: -1L
        val cryptoEnd get() = frames.filterIsInstance<TestFrame.Crypto>().maxOfOrNull { it.offset + it.data.size } ?: -1L
        val ackOnly get() = frames.all { it is TestFrame.Ack || it is TestFrame.Padding }

        override fun toString() = "$at $size ${frames.map { it::class.simpleName }}"
    }

    /** A client whose ClientHello takes two datagrams, against a server this test plays: readable Initial packets, any frames. */
    private class Rig(
        timeout: Duration = 30.seconds,
    ) : AutoCloseable {
        private val scid = ByteArray(8) { 9 }
        private var serverPn = 0L

        init {
            KslLoader.ensureLoaded()
        }

        val pair: CorePair =
            CorePair(
                clientQuic =
                    quicConfig {
                        handshakeTimeout = timeout
                        maxIdleTimeout = timeout * 2
                    },
                clientTls =
                    CoreFixtures.client {
                        keyExchangeGroups = KeyExchangeGroups(listOf(KeyExchangeGroups.X25519MLKEM768, KeyExchangeGroups.X25519))
                        serverName = "a".repeat(60) + "." + "b".repeat(60) + "." + "c".repeat(60) + ".test"
                    },
                crypto =
                    object : QuicCrypto by KslQuicCrypto {
                        override fun initialProtectors(
                            dcid: ByteArray,
                            version: Int,
                            role: TlsRole,
                        ) = NullCryptoProvider.initialProtectors(dcid, version, role)
                    },
            )
        val client: ConnectionCore = pair.client
        val space = client.loss.space(SpaceId.Initial)
        private val start = pair.now
        val at: Duration get() = pair.now - start

        /** Every Initial packet the client sent, by packet number. */
        val sent = ArrayList<Sent>()
        var datagrams = 0
        var asked = 0
        private var ptos = 0

        fun poll() {
            pair.batch.clear()
            val n = client.poll(pair.batch, pair.now)
            for (i in 0 until n) {
                datagrams++
                val bytes = pair.batch.buffer(i).toByteArray(pair.batch.length(i))
                assertTrue(bytes.size >= 1200, "a datagram with an Initial packet has ${bytes.size} bytes")
                sent += read(bytes)
            }
            assertEquals(null, client.recoveryViolationForTest())
        }

        private fun read(bytes: ByteArray): Sent {
            val b = PacketBuffer.of(bytes)
            try {
                val view = PacketHeaderView()
                assertTrue(PacketHeaderCodec.parse(b, 0, bytes.size, 8, view) && view.type == PacketType.Initial, "an Initial packet")
                val h = CollectingHandler()
                val payload = view.pnOffset + (bytes[0].toInt() and 0x03) + 1
                FrameDecoder.decode(WireReader(b, payload, view.packetEnd - 16), PacketType.Initial, h)
                return Sent(at, bytes.size, h.frames)
            } finally {
                b.close()
            }
        }

        /** An Initial packet of the server with [frames]; [asks]: one of them elicits an acknowledgment. */
        fun feed(
            frames: ByteArray,
            asks: Boolean,
        ) {
            val dcid = client.localCid.toByteArray()
            val payload = frames + ByteArray(1100)
            val pn = serverPn++
            val length = 4 + payload.size + 16
            val head =
                byteArrayOf(0xc3.toByte(), 0, 0, 0, 1, dcid.size.toByte()) + dcid + scid.size.toByte() + scid + 0 +
                    (0x40 or (length ushr 8)).toByte() + length.toByte() + ByteArray(4) { (pn ushr (24 - 8 * it)).toByte() }
            val bytes = head + payload + ByteArray(16) { if (it < 8) 0 else (pn ushr (8 * (15 - it))).toByte() }
            if (asks) asked++
            val b = PacketBuffer.of(bytes)
            try {
                client.handleDatagram(b, bytes.size, CoreFixtures.serverAddr, Ecn.NotEct, pair.now)
            } finally {
                b.close()
            }
            pair.drainEvents(client, pair.clientEvents)
        }

        fun ping() = feed(byteArrayOf(1), asks = true)

        fun ack(
            vararg pns: Long,
            ping: Boolean = false,
        ) {
            var frames = ByteArray(0)
            for (pn in pns) frames += byteArrayOf(2, (0x40 or (pn shr 8).toInt()).toByte(), pn.toByte(), 0, 0, 0)
            feed(if (ping) frames + 1 else frames, ping)
        }

        /** One millisecond: the timers, then a poll; the probes the client owed are counted ([allowed]). */
        fun tick() {
            pair.advance(1.milliseconds)
            if (client.nextTimeoutOrNever() <= pair.now) client.onTimeout(pair.now)
            val now = client.loss.ptoCount
            assertTrue(now >= ptos, "the backoff fell from $ptos to $now")
            ptos = now
            poll()
        }

        /** Datagrams the client may have sent: two of its first flight, one per packet that asked, two per PTO, [resent] more. */
        fun allowed(resent: Int) = 2 + asked + 2 * ptos + resent

        fun pto(): Duration = client.pto()

        /** The first flight, its second datagram acknowledged after 937 ms, the first one's loss found and it goes again, lost too. */
        fun loseTheFirstDatagramTwice() {
            poll()
            assertEquals(2, datagrams)
            while (at < 937.milliseconds) tick()
            ack(1, ping = true)
            poll()
            while (sent.count { it.crypto } < 4) tick()
            val again = sent.indexOfLast { it.crypto }.toLong()
            repeat(33) { tick() }
            ack(again)
            poll()
        }

        override fun close() = pair.close()
    }

    /** The recorded failure of the interop case `handshakecorruption`: a PING every 50 ms, and no CRYPTO left for 29 s. */
    @Test fun aLostClientHelloGoesAgainWhileTheServerSendsPings() {
        for (every in listOf(1, 5, 20, 50, 200, 900)) {
            Rig().use { r ->
                r.loseTheFirstDatagramTwice()
                val from = r.sent.size
                val lossFound = r.at + r.client.loss.lossDelay() // the copy is above one packet only: the time threshold finds it
                while (r.sent.drop(from).none { it.crypto } && r.at < 20.seconds) {
                    if (r.at.inWholeMilliseconds % every == 0L) r.ping()
                    r.tick()
                }
                val late = r.sent.last().at - lossFound
                assertTrue(late <= every.milliseconds + 5.milliseconds, "a PING every $every ms: CRYPTO $late after its loss was found")
            }
        }
    }

    /** With no PING there is no datagram to go along with: the window or the PTO lets the lost data go, as ever. */
    @Test fun aLostClientHelloGoesAgainAfterThePingsStop() {
        Rig().use { r ->
            r.loseTheFirstDatagramTwice()
            repeat(40) {
                r.ping()
                r.poll() // all in one moment, before the loss is found: the window is full of what nobody acknowledges
            }
            assertTrue(r.client.cc.bytesInFlight > r.client.cc.cwnd, "the padding fills the window")
            val from = r.sent.size
            val due = r.at + r.pto()
            while (r.sent.drop(from).none { it.crypto } && r.at < 20.seconds) r.tick()
            assertTrue(r.sent.last().at <= due + 2.milliseconds, "CRYPTO at ${r.sent.last().at}, a PTO after the last PING is $due")
        }
    }

    /**
     * What only acknowledges leaves flight once the server acknowledges the next PING behind it: a PING goes as soon as the one before
     * is answered, so that takes two round trips of 30 ms at most, and up to three of the server's packets, 5 ms apart, to carry it.
     */
    @Test fun paddingLeavesFlightWithinTwoRoundTripsOfAnHonestServer() {
        Rig().use { r ->
            r.poll()
            repeat(30) { r.tick() }
            r.ack(0, 1)
            r.poll()
            assertEquals(0L, r.client.cc.bytesInFlight)
            val answered = r.sent.size
            val owed = ArrayDeque<Pair<Duration, Long>>()
            repeat(3000) {
                if (it % 5 == 0) r.ping()
                val from = r.sent.size
                r.tick()
                for (i in from until r.sent.size) if (!r.sent[i].ackOnly) owed += r.at + 30.milliseconds to i.toLong()
                while (owed.isNotEmpty() && owed.first().first <= r.at) {
                    val pn = owed.removeFirst().second
                    // everything up to it arrived: RFC 9000 section 13.2.1, "Every packet SHOULD be acknowledged at least once"
                    val largest = byteArrayOf((0x40 or (pn shr 8).toInt()).toByte(), pn.toByte())
                    r.feed(byteArrayOf(2) + largest + 0 + 0 + largest, asks = false)
                }
                var young = 0L
                for (i in answered until r.sent.size) if (r.sent[i].at > r.at - 75.milliseconds) young += r.sent[i].size
                val inFlight = r.client.cc.bytesInFlight
                assertTrue(inFlight <= young, "$inFlight bytes in flight at ${r.at}, $young sent in the last 75 ms")
            }
            assertTrue(r.sent.size >= answered + 600, "every PING was acknowledged")
        }
    }

    /** RFC 9000 section 13.2.1: "an endpoint MUST NOT send an ack-eliciting frame in all packets that would otherwise be non-ack-eliciting". */
    @Test fun atMostEveryThirdAckCarriesAPing() {
        for (answers in listOf(false, true)) {
            Rig().use { r ->
                r.poll()
                repeat(30) { r.tick() }
                r.ack(0, 1)
                r.poll()
                val from = r.sent.size
                repeat(300) {
                    // a server that acknowledges at once and asks again in the same packet: the worst of a loop
                    if (answers && r.sent.last().ping) r.ack(r.sent.size - 1L, ping = true) else r.ping()
                    r.poll()
                }
                val acks = r.sent.drop(from)
                assertEquals(300, acks.size, "one datagram for one that asks")
                val pings = acks.indices.filter { acks[it].ping }
                assertTrue(pings.isNotEmpty() && pings.zipWithNext().all { (a, b) -> b - a >= 3 }, "answers $answers: PINGs at $pings")
                if (!answers) assertEquals(1, pings.size, "no second PING while the first one is unanswered")
            }
        }
    }

    /**
     * Servers that do their worst, by a seed: PINGs of any rhythm and acknowledgments of any packets, among them of the padded ones
     * alone. The first datagram of the ClientHello is never acknowledged, so CRYPTO data is outstanding or lost all the time and goes
     * again within a PTO as the backoff has it, or a loss delay after that, counted from when some last went or the server last
     * acknowledged something ack-eliciting; the datagram itself goes ever again (probes take turns, `takeForProbe`). The client never sends more than it may, and its backoff never falls.
     */
    @Test fun noServerSilencesTheClientOrMakesItSendMore() {
        for (seed in 0 until 60) {
            val random = Random(seed)
            Rig(timeout = 25.seconds).use { r ->
                r.poll()
                val gap = random.nextInt(1, 400)
                val ackShare = random.nextDouble()
                var from = r.at
                val acked = HashSet<Int>()
                var seen = 0
                var worst = Duration.ZERO
                while (r.at < 24.seconds && r.client.state != ConnectionState.Closed) {
                    if (random.nextInt(gap) == 0) {
                        val pn = random.nextInt(r.sent.size)
                        val first = (r.sent[pn].frames.firstOrNull { it is TestFrame.Crypto } as TestFrame.Crypto?)?.offset == 0L
                        if (!first && random.nextDouble() < ackShare) {
                            if (!r.sent[pn].ackOnly && acked.add(pn)) from = r.at
                            r.ack(pn.toLong(), ping = random.nextBoolean())
                        } else {
                            r.ping()
                        }
                    }
                    val bound = r.pto() * (1 shl r.client.loss.ptoCount) + r.client.loss.lossDelay()
                    r.tick()
                    while (seen < r.sent.size) if (r.sent[seen++].crypto) from = r.at
                    worst = maxOf(worst, r.at - from - bound)
                }
                assertTrue(worst <= 5.milliseconds, "seed $seed: the ClientHello waited $worst longer than a PTO and a loss delay")
                val firsts = r.sent.count { s -> s.frames.any { it is TestFrame.Crypto && it.offset == 0L } }
                assertTrue(firsts >= 4, "seed $seed: the first datagram of the ClientHello went $firsts times")
                val resent = r.sent.count { it.crypto }
                assertTrue(
                    r.datagrams <= r.allowed(resent),
                    "seed $seed: ${r.datagrams} datagrams for ${r.asked} that asked, $resent with CRYPTO",
                )
                assertTrue(r.sent.all { it.size == 1200 }, "seed $seed")
            }
        }
    }

    /**
     * The CRYPTO data takes the place of padding: with both datagrams of the ClientHello lost and the window full, one goes along with
     * each answer to the server, as large as the answer without it, and nothing leaves in between.
     */
    @Test fun whatGoesAlongCostsNoByteMore() {
        Rig().use { r ->
            r.poll()
            repeat(20) {
                r.ping()
                r.poll()
            }
            assertTrue(r.sent.drop(2).all { it.ackOnly })
            r.ack(5) // one of the answers: both datagrams of the ClientHello are more than three packets below it
            assertTrue(r.space.ackElicitingInFlight == 0 && r.client.cc.bytesInFlight > r.client.cc.cwnd)
            for (offset in listOf(0L, r.sent[0].cryptoEnd)) {
                val before = r.datagrams
                val inFlight = r.client.cc.bytesInFlight
                r.poll()
                assertEquals(before, r.datagrams, "nothing past the full window")
                r.ping()
                r.poll()
                assertEquals(before + 1, r.datagrams)
                assertTrue(r.sent.last().cryptoOffset in 0L..offset, "the lost data goes along: ${r.sent.last()}")
                assertEquals(inFlight + 1200, r.client.cc.bytesInFlight, "it counts in flight like the padding it replaced")
            }
            assertTrue(r.sent.last().cryptoEnd >= r.sent[1].cryptoEnd - 100, "nearly all of it went")
        }
    }

    /**
     * With acknowledgments owed in the Initial and in the Handshake space, lost Initial CRYPTO data does not take the room of the
     * Handshake packet: that one would leave in a second datagram, which the window does not allow for.
     */
    @Test fun lostDataDoesNotPushTheHandshakeAckIntoASecondDatagram() {
        CorePair().use { p ->
            assertTrue(p.runUntil(1.seconds) { p.server != null && p.toClient.isNotEmpty() }, "the server's flight left")
            p.deliver(p.client, p.toClient)
            val c = p.client
            c.cryptoStreams.send[0].enqueue(ByteArray(3_000), 0, 3_000, false)
            while (c.cc.cwnd - c.cc.bytesInFlight >= MIN_WINDOW_DATAGRAM) c.cc.onPacketSent(p.now, 1200)
            val types = ArrayList<List<PacketType?>>()
            p.filterToServer = { _, bytes ->
                types += packetTypes(bytes)
                false
            }
            p.poll(c, p.toServer, CoreFixtures.clientAddr, toServer = true)
            assertEquals(listOf(listOf<PacketType?>(PacketType.Initial, PacketType.Handshake)), types.map { it.take(2) })
        }
    }

    private fun packetTypes(bytes: ByteArray): List<PacketType?> {
        val b = PacketBuffer.of(bytes)
        try {
            val view = PacketHeaderView()
            val types = ArrayList<PacketType?>()
            var at = 0
            while (at < bytes.size && PacketHeaderCodec.parse(b, at, bytes.size, 8, view)) {
                types += view.type
                at = view.packetEnd
            }
            return types
        } finally {
            b.close()
        }
    }

    /**
     * A server fills a datagram only for an Initial packet that asks for an acknowledgment (RFC 9000 section 14.1). With its CRYPTO
     * data waiting for the window it padded one that only acknowledged too: 1200 bytes in flight that a client never acknowledges,
     * taken from its budget for an address not validated yet (section 8.1).
     */
    @Test fun aServerWithAFullWindowDoesNotPadItsAck() {
        val calm = quicConfig { expert { initialRtt = 10.seconds } } // no PTO of either side comes into it
        CorePair(clientQuic = calm, serverQuic = calm).use { p ->
            val sizes = ArrayList<Int>()
            p.filterToClient = { _, b ->
                sizes += b.size
                false
            }
            assertTrue(p.runUntil(100.milliseconds) { sizes.isNotEmpty() }, "the server's flight left")
            val s = p.server!!
            while (s.cc.cwnd - s.cc.bytesInFlight >= MIN_WINDOW_DATAGRAM) s.cc.onPacketSent(p.now, 1200)
            s.probeUnsettledNow() // its CRYPTO data waits for the window, no probe is owed
            sizes.clear()
            p.client.probePending[SpaceId.Initial.ordinal] = 1 // a PING of the client asks for an acknowledgment
            val inFlight = s.cc.bytesInFlight
            assertTrue(p.runUntil(100.milliseconds) { sizes.isNotEmpty() }, "the server acknowledges it")
            assertTrue(sizes.max() < 100, "an acknowledgment of $sizes bytes")
            assertEquals(inFlight, s.cc.bytesInFlight, "it is not in flight")
        }
    }
}
