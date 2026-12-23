// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.CoreFixtures
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.Dgram
import io.kuicksilver.quic.TestFrame
import io.kuicksilver.quic.nullOneRttFrames
import io.kuicksilver.quic.quicConfig
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds

/**
 * RFC 9002 section 5.3: "an endpoint might postpone the processing of acknowledgments when the corresponding decryption keys are
 * not immediately available ... In such cases, an endpoint SHOULD subtract such local delays from its RTT sample until the
 * handshake is confirmed." A packet held for its keys used to be processed at the time it was fed again, so the RTT sample of an
 * ACK in it included the wait. Its own acknowledgement counts from its arrival too: RFC 9000 section 13.2.5, "endpoints SHOULD
 * include buffering delays caused by unavailability of decryption keys" in the ACK Delay.
 */
@OptIn(ExperimentalKuicksilverApi::class)
class BufferedAckRttTest {
    /** Where the first short-header packet of [d] starts (after its coalesced long-header packets), or -1. */
    private fun shortPacketOffset(d: ByteArray): Int {
        var off = 0
        while (off < d.size) {
            val first = d[off].toInt() and 0xff
            if (first and 0x80 == 0) return off
            var p = off + 5
            p += 1 + (d[p].toInt() and 0xff) // DCID
            p += 1 + (d[p].toInt() and 0xff) // SCID
            if ((first shr 4) and 0x3 == 0) { // Initial: the token
                val (tokenLength, n) = varint(d, p)
                p += n + tokenLength.toInt()
            }
            val (length, n) = varint(d, p)
            off = p + n + length.toInt()
        }
        return -1
    }

    private fun varint(
        d: ByteArray,
        at: Int,
    ): Pair<Long, Int> {
        val size = 1 shl ((d[at].toInt() and 0xff) shr 6)
        var v = (d[at].toLong() and 0x3f)
        for (i in 1 until size) v = (v shl 8) or (d[at + i].toLong() and 0xff)
        return v to size
    }

    /**
     * [p] up to the server having processed a 1-RTT packet of the client that it held for [wait]: the packet arrived before the
     * client's Finished it was sent with.
     */
    private fun holdFor(
        p: CorePair,
        wait: Duration,
    ) {
        // the client's datagram with its Finished (Handshake) and a 1-RTT packet acknowledging the server's 0.5-RTT packets
        var found: Dgram? = null
        for (i in 0 until 50) {
            p.step()
            found = p.toServer.firstOrNull { shortPacketOffset(it.bytes) > 0 }
            if (found != null) break
            p.advance(5.milliseconds)
        }
        val d = assertNotNull(found, "the client coalesced a 1-RTT packet behind its Handshake packet")
        p.toServer.remove(d)
        val s = assertNotNull(p.server)
        val split = shortPacketOffset(d.bytes)
        val longPart = d.bytes.copyOf(maxOf(split, 1200)) // a datagram with a client Initial stays 1200 bytes long
        val shortPart = d.bytes.copyOfRange(split, d.bytes.size)
        // the 1-RTT packet arrives first: the server holds it until the client's Finished is verified (RFC 9001 section 5.7)
        p.advance(5.milliseconds)
        p.toServer.addFirst(Dgram(shortPart, CoreFixtures.clientAddr))
        p.step()
        assertTrue(s.receiver.bufferedCount > 0, "the 1-RTT packet waits for the handshake")
        // the Finished comes later
        p.advance(wait)
        p.toServer.addFirst(Dgram(longPart, CoreFixtures.clientAddr))
        p.step()
        assertTrue(s.receiver.bufferedCount == 0, "the held packet was processed")
    }

    @Test fun anAckHeldForItsKeysIsSampledAtItsArrival() {
        val p = CorePair()
        p.use { _ ->
            holdFor(p, 200.milliseconds)
            val s = p.server!!
            assertTrue(s.rtt.hasSample)
            assertTrue(s.rtt.latest < 200.milliseconds, "the wait for the handshake is not part of the RTT: ${s.rtt.latest}")
        }
    }

    /** The ACK of a held packet says how long the packet waited, and leaves max_ack_delay after its arrival at the latest. */
    @Test fun theAckOfAHeldPacketCountsFromItsArrival() {
        for (wait in listOf(200.milliseconds, 10.milliseconds)) {
            val delays = AckDelays()
            val p = CorePair(clientQuic = quicConfig { qlog = delays })
            p.use { _ ->
                holdFor(p, wait)
                assertTrue(p.runUntil(100.milliseconds) { delays.seen.isNotEmpty() }, "the server acknowledged the packet")
                val delay = delays.seen.first()
                assertTrue(delay in wait..maxOf(wait, 25.milliseconds), "held for $wait, ACK Delay $delay")
            }
        }
    }

    /**
     * RFC 9000 section 13.2.5: "endpoints SHOULD include buffering delays caused by unavailability of decryption keys, since these
     * delays can be large and are likely to be non-repeating." The ACK of a packet held until the handshake completed reports
     * the time since the packet arrived.
     */
    @Test fun theAckDelayOfAHeldPacketCountsFromItsArrival() {
        val p = CorePair()
        p.use { _ ->
            var finished: Dgram? = null
            for (i in 0 until 50) {
                p.step()
                finished = p.toServer.firstOrNull { shortPacketOffset(it.bytes) > 0 }
                if (finished != null) break
                p.advance(5.milliseconds)
            }
            val d = assertNotNull(finished, "the client coalesced a 1-RTT packet behind its Handshake packet")
            p.toServer.clear() // the client's Finished is late
            val id = p.client.openStream(true)
            p.client.writeStream(id, ByteArray(100), 0, 100, false)
            p.step()
            val request = p.toServer.single { shortPacketOffset(it.bytes) == 0 }
            p.toServer.clear()
            p.advance(5.milliseconds)
            p.toServer.add(request)
            p.step()
            val s = assertNotNull(p.server)
            assertTrue(s.receiver.bufferedCount > 0, "the 1-RTT packet waits for the handshake")
            p.toServer.clear()
            val acks = ArrayList<TestFrame.Ack>()
            p.filterToClient = { _, b ->
                val at = shortPacketOffset(b)
                if (at >= 0) nullOneRttFrames(b.copyOfRange(at, b.size))!!.filterIsInstance<TestFrame.Ack>().forEach { acks += it }
                true
            }
            p.advance(200.milliseconds)
            p.toServer.add(d)
            p.step()
            assertTrue(s.receiver.bufferedCount == 0, "the held packet was processed")
            val delay = assertNotNull(acks.firstOrNull(), "acknowledged as its key became available (section 13.2.1)").ackDelay
            assertEquals(200_000L, delay shl s.config.ackDelayExponent, "microseconds since the packet arrived")
        }
    }
}
