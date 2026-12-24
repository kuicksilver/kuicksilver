// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.wire

import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.quic.ipLiteral
import io.kuicksilver.tls.TlsRole
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class TransportParametersTest {
    private fun raw(vararg params: Pair<Long, ByteArray>): ByteArray {
        val b = PacketBuffer.allocate(4096)
        try {
            val w = WireWriter(b, 0, b.capacity)
            for ((id, v) in params) {
                w.varint(id)
                w.varint(v.size.toLong())
                w.bytes(v)
            }
            return ByteArray(w.pos).also { b.copyTo(it, 0, 0, w.pos) }
        } finally {
            b.close()
        }
    }

    private fun vi(v: Long): ByteArray {
        val b = PacketBuffer.allocate(8)
        try {
            val n = VarInt.write(b, 0, v)
            return ByteArray(n).also { b.copyTo(it, 0, 0, n) }
        } finally {
            b.close()
        }
    }

    private fun expect(
        code: Long,
        bytes: ByteArray,
        sender: TlsRole = TlsRole.Server,
    ) {
        val e = assertFailsWith<QuicWireException> { TransportParametersCodec.decode(bytes, sender) }
        assertEquals(code, e.code)
    }

    @Test fun rfcDefaultsWhenAbsent() {
        val tp = TransportParametersCodec.decode(raw(), TlsRole.Server)
        assertEquals(65527L, tp.maxUdpPayloadSize)
        assertEquals(3, tp.ackDelayExponent)
        assertEquals(25L, tp.maxAckDelayMs)
        assertEquals(2L, tp.activeConnectionIdLimit)
        assertEquals(0L, tp.maxIdleTimeoutMs)
        assertEquals(0L, tp.initialMaxData)
        assertFalse(tp.disableActiveMigration)
        assertNull(tp.availableVersions)
        assertEquals(0L, tp.maxDatagramFrameSize)
    }

    /**
     * 300 random parameter sets per role survive encode and decode. A plain seeded loop rather than Kotest's checkAll:
     * Android 7.0's ART aborted the test process in its garbage collector on proptest's frame ("Found invalid root",
     * CI emulator API 24), a runtime bug no change to the codec could avoid.
     */
    @Test fun roundTripAllParameters() {
        val rnd = kotlin.random.Random(0x7E5E_A11L)

        fun varint() = rnd.nextLong(0L, VarInt.MAX + 1)
        for (iteration in 0 until 300) {
            for (server in listOf(false, true)) {
                val tp = TransportParameters()
                val cid = { rnd.nextBytes(rnd.nextInt(0, 21)) }
                tp.initialSourceConnectionId = ConnectionId(cid())
                if (server) {
                    tp.originalDestinationConnectionId = ConnectionId(cid())
                    tp.retrySourceConnectionId = ConnectionId(cid())
                    tp.statelessResetToken =
                        rnd.nextBytes(16)
                    tp.preferredAddressPresent = false
                }
                tp.maxIdleTimeoutMs = varint()
                tp.maxUdpPayloadSize = rnd.nextLong(1200L, 65528L)
                tp.initialMaxData =
                    varint()
                tp.initialMaxStreamDataBidiLocal = varint()
                tp.initialMaxStreamDataBidiRemote = varint()
                tp.initialMaxStreamDataUni =
                    varint()
                tp.initialMaxStreamsBidi = rnd.nextLong(0L, (1L shl 60) + 1)
                tp.initialMaxStreamsUni = rnd.nextLong(0L, (1L shl 60) + 1)
                tp.ackDelayExponent =
                    rnd.nextInt(0, 21)
                tp.maxAckDelayMs = rnd.nextLong(0L, 16384L)
                tp.disableActiveMigration = rnd.nextBoolean()
                tp.activeConnectionIdLimit =
                    rnd.nextLong(2L, 101L)
                tp.maxDatagramFrameSize = varint()
                tp.greaseQuicBit = rnd.nextBoolean()
                tp.resetStreamAt = rnd.nextBoolean()
                if (rnd.nextBoolean()) {
                    tp.chosenVersion = 1
                    tp.availableVersions = intArrayOf(1, 0x6b3343cf)
                }
                val role = if (server) TlsRole.Server else TlsRole.Client
                val back = TransportParametersCodec.decode(TransportParametersCodec.encode(tp, role, 27), role)
                assertEquals(tp.initialSourceConnectionId, back.initialSourceConnectionId)
                assertEquals(tp.originalDestinationConnectionId, back.originalDestinationConnectionId)
                assertEquals(tp.retrySourceConnectionId, back.retrySourceConnectionId)
                assertContentEquals(tp.statelessResetToken, back.statelessResetToken)
                assertEquals(tp.maxIdleTimeoutMs, back.maxIdleTimeoutMs)
                assertEquals(tp.maxUdpPayloadSize, back.maxUdpPayloadSize)
                assertEquals(tp.initialMaxData, back.initialMaxData)
                assertEquals(tp.initialMaxStreamDataBidiLocal, back.initialMaxStreamDataBidiLocal)
                assertEquals(tp.initialMaxStreamDataBidiRemote, back.initialMaxStreamDataBidiRemote)
                assertEquals(tp.initialMaxStreamDataUni, back.initialMaxStreamDataUni)
                assertEquals(tp.initialMaxStreamsBidi, back.initialMaxStreamsBidi)
                assertEquals(tp.initialMaxStreamsUni, back.initialMaxStreamsUni)
                assertEquals(tp.ackDelayExponent, back.ackDelayExponent)
                assertEquals(tp.maxAckDelayMs, back.maxAckDelayMs)
                assertEquals(tp.disableActiveMigration, back.disableActiveMigration)
                assertEquals(tp.activeConnectionIdLimit, back.activeConnectionIdLimit)
                assertEquals(tp.maxDatagramFrameSize, back.maxDatagramFrameSize)
                assertEquals(tp.greaseQuicBit, back.greaseQuicBit)
                assertEquals(tp.resetStreamAt, back.resetStreamAt)
                assertEquals(tp.chosenVersion, back.chosenVersion)
                assertEquals(tp.availableVersions?.toList(), back.availableVersions?.toList())
            }
        }
    }

    /**
     * Found by the `rememberedTicket` fuzz target: a server may list many versions in version_information (the decoder takes
     * any multiple of 4 bytes), and encoding such parameters again overflowed the encoder's fixed 1024-byte buffer.
     */
    @Test fun negative_manyAvailableVersionsEncodeAgain() {
        val tp = TransportParameters()
        tp.chosenVersion = 1
        tp.availableVersions = IntArray(300) { it + 1 }
        val back = TransportParametersCodec.decode(TransportParametersCodec.encode(tp, TlsRole.Server, 27), TlsRole.Server)
        assertEquals(tp.availableVersions?.toList(), back.availableVersions?.toList())
    }

    @Test fun negative_duplicateTransportParameter() = expect(0x08, raw(0x01L to vi(10), 0x01L to vi(20)))

    @Test fun serverOnlyParametersFromClientRejected() {
        expect(0x08, raw(0x00L to ByteArray(8)), TlsRole.Client)
        expect(0x08, raw(0x02L to ByteArray(16)), TlsRole.Client)
        // a preferred_address nothing is wrong with (section 18.2): 10.0.0.3:4433, no IPv6 address, an 8-byte ID, its token
        val preferred = byteArrayOf(10, 0, 0, 3, 0x11, 0x51) + ByteArray(18) + byteArrayOf(8) + ByteArray(8) { 5 } + ByteArray(16) { 6 }
        val sent = raw(0x0dL to preferred)
        assertEquals(4433, TransportParametersCodec.decode(sent, TlsRole.Server).preferredIpv4?.port, "from a server it is taken")
        expect(0x08, sent, TlsRole.Client)
        expect(0x08, raw(0x10L to ByteArray(4)), TlsRole.Client)
    }

    @Test fun maxUdpPayloadBelow1200Rejected() = expect(0x08, raw(0x03L to vi(1199)))

    @Test fun ackDelayExponentAbove20Rejected() = expect(0x08, raw(0x0aL to vi(21)))

    @Test fun maxAckDelayAtLeast2Pow14Rejected() = expect(0x08, raw(0x0bL to vi(16384)))

    @Test fun activeConnectionIdLimitBelow2Rejected() = expect(0x08, raw(0x0eL to vi(1)))

    @Test fun maxStreamsAbove2Pow60Rejected() {
        expect(0x08, raw(0x08L to vi((1L shl 60) + 1)))
        expect(
            0x08,
            raw(0x09L to vi((1L shl 60) + 1)),
        )
    }

    @Test fun statelessResetTokenNot16BytesRejected() = expect(0x08, raw(0x02L to ByteArray(15)))

    @Test fun greaseQuicBitWithValueRejected() = expect(0x08, raw(0x2ab2L to byteArrayOf(1)))

    /** draft-ietf-quic-reliable-stream-reset-11 section 3: 0x1d; the earlier drafts' 0x17f7586d2cb571 (quic-go sends both) is accepted too. */
    @Test fun resetStreamAtBothCodepoints() {
        for (id in listOf(0x1dL, 0x17f7586d2cb571L)) {
            assertTrue(TransportParametersCodec.decode(raw(id to ByteArray(0)), TlsRole.Server).resetStreamAt, "0x${id.toString(16)}")
            expect(0x08, raw(id to byteArrayOf(1)))
        }
        val tp = TransportParameters().also { it.resetStreamAt = true }
        val sent = TransportParametersCodec.encode(tp, TlsRole.Client, 27)
        // both go out, as quic-go sends them: 0x1d, and the old one for implementations of the earlier drafts
        assertTrue(TransportParametersCodec.decode(sent, TlsRole.Client).resetStreamAt)
        assertTrue(sent.toList().windowed(2).any { it == listOf(0x1d.toByte(), 0.toByte()) })
        // 0x17f7586d2cb571 as an 8-byte varint, then the empty length
        val legacy = listOf(0xc0, 0x17, 0xf7, 0x58, 0x6d, 0x2c, 0xb5, 0x71, 0x00).map { it.toByte() }
        assertTrue(sent.toList().windowed(legacy.size).any { it == legacy }, "the old codepoint is sent too")
    }

    @Test fun reservedParametersIgnored() {
        val tp = TransportParametersCodec.decode(raw(182L to byteArrayOf(1, 2, 3), 0x04L to vi(5)), TlsRole.Server)
        assertEquals(5L, tp.initialMaxData)
    }

    @Test fun truncatedValueRejected() = expect(0x08, raw(0x04L to vi(5)).dropLast(1).toByteArray())

    @Test fun negative_preferredAddressIgnored() {
        val pa = ByteArray(4 + 2 + 16 + 2 + 1 + 8 + 16).also { it[24] = 8 }
        for (i in 0 until 8) pa[25 + i] = (i + 1).toByte()
        pa[25 + 8] = 0x5a
        val tp = TransportParametersCodec.decode(raw(0x0dL to pa), TlsRole.Server)
        assertTrue(tp.preferredAddressPresent)
        assertEquals(ConnectionId(ByteArray(8) { (it + 1).toByte() }), tp.preferredAddressCid, "the sequence-1 ID is kept")
        assertEquals(0x5a.toByte(), tp.preferredAddressToken!![0])
    }

    /** Review finding 14, RFC 9000 section 18.2: "a server MUST NOT include a zero-length connection ID in this transport parameter." */
    @Test fun negative_preferredAddressWithZeroLengthCid() = expect(0x08, raw(0x0dL to ByteArray(41)))

    /** Review finding 14: the Connection ID Length must agree with the parameter's length (and stay within 20 bytes). */
    @Test fun negative_preferredAddressLengthMismatch() {
        expect(0x08, raw(0x0dL to ByteArray(4 + 2 + 16 + 2 + 1 + 8 + 16).also { it[24] = 9 }))
        expect(0x08, raw(0x0dL to ByteArray(4 + 2 + 16 + 2 + 1 + 21 + 16).also { it[24] = 21 }))
    }

    /** Review finding 14, RFC 9000 section 18.2: "A server that chooses a zero-length connection ID MUST NOT provide a preferred address." */
    @Test fun negative_preferredAddressFromZeroLengthCidServer() =
        expect(0x08, raw(0x0fL to ByteArray(0), 0x0dL to ByteArray(4 + 2 + 16 + 2 + 1 + 8 + 16).also { it[24] = 8 }))

    @Test fun preferredAddressRoundTrip() {
        val tp = TransportParameters()
        tp.preferredAddressPresent = true
        tp.preferredIpv4 =
            io.ktor.network.sockets
                .InetSocketAddress("193.167.100.100", 4433)
        tp.preferredIpv6 =
            io.ktor.network.sockets
                .InetSocketAddress("fd00:cafe:cafe:100::100", 4433)
        tp.preferredAddressCid = ConnectionId(ByteArray(8) { (it + 1).toByte() })
        tp.preferredAddressToken = ByteArray(16) { 0x5a }
        val back = TransportParametersCodec.decode(TransportParametersCodec.encode(tp, TlsRole.Server, 27), TlsRole.Server)
        assertTrue(back.preferredAddressPresent)
        assertEquals("193.167.100.100", back.preferredIpv4!!.ipLiteral())
        assertEquals(4433, back.preferredIpv4!!.port)
        assertEquals("fd00:cafe:cafe:100::100", back.preferredIpv6!!.ipLiteral())
        assertEquals(4433, back.preferredIpv6!!.port)
        assertEquals(tp.preferredAddressCid, back.preferredAddressCid)
        assertTrue(tp.preferredAddressToken!!.contentEquals(back.preferredAddressToken!!))
    }

    /**
     * Fuzz finding (quic.transportParameters, 2026-12-04): an IPv4-mapped address in the IPv6 field read as IPv4 on the JVM, and
     * encoding the parameters again failed. It names no IPv6 address (RFC 4291 section 2.5.5.2), so it counts as absent, as zeros
     * do, on every platform; the IPv4 field and the rest of the parameter are kept.
     */
    @Test fun negative_v4MappedInTheIpv6FieldIsAbsent() {
        val pa = ByteArray(4 + 2 + 16 + 2 + 1 + 8 + 16).also { it[24] = 8 }
        byteArrayOf(192.toByte(), 0, 2, 1).copyInto(pa, 0)
        pa[5] = 0x01
        pa[16] = 0xff.toByte()
        pa[17] = 0xff.toByte()
        byteArrayOf(198.toByte(), 51, 100, 7).copyInto(pa, 18)
        pa[23] = 0x02
        for (i in 0 until 8) pa[25 + i] = (i + 1).toByte()
        val tp = TransportParametersCodec.decode(raw(0x0dL to pa), TlsRole.Server)
        assertTrue(tp.preferredAddressPresent)
        assertEquals(null, tp.preferredIpv6, "::ffff:198.51.100.7 is no IPv6 address")
        assertEquals("192.0.2.1", tp.preferredIpv4!!.ipLiteral())
        val back = TransportParametersCodec.decode(TransportParametersCodec.encode(tp, TlsRole.Server, 27), TlsRole.Server)
        assertEquals(null, back.preferredIpv6)
        assertEquals("192.0.2.1", back.preferredIpv4!!.ipLiteral())
        assertEquals(tp.preferredAddressCid, back.preferredAddressCid)
    }

    @Test fun zeroFamilyIsAbsent() {
        // RFC 9000 section 18.2: a family the server does not offer is all zeros; zero address with a port, or a port 0, is no address either
        val pa = ByteArray(4 + 2 + 16 + 2 + 1 + 8 + 16).also { it[24] = 8 }
        pa[4] = 0x11
        pa[5] = 0x51 // 0.0.0.0:4433
        for (i in 6 until 22) pa[i] = 0x20 // an IPv6 address
        val tp = TransportParametersCodec.decode(raw(0x0dL to pa), TlsRole.Server)
        assertEquals(null, tp.preferredIpv4, "0.0.0.0 is no address")
        assertEquals(null, tp.preferredIpv6, "port 0 is no address")
        assertTrue(tp.preferredAddressPresent)
    }
}
