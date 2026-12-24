// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.endpoint

import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.toByteArray
import io.kuicksilver.quic.NullCryptoProvider
import io.kuicksilver.quic.VersionProfile
import io.kuicksilver.quic.crypto.PacketProtection
import io.kuicksilver.quic.wire.ConnectionId
import io.kuicksilver.quic.wire.PacketHeaderCodec
import io.kuicksilver.quic.wire.PacketType
import io.kuicksilver.quic.wire.VarInt
import io.kuicksilver.quic.wire.WireWriter
import io.kuicksilver.tls.TlsRole

/**
 * A client's Initial of exactly [size] bytes to [dcid], a PING and PADDING, sealed (null crypto) with the keys of that very
 * ID: a datagram that parses and opens, so a server that drops it drops it for its size or its ID.
 */
internal fun wellFormedInitial(
    dcid: ByteArray,
    size: Int = 1200,
): ByteArray {
    val (read, write) = NullCryptoProvider.initialProtectors(dcid, VersionProfile.V1.version, TlsRole.Client)
    val buf = PacketBuffer.allocate(size)
    try {
        val w = WireWriter(buf, 0, buf.capacity)
        val scid = ConnectionId(ByteArray(8) { it.toByte() })
        val lengthAt = PacketHeaderCodec.writeLong(w, VersionProfile.V1, PacketType.Initial, ConnectionId(dcid), scid, null, PN, false)
        val pnAt = w.pos
        VarInt.writeFixed(buf, lengthAt, (size - pnAt).toLong(), 2)
        w.zero(PN)
        w.bytes(byteArrayOf(0x01)) // PING
        w.zero(size - TAG - w.pos)
        check(PacketProtection.protect(buf, 0, pnAt, PN, w.pos, 0, write, ByteArray(5)) == size)
        return buf.toByteArray(size)
    } finally {
        buf.close()
        read.close()
        write.close()
    }
}

private const val PN = 2
private const val TAG = 16
