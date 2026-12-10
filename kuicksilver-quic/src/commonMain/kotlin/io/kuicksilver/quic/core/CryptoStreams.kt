// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.quic.QuicLimits
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.stream.RangeBudget
import io.kuicksilver.quic.stream.Reassembler
import io.kuicksilver.quic.stream.SendStream
import io.kuicksilver.quic.wire.QuicWireException

/**
 * CRYPTO data per encryption level (RFC 9000 section 7.5): a send queue with retransmission and an ordered receive
 * buffer capped at [outOfOrderCap] bytes per level and, after the handshake, at [postHandshakeCap] bytes TLS has not read
 * (section 7.5: CRYPTO_BUFFER_EXCEEDED when the endpoint "is unable to buffer all data in a CRYPTO frame"; data TLS read and
 * retransmissions of it cost nothing, so a long-lived connection may receive any number of NewSessionTickets). The stream of
 * a level ends at [levelCap] bytes (Initial and Handshake: as ngtcp2's absolute CRYPTO offset limits) and is sealed once TLS
 * reads a higher level (RFC 9001 section 4.1.3).
 */
internal class CryptoStreams(
    private val outOfOrderCap: Int,
    private val postHandshakeCap: Int,
    private val levelCap: LongArray,
) {
    constructor(limits: QuicLimits) : this(
        limits.cryptoOutOfOrderPerLevel,
        limits.cryptoPostHandshake,
        longArrayOf(limits.cryptoInitialMax, 0, limits.cryptoHandshakeMax, Long.MAX_VALUE),
    )

    val send: Array<SendStream> = Array(4) { SendStream(it.toLong(), StreamPriority.Default) }
    private val budget = RangeBudget(Int.MAX_VALUE)
    private val recv = Array(4) { Reassembler(1024, budget) }
    private val received = LongArray(4)
    private val sealed = BooleanArray(4)

    // grown to what a level delivers at once, at most MAX_SCRATCH (a ClientHello or a server flight is 1-3 KiB; 16 KiB up front
    // per connection was a seventh of what a handshake allocated, P.3)
    private var scratch = ByteArray(0)

    /**
     * True when all of a CRYPTO frame's [len] bytes at [offset] were received before, in order (a retransmission of data
     * already handed to TLS): the peer sent again what it believes was lost or unanswered.
     */
    fun isRetransmission(
        level: Int,
        offset: Long,
        len: Int,
    ): Boolean = len > 0 && offset + len <= (if (sealed[level]) received[level] else recv[level].readOffset)

    /**
     * Buffers received CRYPTO bytes; refuses before copying when they would exceed the caps. At a sealed level, data within what
     * was already received is a retransmission and is dropped; data past it is a PROTOCOL_VIOLATION (RFC 9001 section 4.1.3:
     * otherwise a peer could keep feeding a level TLS never reads again).
     */
    fun onData(
        level: Int,
        offset: Long,
        data: PacketBuffer,
        off: Int,
        len: Int,
        handshakeDone: Boolean,
    ) {
        val end = offset + len
        if (sealed[level]) {
            if (end > received[level]) {
                throw QuicWireException(TransportError.PROTOCOL_VIOLATION, 0x06, "CRYPTO data past the end of a previous encryption level")
            }
            return
        }
        if (end > levelCap[level]) {
            throw QuicWireException(
                TransportError.CRYPTO_BUFFER_EXCEEDED,
                0x06,
                "CRYPTO data beyond ${levelCap[level]} bytes at level $level",
            )
        }
        val r = recv[level]
        // after the handshake the smaller of the two caps (both on bytes TLS has not read: section 7.5)
        val cap = if (handshakeDone && level == 3) minOf(outOfOrderCap, postHandshakeCap) else outOfOrderCap
        if (end >
            r.readOffset + cap
        ) {
            throw QuicWireException(TransportError.CRYPTO_BUFFER_EXCEEDED, 0x06, "CRYPTO data beyond the $cap-byte buffer")
        }
        r.insert(offset, data, off, len) // may refuse the frame (ReassemblyFull): nothing below is counted for a dropped packet
        if (end > received[level]) received[level] = end
    }

    /**
     * Seals [level] once TLS reads a higher one (RFC 9001 section 4.1.3): data still waiting for a gap to fill is data TLS will
     * never consume, a PROTOCOL_VIOLATION.
     */
    fun seal(level: Int) {
        if (sealed[level]) return
        sealed[level] = true
        if (recv[level].bufferedBytes > 0) {
            throw QuicWireException(TransportError.PROTOCOL_VIOLATION, 0x06, "CRYPTO data left unconsumed at a previous encryption level")
        }
        recv[level].clear()
    }

    fun isSealed(level: Int): Boolean = sealed[level]

    /** Hands every contiguous byte of [level] to [sink]; returns true when something was delivered. */
    fun deliver(
        level: Int,
        sink: (ByteArray, Int) -> Unit,
    ): Boolean {
        var any = false
        val r = recv[level]
        while (true) {
            val readable = minOf(r.readable, MAX_SCRATCH)
            if (readable == 0) break
            if (scratch.size < readable) scratch = ByteArray(maxOf(readable, minOf(2 * scratch.size, MAX_SCRATCH)))
            val n = r.read(scratch, 0, scratch.size)
            if (n == 0) break
            sink(scratch, n)
            any = true
        }
        return any
    }

    fun discard(level: Int) {
        recv[level].clear()
    }

    /** CRYPTO bytes buffered out of order over all levels (admission's handshake-buffer accounting). */
    val bufferedBytes: Long get() {
        var n = 0L
        for (r in recv) n += r.bufferedBytes
        return n
    }

    private companion object {
        /** The most CRYPTO bytes handed to TLS in one call. */
        const val MAX_SCRATCH = 16384
    }
}
