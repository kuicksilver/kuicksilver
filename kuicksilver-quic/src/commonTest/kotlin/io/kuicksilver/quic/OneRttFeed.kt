// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.native.toByteArray
import kotlin.test.assertTrue
import kotlin.time.Duration

/**
 * A client that obeys no congestion window and no pacer: it hands the server of a confirmed [CorePair] 1-RTT packets of its own making,
 * and nobody reads what the server sends.
 */
@OptIn(ExperimentalKuicksilverApi::class)
internal class OneRttFeed(
    private val p: CorePair,
) {
    private val server = p.server!!
    private val dcid: ByteArray
    private var pn = 100_000

    init {
        p.client.timers.keepAlivePending = true
        p.batch.clear()
        check(p.client.poll(p.batch, p.now) == 1)
        val b = p.batch.buffer(0).toByteArray(p.batch.length(0))
        check(b[0].toInt() and 0x80 == 0) { "a 1-RTT packet" }
        dcid = b.copyOfRange(1, 9)
    }

    /** Delivers one packet of [frames], with PADDING up to [size] bytes in all. */
    private fun deliver(
        frames: ByteArray,
        size: Int,
    ) {
        val number = ByteArray(4) { (pn ushr 8 * (3 - it)).toByte() }
        val head = byteArrayOf(0x43) + dcid + number // a short header, a four-byte packet number, key phase 0
        val padding = ByteArray(maxOf(0, size - head.size - frames.size - TAG))
        val d = head + frames + padding + ByteArray(TAG - 4) + number // NullCryptoProvider's tag is the packet number
        pn++
        if (size > 0) check(d.size == size)
        val b = PacketBuffer.of(d)
        try {
            server.handleDatagram(b, d.size, CoreFixtures.clientAddr, Ecn.NotEct, p.now)
        } finally {
            b.close()
        }
        do {
            p.batch.clear()
        } while (server.poll(p.batch, p.now) > 0)
    }

    /**
     * [count] packets, one every [gap], which the server takes, or refuses when they are to be [refused]; the number of the packet it
     * closed the connection at for its glitches, or null.
     */
    fun flood(
        count: Int,
        gap: Duration,
        size: Int = 0,
        frames: ByteArray,
        refused: Boolean = false,
    ): Int? {
        val before = server.stats.packetsReceived
        for (i in 1..count) {
            deliver(frames, size)
            p.drainEvents(server, p.serverEvents)
            p.closedReason(p.serverEvents)?.let {
                assertTrue(it.message!!.contains("excessive peer activity (0x"), it.message)
                return i
            }
            p.advance(gap)
        }
        check(server.stats.packetsReceived - before == if (refused) 0L else count.toLong()) { "every packet was taken" }
        return null
    }

    private companion object {
        const val TAG = 16
    }
}
