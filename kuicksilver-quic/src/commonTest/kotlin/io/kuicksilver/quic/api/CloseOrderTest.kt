// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.api

import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.native.PacketBuffer
import io.kuicksilver.native.of
import io.kuicksilver.quic.ConnectionInfo
import io.kuicksilver.quic.ConnectionListener
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TestFrame
import io.kuicksilver.quic.nullOneRttFrames
import io.kuicksilver.quic.wire.PacketHeaderCodec
import io.kuicksilver.quic.wire.PacketHeaderView
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A local close puts CONNECTION_CLOSE on the wire before the runtime turns to the application side of the end (failing the
 * streams, waking the waiters, the listener's onClosed): none of that delays the frame (re-review 2026-10-28, a 4-10 ms gap
 * between close() and the frame on the JVM client).
 */
@OptIn(ExperimentalKuicksilverApi::class, DelicateKuicksilverApi::class)
class CloseOrderTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * Whether the 1-RTT packet of [datagram] has a CONNECTION_CLOSE. A client whose handshake is not confirmed yet sends the
     * close in a Handshake packet too, in front of it (RFC 9000 section 10.2.3).
     */
    private fun carriesClose(datagram: ByteArray): Boolean {
        val b = PacketBuffer.of(datagram)
        try {
            val view = PacketHeaderView()
            var off = 0
            while (off < datagram.size && datagram[off].toInt() and 0x80 != 0) {
                if (!PacketHeaderCodec.parse(b, off, datagram.size, 8, view)) return false
                off = view.packetEnd
            }
            if (off >= datagram.size) return false
            return nullOneRttFrames(datagram.copyOfRange(off, datagram.size)).orEmpty().any { it is TestFrame.ConnectionClose }
        } finally {
            b.close()
        }
    }

    @Test fun connectionCloseIsSentBeforeTheApplicationHearsOfTheClose() =
        runBlocking {
            val sentFirst = CompletableDeferred<Boolean>()
            var onTheWire = false // set and read on the client's loop
            val listener =
                object : ConnectionListener {
                    override fun onClosed(
                        connection: ConnectionInfo,
                        reason: QuicException.ConnectionLost,
                    ) {
                        // on the loop, inside the flush that handles the close
                        sentFirst.complete(onTheWire)
                    }
                }
            ApiPair.open(clientListener = listener).use { p ->
                withTimeout(20.seconds) {
                    val (c, s) = p.connect()
                    p.net.lose = { from, _, bytes ->
                        if (from == p.clientIo.localAddress && carriesClose(bytes)) {
                            onTheWire = true
                        }
                        false
                    }
                    c.close(0x42, "done")
                    assertTrue(sentFirst.await(), "the socket had taken CONNECTION_CLOSE when onClosed ran")
                    s.close()
                }
            }
        }
}
