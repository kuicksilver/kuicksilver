// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class)

package io.kuicksilver.quic.core

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.CongestionController
import io.kuicksilver.quic.ConnectionState
import io.kuicksilver.quic.CorePair
import io.kuicksilver.quic.LeakTrackingCrypto
import io.kuicksilver.quic.NewReno
import io.kuicksilver.quic.PacketBatch
import io.kuicksilver.quic.StreamPriority
import io.kuicksilver.quic.TimeMark
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.tls.KslQuicCrypto
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** What a loop of one's own may do after a callback of its configuration threw out of a call of the core. */
class ThrowingCallbackTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val failure = IllegalStateException("the controller's own bug")

    private class Faulty(
        private val inner: CongestionController,
        private val failure: Throwable,
        private val armed: () -> String?,
    ) : CongestionController by inner {
        override fun onPacketSent(
            now: TimeMark,
            bytes: Int,
        ) {
            if (armed() == "sent") throw failure
            inner.onPacketSent(now, bytes)
        }

        override fun onRttSample(
            now: TimeMark,
            latest: kotlin.time.Duration,
            min: kotlin.time.Duration,
        ) {
            if (armed() == "rtt") throw failure
            inner.onRttSample(now, latest, min)
        }
    }

    /** The exception reaches the caller of the core's call; close() still ends the connection, and release() frees it. */
    @Test fun negative_aThrowingControllerLeavesAConnectionThatCanBeEnded() {
        for (where in listOf("sent", "rtt")) {
            for (closeFirst in listOf(true, false)) {
                var armed: String? = null
                val crypto = LeakTrackingCrypto(KslQuicCrypto)
                val quic = quicConfig { congestionController = { Faulty(NewReno(), failure) { armed } } }
                CorePair(clientQuic = quic, crypto = crypto).use { p ->
                    assertTrue(p.handshake())
                    p.runUntil { p.client.state == ConnectionState.Confirmed }
                    val id = p.client.openStream(bidi = true, StreamPriority.Default)
                    p.client.writeStream(id, ByteArray(3000), 0, 3000, fin = false)
                    armed = where
                    val e = assertFailsWith<IllegalStateException>("$where") { p.runUntil { false } }
                    assertSame(failure, e)
                    armed = null
                    if (closeFirst) {
                        p.client.close(0, "", p.now)
                        PacketBatch(4).use { assertTrue(p.client.poll(it, p.now) > 0, "the CONNECTION_CLOSE goes out") }
                        while (p.client.state != ConnectionState.Closed) p.client.onTimeout(p.client.nextTimeoutOrNever())
                    } else {
                        p.client.release()
                    }
                    assertEquals(emptyList(), crypto.live.filter { "Client" in it })
                }
            }
        }
    }
}
