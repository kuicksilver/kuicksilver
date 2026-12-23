// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.kuicksilver.quic.QlogSink
import io.kuicksilver.quic.QlogTrace
import io.kuicksilver.tls.TlsRole
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds

/** The ACK Delay (RFC 9000 section 19.3) of every ACK frame in a 1-RTT packet that a connection traced here received, in order. */
internal class AckDelays : QlogSink {
    val seen = ArrayList<Duration>()

    override fun open(
        odcidHex: String,
        role: TlsRole,
    ): QlogTrace =
        object : QlogTrace {
            override fun write(record: String) {
                if ("\"transport:packet_received\"" !in record || "\"packet_type\":\"1RTT\"" !in record) return
                for (m in DELAY.findAll(record)) seen += m.groupValues[1].toDouble().milliseconds
            }

            override fun close() {}
        }

    private companion object {
        val DELAY = Regex("\"ack_delay\":([0-9.]+)")
    }
}
