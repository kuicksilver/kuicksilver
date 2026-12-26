// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

/** A [io.kuicksilver.quic.DatagramSender] that knows how much it has queued ([PacketBuilder.fillsWindow]); of another one a single datagram counts. */
internal interface DatagramBacklog {
    /** The payload bytes of the datagrams queued. */
    val queuedDatagramBytes: Long
}
