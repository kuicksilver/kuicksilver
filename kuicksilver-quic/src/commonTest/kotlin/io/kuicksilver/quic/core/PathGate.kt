// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.core

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.quic.ConnectionCore
import io.kuicksilver.quic.PathId

/**
 * What `PacketReceiver.processPacket` does with the path of an authenticated 1-RTT packet [pn] from [from] on [socket], for the tests
 * that drive a core's paths without packets: the gate before the frames ([admitsPacketFrom]: the path of a new address is made there,
 * or the packet refused), then the path's part after them ([onPathPacket]). False when the packet was refused.
 */
internal fun ConnectionCore.pathPacket(
    socket: PathId,
    from: InetSocketAddress,
    pn: Long,
    nonProbing: Boolean,
    datagramBytes: Int,
): Boolean {
    if (!admitsPacketFrom(socket, from, pn, datagramBytes)) return false
    onPathPacket(socket, from, pn, nonProbing)
    if (gatePath != null) settleAdmitted() // the receiver's end of the packet
    return true
}

/**
 * A PATH_CHALLENGE [data] in a packet [pn] from [from] on [socket], as the receiver handles it: the gate, then the frame. The default
 * number is no higher than the largest non-probing one (a probe, which frees a slot only from a validation silent for long). False
 * when the packet was refused.
 */
internal fun ConnectionCore.pathChallenge(
    data: Long,
    socket: PathId,
    from: InetSocketAddress,
    datagramBytes: Int,
    pn: Long = largestNonProbingPn,
): Boolean {
    if (!admitsPacketFrom(socket, from, pn, datagramBytes)) return false
    onPathChallenge(data, socket, from)
    if (gatePath != null) settleAdmitted() // the receiver's end of the packet
    return true
}
