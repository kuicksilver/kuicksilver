// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

/** A socket that can also receive on the calling thread, without suspending (the accelerated `ksl` socket). */
internal interface DirectReceive {
    /**
     * Fills free slots of [into] (from `count`) with the datagrams already queued, or with the first to arrive within [waitMs]
     * milliseconds (0: none waited for) and those queued behind it, blocking the calling thread meanwhile; 0 when none came or
     * the socket is closed.
     */
    fun receiveNow(
        into: PacketBatch,
        waitMs: Int,
    ): Int
}

/**
 * A socket that goes on with a batch after the system refused one of its datagrams and answers for that slot as for one it
 * sent: every socket of the library on the JVM, the accelerated one on Kotlin/Native, and a loop's view of any of them.
 */
internal interface RefusedSlots {
    /**
     * How many datagrams of the previous send, among those it answered for as sent, the system refused for good: too large, a
     * source address that left this host, a filter, no route. Slots skipped for want of DF ([DfFamilyRestricted]) are not among
     * them, nor is a full send buffer. 0 after a send that threw. The sender's thread only.
     */
    fun takeRefused(): Int
}

/**
 * A socket whose `send` never suspends (it is `trySend`) and that reports the datagrams the kernel refused: the
 * accelerated `ksl` socket, and a loop's view of one socket a group shares ([io.kuicksilver.quic.runtime.LoopInbox]). A loop
 * whose sockets are all of this kind flushes without a coroutine frame and takes the EMSGSIZE hints for DPLPMTUD.
 */
internal interface NonSuspendingSend : RefusedSlots {
    /** The length of the latest datagram the kernel refused as too large since the previous call, or 0; the sender's thread only. */
    fun takeEmsgsize(): Int

    /**
     * After a [takeRefused] above 0: the errno (Winsock code) to log, each distinct one once per socket, its views for other loops
     * included, a few per socket at most ([RefusalLog]); else 0 (logged already, or a datagram refused as too large, which DPLPMTUD
     * expects).
     */
    fun refusalToLog(): Int
}

/**
 * The accelerated socket itself, not a loop's view of it: its addresses carry no zone (scope id), so it can neither reach nor answer
 * an IPv6 link-local peer.
 */
internal interface ZonelessAddresses {
    /** Datagrams dropped so far because their source is link-local; any thread, the last value once the socket closed. */
    val linkLocalDropped: Long
}

/**
 * A socket the endpoint loop can empty without waiting before an idle timer closes a connection (RFC 9000 section 10.1: the
 * idle timer restarts "when a packet from its peer is received and processed successfully"): every socket of the library,
 * accelerated and portable, and a loop's view of a shared one. A caller's own [DatagramIo] without it is not emptied first.
 *
 * Both calls serve the loop's receiver ([io.kuicksilver.quic.runtime.BatchReceiver]); only it reads the socket, so the socket
 * keeps one reader at a time.
 */
internal interface QueuedReceive {
    /**
     * Fills free slots of [into] (from `count`) with the datagrams already queued, never waiting; 0 when none. On the receiving
     * coroutine's thread, and never while a [DatagramIo.receive] of this socket is in flight.
     */
    fun receiveQueued(into: PacketBatch): Int

    /**
     * Any thread: a [DatagramIo.receive] in flight returns soon, with what arrived meanwhile or with 0 datagrams (within one
     * wait slice of the blocking receive, at most 100 ms on the accelerated socket). A receive that starts later is not
     * affected.
     */
    fun interruptReceive()
}

/** A socket that queues ICMP Packet Too Big messages (Linux and Android with DF): the loop takes them as DPLPMTUD hints. */
internal interface PacketTooBigSource {
    /**
     * Hands [sink] the messages queued since the last call, at most [KslDatagramIo.PTB_PER_DRAIN]: the quoted start of our
     * datagram (valid for [sink]'s call only), its length, the datagram's destination and the MTU the message reports.
     * Spoofable hints the core validates (RFC 8899 section 4.6). One thread at a time.
     */
    fun drainPacketTooBig(sink: (quote: ByteArray, len: Int, dst: io.ktor.network.sockets.InetSocketAddress, mtu: Int) -> Unit)
}
