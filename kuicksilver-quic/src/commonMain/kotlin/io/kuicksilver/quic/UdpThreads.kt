// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlin.concurrent.Volatile

/**
 * The threads UDP sockets block on. They are views of `Dispatchers.IO` with limits of their own (`limitedParallelism`), so
 * they take threads from its pool but are not counted among its 64: an application that blocks all of those (server
 * handlers over JDBC, `runBlocking` in a coroutine on `Dispatchers.IO`) holds up no receive. A QUIC endpoint needs that:
 * its timers run on threads of their own too, so with the receive held back it would declare peers idle whose packets wait in
 * the kernel (RFC 9000 section 10.1).
 */
internal object UdpThreads {
    /** A thread for the receive of one socket that an endpoint reads: no other socket delays it either. */
    fun ofOneSocket(): CoroutineDispatcher = Dispatchers.IO.limitedParallelism(1, "ksl-udp-receive")

    /**
     * The threads every other socket receives on ([DatagramIo.open]), shared: a proxy may open one per tunnel, thousands of
     * them, and a thread for each would be its clients' to use up. Sockets in a [ReceiveGroup] wait on that group's instead.
     */
    val shared: CoroutineDispatcher = Dispatchers.IO.limitedParallelism(SHARED, "ksl-udp-receive-shared")

    /**
     * The threads of the selector a portable socket of Kotlin/Native waits on: its loop blocks one, the other is for what else
     * runs in the selector's scope.
     */
    fun ofOneSelector(): CoroutineDispatcher = Dispatchers.IO.limitedParallelism(2, "ksl-udp-selector")

    /** Where a portable socket waits, a moment at most, for room in a full send buffer. */
    val sends: CoroutineDispatcher = Dispatchers.IO.limitedParallelism(SHARED, "ksl-udp-send")

    /** As many as plain `Dispatchers.IO` has. */
    const val SHARED: Int = 64
}

/** A socket whose [DatagramIo.receive] blocks a thread: one of [UdpThreads.shared] until an endpoint takes the socket. */
internal abstract class BlockingReceive : DatagramIo {
    /** Where the blocking receive runs. */
    @Volatile
    internal var receiveThreads: CoroutineDispatcher = UdpThreads.shared
        private set

    /** An endpoint reads this socket from here on: its receive gets a thread of its own. Before the first receive; again changes nothing. */
    internal fun receiveOnOwnThread() {
        if (receiveThreads === UdpThreads.shared) receiveThreads = UdpThreads.ofOneSocket()
    }
}
