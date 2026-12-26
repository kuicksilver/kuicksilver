// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/**
 * The errnos of one UDP socket's refused datagrams that were logged, shared by its views for other loops
 * ([KslDatagramIo.sender]): one line per distinct errno, so that an early refusal of one destination (a port the firewall
 * closes, an ICMP error about one peer) does not keep a later cause, such as an address that left the host, out of the log.
 * At most [MAX] lines per socket. Any thread.
 */
@OptIn(ExperimentalAtomicApi::class)
internal class RefusalLog {
    /** Replaced as a whole, never written after it is published. */
    private val logged = AtomicReference(IntArray(0))

    /** Whether to log [errno] now: the first time for this socket, for the first [MAX] distinct ones. */
    fun first(errno: Int): Boolean {
        while (true) {
            val now = logged.load()
            if (now.size >= MAX || now.contains(errno)) return false
            if (logged.compareAndSet(now, now + errno)) return true
        }
    }

    companion object {
        /** Distinct errnos logged per socket at most: more than the causes the guide names, still a handful of lines. */
        const val MAX = 8
    }
}
