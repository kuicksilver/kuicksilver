// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client.h3

import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.native.SharedMap
import kotlin.time.Duration.Companion.minutes

/**
 * What the pool's QUIC setups learned about the addresses they went to, on one network: a new network gets a new instance
 * (RFC 8305 section 4: "This historical data MUST NOT be used across different network interfaces and SHOULD be flushed
 * whenever a device changes the network to which it is attached"), and a setup writes to the one it started with, so an
 * attempt that outlives a network change says nothing about the new network. Kept for setups with 0-RTT only ([H3Pool]).
 *
 * - [answers]: a QUIC handshake with the address completed. Only there may a resumed connection be handed out before its
 *   handshake completed: it ends the address race at once, and an address that never answers would hold every request on it.
 * - [silent]: an attempt got no packet from the address for a whole connection attempt delay while another address
 *   answered. RFC 6724 section 6, Rule 1 ("If DB is known to be unreachable ... prefer DA") puts it after the others for
 *   [SILENT_MILLIS]; it is still tried when they fail.
 */
internal class QuicReachability(
    private val clock: () -> Long,
) {
    /** An address: [answered] when its handshake completed, else until when it counts as silent. */
    private class Seen(
        val answered: Boolean,
        val silentUntil: Long = 0,
        /** Whether the connection handed out early last ended before its handshake completed; null: none is under way. */
        val earlyFailed: (() -> Boolean)? = null,
    )

    private val seen = SharedMap<TcpAddress, Seen>()

    private fun put(
        a: TcpAddress,
        s: Seen,
    ) = seen.update { m ->
        val next = LinkedHashMap(m)
        next.remove(a) // the latest last: the oldest is dropped first
        next[a] = s
        while (next.size > MAX_ADDRESSES) next.remove(next.keys.first())
        next
    }

    /** A QUIC handshake with [a] completed. */
    fun answered(a: TcpAddress) = put(a, Seen(answered = true))

    /**
     * A connection to [a] was handed out before its handshake completed. [failed] is asked by every later setup: a request
     * can see that connection fail, and the next one start, before a coroutine watching the handshake ran.
     */
    fun handedOutEarly(
        a: TcpAddress,
        failed: () -> Boolean,
    ) = put(a, Seen(answered = true, earlyFailed = failed))

    /** A connection to [a] that was handed out early failed its handshake: the next setup races it again. */
    fun failed(a: TcpAddress) = seen.update { if (it[a]?.answered == true) it - a else it }

    /** An attempt at [a] got no packet while another address answered. */
    fun wasSilent(a: TcpAddress) = put(a, Seen(answered = false, silentUntil = clock() + SILENT_MILLIS))

    /** Whether a handshake with [a] completed, and no later one failed. */
    fun answers(a: TcpAddress): Boolean = seen.load()[a]?.let { it.answered && it.earlyFailed?.invoke() != true } == true

    /** Whether [a] counts as unreachable now. */
    fun silent(a: TcpAddress): Boolean = seen.load()[a]?.let { !it.answered && it.silentUntil > clock() } == true

    companion object {
        /** How long a silent address goes last: as the first period of a broken alternative. */
        val SILENT_MILLIS: Long = 5.minutes.inWholeMilliseconds

        /** Addresses kept at most. */
        const val MAX_ADDRESSES: Int = 1024
    }
}
