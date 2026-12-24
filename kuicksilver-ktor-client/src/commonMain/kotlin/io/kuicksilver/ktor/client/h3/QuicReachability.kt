// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client.h3

import io.kuicksilver.ktor.client.ExpiryClock
import io.kuicksilver.ktor.network.AddressResolution
import io.kuicksilver.ktor.network.DestinationSort
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.ktor.network.interleaveFamilies
import io.kuicksilver.native.SharedMap
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes

/**
 * An address as a setup reaches it: [source] is the local address the system sends from to it. It belongs to an interface,
 * so what is known of a path says nothing about the same address through another interface.
 */
internal data class QuicPath(
    val address: TcpAddress,
    val source: TcpAddress,
)

/**
 * How long what a completed handshake said of a path is used: 1 hour. RFC 8305 section 4 has the history flushed "whenever a
 * device changes the network to which it is attached", and an engine without a source of networks is not told; the source
 * address of a [QuicPath] does not show every change either (two home networks often hand out the same one). The limit
 * ends what neither shows. The RFC names no value. An address that no longer answers costs its first setup a failure and a
 * fallback, a forgotten one costs one handshake without 0-RTT, and each new connection to it starts the hour again: long
 * beside the pauses of a client in use, short beside the 7 days a session ticket may live.
 */
internal val PATH_HISTORY_MILLIS: Long = 1.hours.inWholeMilliseconds

/**
 * What the pool's QUIC setups learned about the addresses they went to. RFC 8305 section 4: "This historical data MUST NOT
 * be used across different network interfaces and SHOULD be flushed whenever a device changes the network to which it is
 * attached". It is kept by [QuicPath], so an address reached from another source is a new one whether or not the engine is
 * told of networks; and a new network, when it is told, gets a new instance: a setup writes to the one it started with, so
 * an attempt that outlives the change says nothing about the new network, and reads nothing of the old one any more
 * ([end]). Nothing is kept without end either, told of networks or not. Kept for clients with 0-RTT only ([H3Pool]).
 *
 * - [answers]: a QUIC handshake with the address completed, within [PATH_HISTORY_MILLIS]. Only there may a resumed
 *   connection be handed out before its handshake completed: it ends the address race at once, and an address that never
 *   answers would hold every request on it.
 * - [silent]: an attempt got no packet from the address for a whole connection attempt delay while another address
 *   answered. RFC 6724 section 6, Rule 1 ("If DB is known to be unreachable ... prefer DA") puts it after the others for
 *   [SILENT_MILLIS]; it is still tried when they fail.
 */
internal class QuicReachability(
    private val clock: ExpiryClock,
) {
    /** A path: [answered] when its handshake completed, else it was silent; [at]: when that was seen last. */
    private class Seen(
        val answered: Boolean,
        val at: ExpiryClock.Mark,
        /** The connections handed out early whose handshakes are not known to be over. */
        val early: List<Early> = emptyList(),
    )

    /** A connection handed out before its handshake completed; [failed]: whether it ended before that. */
    class Early(
        val failed: () -> Boolean,
    )

    private val seen = SharedMap<QuicPath, Seen>()

    /** Where, and when, the last handshake with an origin completed. */
    private class Last(
        val path: QuicPath,
        val at: ExpiryClock.Mark,
    )

    /** The last handshake with each origin (its host, as the session tickets are kept). */
    private val last = SharedMap<String, Last>()

    /** Whether what was seen at [at] still counts, for [millis] at most. */
    private fun within(
        at: ExpiryClock.Mark,
        millis: Long,
    ): Boolean = clock.elapsedMillis(at) < millis

    /** Set when the network is gone: a setup that began before that must not take the old network's word for the new one. */
    @kotlin.concurrent.Volatile
    private var over = false

    /** The network changed: nothing is known any more. */
    fun end() {
        over = true
    }

    private inline fun put(
        a: QuicPath,
        s: (Seen?) -> Seen,
    ) = seen.update { m ->
        val next = LinkedHashMap(m)
        val old = next.remove(a) // the latest last: the oldest is dropped first
        next[a] = s(old)
        while (next.size > MAX_ADDRESSES) next.remove(next.keys.first())
        next
    }

    /** A QUIC handshake of [origin] with [a] completed ([answered]), so [a] is where its next one is expected to. */
    fun answered(
        a: QuicPath,
        origin: String,
        of: Early? = null,
    ) {
        answered(a, of)
        val now = clock.mark()
        last.update { m ->
            val next = LinkedHashMap(m)
            next.remove(origin)
            next[origin] = Last(a, now)
            while (next.size > MAX_ADDRESSES) next.remove(next.keys.first())
            next
        }
    }

    /** The path the last handshake of [origin] completed on, while it counts as one that answers. */
    fun lastAnswered(origin: String): QuicPath? {
        val known = last.load()[origin] ?: return null
        return known.path.takeIf { within(known.at, PATH_HISTORY_MILLIS) && answers(it) }
    }

    /**
     * A QUIC handshake with [a] completed, that of the connection [of] when it was handed out early. It outweighs the
     * connections that failed before it; one still in its handshake may yet fail.
     */
    fun answered(
        a: QuicPath,
        of: Early? = null,
    ) = put(a) { old -> Seen(answered = true, at = clock.mark(), early = old?.early.orEmpty().filter { it !== of && !it.failed() }) }

    /**
     * A connection to [a] was handed out before its handshake completed. [failed] is asked by every later setup: a request
     * can see that connection fail, and the next one start, before a coroutine watching the handshake ran. Several may be
     * under way at once (setups of different origins). Its end is told with [answered] or [failed].
     */
    fun handedOutEarly(
        a: QuicPath,
        failed: () -> Boolean,
    ): Early {
        val e = Early(failed)
        // an address that lost its trust since this attempt began does not get it back from an attempt that proved nothing
        seen.update { m ->
            val s = m[a]
            if (s?.answered == true) m + (a to Seen(answered = true, at = s.at, early = s.early + e)) else m
        }
        return e
    }

    /** The connection [of] to [a], handed out early, failed its handshake: the next setup races the address again. */
    fun failed(
        a: QuicPath,
        of: Early,
    ) = seen.update { if (it[a]?.early?.contains(of) == true) it - a else it }

    /** An attempt at [a] got no packet while another address answered. */
    fun wasSilent(a: QuicPath) = put(a) { Seen(answered = false, at = clock.mark()) }

    /** Whether a handshake with [a] completed within [PATH_HISTORY_MILLIS], and no later one failed. */
    fun answers(a: QuicPath): Boolean =
        !over && seen.load()[a]?.let { s -> s.answered && within(s.at, PATH_HISTORY_MILLIS) && s.early.none { it.failed() } } == true

    /** Whether [a] counts as unreachable now. */
    fun silent(a: QuicPath): Boolean = !over && seen.load()[a]?.let { !it.answered && within(it.at, SILENT_MILLIS) } == true

    /** Tests: the connections to [a] whose handshakes are not known to be over, which this keeps. */
    internal fun earlyForTest(a: QuicPath): Int =
        seen
            .load()[a]
            ?.early
            .orEmpty()
            .size

    companion object {
        /** How long a silent address goes last: as the first period of a broken alternative. */
        val SILENT_MILLIS: Long = 5.minutes.inWholeMilliseconds

        /** Addresses kept at most, and origins. */
        const val MAX_ADDRESSES: Int = 1024
    }
}

/**
 * What one setup's address race to [origin] takes from [reachable]: the order of its addresses ([sort] is the race's own), which of
 * them go last, and what the attempt at each may do. [sort], [order] and [unreachable] are for the race's own coroutine, the rest
 * for any thread.
 */
internal class QuicPaths(
    private val reachable: QuicReachability,
    val sort: DestinationSort,
    private val origin: String,
) {
    /** An address of the race: its path (null: the system has no source for it) and whether it was a used one when it came. */
    private class Received(
        val path: QuicPath?,
        val used: Boolean,
    )

    /** The addresses received so far. Each is looked at once, as it comes: the order stays one order. */
    private val received = SharedMap<TcpAddress, Received>()

    private fun look(a: TcpAddress): Received =
        received.load()[a] ?: run {
            val path = sort.sourceOf(a)?.let { QuicPath(a, it) }
            Received(path, path != null && reachable.answers(path)).also { r -> received.update { it + (a to r) } }
        }

    private fun pathTo(a: TcpAddress): QuicPath? = received.load()[a]?.path

    /** The answers of the families that answered (true: IPv6), a failed lookup's empty. */
    private val answers = SharedMap<Boolean, List<TcpAddress>>()

    /** Where the origin's last handshake completed, when the system still sends there from the same source. */
    @kotlin.concurrent.Volatile
    private var expected: QuicPath? = null

    /** [resolution] for the race, with each family's answer noted as it comes. */
    fun watching(resolution: AddressResolution): AddressResolution =
        object : AddressResolution {
            override val ipv6Only: Boolean get() = resolution.ipv6Only

            override suspend fun addresses(ipv6: Boolean): List<TcpAddress> {
                var found = emptyList<TcpAddress>()
                try {
                    found = resolution.addresses(ipv6)
                    return found
                } finally {
                    answers.update { it + (ipv6 to found) }
                }
            }
        }

    /**
     * RFC 8305 section 4: the RFC 6724 sort with the rule "which prefers used addresses over unused ones", the used ones
     * being those a QUIC handshake completed with ([QuicReachability.answers]), then the families interleaved.
     */
    fun order(list: List<TcpAddress>): List<TcpAddress> {
        expected = reachable.lastAnswered(origin)?.takeIf { sort.sourceOf(it.address) == it.source }
        return interleaveFamilies(sort.sort(list) { look(it).used })
    }

    /** Whether [a] is known to be unreachable: it goes last. */
    fun unreachable(a: TcpAddress): Boolean = look(a).path?.let(reachable::silent) == true

    /** Whether a connection to [a] may be handed out before its handshake completed. */
    fun mayGoEarly(a: TcpAddress): Boolean = pathTo(a)?.let(reachable::answers) == true

    /**
     * Whether an attempt at [a] may resume. A server's ticket is used once and one is kept, so an address that never
     * answered leaves it to one that did, when the race has such an address: only there does it save a round trip. The race
     * may still get it: an attempt also leaves the ticket to the address of the origin's last handshake until that
     * address's family has answered without it. Nothing waits for that: the attempt starts, with a full handshake.
     */
    fun mayResume(a: TcpAddress): Boolean {
        if (mayGoEarly(a)) return true
        if (received.load().values.any { it.path?.let(reachable::answers) == true }) return false
        val last = expected?.takeIf { it.address.port == a.port && reachable.answers(it) } ?: return true
        val answer = answers.load()[last.address.isIpv6] ?: return false
        return last.address !in answer
    }

    /** [QuicReachability.answered] for [a]'s path. */
    fun answered(
        a: TcpAddress,
        of: QuicReachability.Early? = null,
    ) {
        pathTo(a)?.let { reachable.answered(it, origin, of) }
    }

    /** [QuicReachability.handedOutEarly] for [a]'s path. */
    fun handedOutEarly(
        a: TcpAddress,
        failed: () -> Boolean,
    ): QuicReachability.Early? = pathTo(a)?.let { reachable.handedOutEarly(it, failed) }

    /** [QuicReachability.failed] for [a]'s path. */
    fun failed(
        a: TcpAddress,
        of: QuicReachability.Early,
    ) {
        pathTo(a)?.let { reachable.failed(it, of) }
    }

    /** [QuicReachability.wasSilent] for [a]'s path. */
    fun wasSilent(a: TcpAddress) {
        pathTo(a)?.let(reachable::wasSilent)
    }
}
