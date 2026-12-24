// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

/**
 * Broken HTTP/3 alternatives, per origin and alternative — never "UDP is blocked" globally (as in Chromium): marked
 * only when HTTP/3 failed while HTTP/1.1 worked, for 5 minutes doubling up to 2 days, all forgotten when the network
 * changes. Also remembers the networks where QUIC was seen working (no HTTP/3 head start elsewhere). Both lists keep at
 * most [AltSvcCache.MAX_ORIGINS] keys, dropping the least recently marked (threat-model 3.18). A mark keeps why the
 * alternative broke as a [FallbackReason] (not the failure itself, which would outlive its call), for the diagnostics of
 * the calls it sends to HTTP/1.1.
 *
 * A mark is timed by one [clock], in the engine the boot clock ([bootTimeMillis]; the marks live in memory only): never
 * stepped, so no wall clock step ends a backoff early or extends it, and counting sleep, so a device asleep does not
 * stretch it (on the JVM, `System.nanoTime`, a desktop that slept can only make a backoff last longer). Before 0.3.0
 * final a mark ended on whichever of a monotonic clock and the wall clock passed it first, and a wall clock stepped
 * forward ended it early.
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal class BrokenAltSvc(
    internal val clock: () -> Long,
) {
    private class Mark(
        val until: Long,
        val level: Int,
        val reason: FallbackReason,
    )

    private val marks = LinkedHashMap<String, Mark>()
    private val confirmed = LinkedHashSet<String?>()

    /** A stall under judgement ([suspect]); [settleSuspicion] ends it. */
    class Suspicion

    private val suspicions = HashMap<String, Suspicion>()

    /** Whether a mark was made since the start or the last network change: the engine warns once per network. */
    private var markedOnNetwork = false

    /**
     * Counts the network changes and full clears: a mark's warning and event, sent after the engine's lock is released,
     * are dropped when this moved on meanwhile (the mark is gone, and the change's own notice may already be out).
     */
    var epoch: Long = 0
        private set

    /** Broken marks, stalls under judgement and networks where QUIC was confirmed (the resource probe). */
    val size: Int get() = marks.size + suspicions.size + confirmed.size

    private fun key(
        origin: String,
        alt: String,
    ) = "$origin|$alt"

    /**
     * Marks [alt] broken; the backoff in milliseconds when this is the first mark on the network (the engine warns then),
     * else null. The backoff grows by failed trials of the alternative, not by calls: a failure while the mark lives (a call
     * that went out before it) belongs to the trial that made the mark, so the mark keeps its end and its level, and only
     * its reason becomes the newer one (a stall's stays, [markWorking] keeps the backoff of those only).
     */
    fun markBroken(
        origin: String,
        alt: String,
        reason: FallbackReason = FallbackReason.Other,
    ): Long? {
        val old = marks[key(origin, alt)]
        if (old != null && live(old)) {
            if (old.reason != FallbackReason.QuicStalled) marks[key(origin, alt)] = Mark(old.until, old.level, reason)
            return null
        }
        val level = old?.let { it.level + 1 } ?: 0
        val duration = BackoffSchedule.periodMillis(level)
        marks.remove(key(origin, alt))
        marks[key(origin, alt)] = Mark(clock() + duration, level, reason)
        marks.evictEldest(AltSvcCache.MAX_ORIGINS)
        if (markedOnNetwork) return null
        markedOnNetwork = true
        return duration
    }

    fun isBroken(
        origin: String,
        alt: String,
    ): Boolean = brokenReason(origin, alt) != null

    /** Whether a mark of [alt] lives: a stall under judgement is none. */
    fun isMarked(
        origin: String,
        alt: String,
    ): Boolean = marks[key(origin, alt)]?.let(::live) ?: false

    /**
     * A connection through [alt] stalled, and whether another path works is being found out: until [settleSuspicion] the
     * alternative counts as broken for a stall, so the calls meanwhile go over TCP, with no mark, level or report. Null
     * when an earlier stall of it is under judgement already. A network change and a clear forget it with the marks.
     */
    fun suspect(
        origin: String,
        alt: String,
    ): Suspicion? {
        val k = key(origin, alt)
        if (k in suspicions) return null
        return Suspicion().also { suspicions[k] = it }
    }

    /** Ends [suspicion]; false when it was forgotten meanwhile: its stall then says nothing any more. */
    fun settleSuspicion(
        origin: String,
        alt: String,
        suspicion: Suspicion,
    ): Boolean {
        val k = key(origin, alt)
        if (suspicions[k] !== suspicion) return false
        suspicions.remove(k)
        return true
    }

    /** The clock has not passed the mark's end. */
    private fun live(m: Mark): Boolean = m.until > clock()

    /** Why [alt] of [origin] is broken, or null when it is not (never marked, or the mark expired, and no stall under judgement). */
    fun brokenReason(
        origin: String,
        alt: String,
    ): FallbackReason? =
        marks[key(origin, alt)]?.takeIf(::live)?.reason
            ?: if (key(origin, alt) in suspicions) FallbackReason.QuicStalled else null

    /**
     * A completed handshake through [alt]: its mark goes, except one for a stall ([FallbackReason.QuicStalled]), which
     * stays (expired, it no longer applies) so that its backoff level carries over: a network that cuts UDP flows lets
     * handshakes through and stalls the requests after them, and each such stall must double the backoff (5 minutes, then
     * 10, ...) instead of starting again at 5. A network change forgets it with the rest.
     */
    fun markWorking(
        origin: String,
        alt: String,
    ) {
        if (marks[key(origin, alt)]?.reason == FallbackReason.QuicStalled) return
        marks.remove(key(origin, alt))
    }

    /**
     * A connection through [alt] carried a whole exchange and ended without ever stalling: an expired stall mark ([markWorking] keeps
     * them) goes one backoff level down, and the mark at level 0 goes, so a network that stopped cutting UDP flows walks
     * back to the 5-minute backoff and then to none. A live mark is left alone (nothing goes there while it lives).
     */
    fun decayStall(
        origin: String,
        alt: String,
    ) {
        val k = key(origin, alt)
        val m = marks[k] ?: return
        if (m.reason != FallbackReason.QuicStalled || live(m)) return
        if (m.level == 0) marks.remove(k) else marks[k] = Mark(m.until, m.level - 1, m.reason)
    }

    /** The backoff level of [alt]'s mark, live or expired, or -1 without one (tests). */
    internal fun levelForTest(
        origin: String,
        alt: String,
    ): Int = marks[key(origin, alt)]?.level ?: -1

    /** Ends [alt]'s mark now and keeps its level, as the passing of its backoff would (tests). */
    internal fun expireForTest(
        origin: String,
        alt: String,
    ) {
        val k = key(origin, alt)
        val m = marks[k] ?: return
        marks[k] = Mark(clock() - 1, m.level, m.reason)
    }

    fun onNetworkChanged() {
        marks.clear()
        suspicions.clear()
        confirmed.clear()
        markedOnNetwork = false
        epoch++
    }

    /** Forgets the marks of [origin]'s alternatives, or every mark and confirmed network when null (RFC 7838 section 9.4). */
    fun clear(origin: String?) {
        if (origin == null) {
            marks.clear()
            suspicions.clear()
            confirmed.clear()
            markedOnNetwork = false
            epoch++
        } else {
            marks.keys.removeAll { it.startsWith("$origin|") }
            suspicions.keys.removeAll { it.startsWith("$origin|") }
        }
    }

    fun quicConfirmedOn(networkId: String?): Boolean = networkId in confirmed

    fun confirmQuic(networkId: String?) {
        confirmed.remove(networkId)
        confirmed += networkId
        val it = confirmed.iterator()
        while (confirmed.size > AltSvcCache.MAX_ORIGINS && it.hasNext()) {
            it.next()
            it.remove()
        }
    }
}
