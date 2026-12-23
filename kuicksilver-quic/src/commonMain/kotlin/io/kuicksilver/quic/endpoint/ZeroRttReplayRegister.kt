// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.quic.endpoint

import io.kuicksilver.quic.TimeMark
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * The start of a process whose ticket keys other processes may hold too (`SessionTicketConfig.keys`): a flight that an
 * earlier process accepted is not in this one's register. RFC 9846 section 8.2: "When implementations are freshly started,
 * they SHOULD reject 0-RTT as long as any portion of their recording window overlaps the startup time." Early data is
 * refused until the window ([ZeroRttReplayRegister.HALF_SPAN], longer than OpenSSL's freshness check) has passed on both
 * clocks: the monotonic one [at], and the wall clock [wallMillis], which OpenSSL judges a ticket's age by, so a wall clock
 * set back after the start does not make an earlier flight fresh again. The handshake goes on in 1-RTT, resumed.
 */
internal class FreshStart(
    private val at: TimeMark,
    private val wallMillis: Long,
) {
    /** The recording window at [now] still reaches back to before the start. */
    fun overlapsWindow(
        now: TimeMark,
        wallMillis: Long,
    ): Boolean =
        now < at + ZeroRttReplayRegister.HALF_SPAN ||
            wallMillis < this.wallMillis + ZeroRttReplayRegister.HALF_SPAN.inWholeMilliseconds
}

/**
 * The server's 0-RTT replay register (RFC 9846 section 8.2, ADR-0015): a ticket identity (`key_name ‖ iv` of our stateless
 * ticket) gets early data at most once while it could still pass OpenSSL's freshness check (±10 s). One per process in
 * production (`ProcessReplayRegister`), shared by every endpoint and loop. Fingerprints are SipHash-64 under a random key, so a client cannot aim collisions at another
 * client's tickets; a collision only costs one round trip (1-RTT instead of 0-RTT).
 *
 * Layout: [STRIPES] lock-striped buckets, each with two halves of up to [SLOTS] open-addressed 64-bit fingerprints; a half
 * covers [HALF_SPAN], so an entry lives between one and two spans (20–40 s). A stripe starts with [INITIAL_SLOTS] slots per half
 * (fewer when [SLOTS] is smaller) and doubles both halves when a half reaches 3/4 load, up to [SLOTS]; a half at 3/4 load of the
 * largest size refuses further admissions (fails closed) until it rotates; released slots do not count toward that load.
 * Memory: at most [CAPACITY] × 2 × 8 bytes = 1 MiB, grown on demand (a NEW_TOKEN register of a million tokens would otherwise
 * take 32 MiB at its first token).
 */
internal class ZeroRttReplayRegister(
    /** The SipHash key of the fingerprints, from a CSPRNG. */
    private val k0: Long,
    private val k1: Long,
    /** Stripes (a power of two); tests and the fuzzer shrink the layout so that fills and rotations are cheap to reach. */
    private val stripeCount: Int = STRIPES,
    /** Slots per half (a power of two). */
    private val slots: Int = SLOTS,
    /**
     * One half of the window: an entry is remembered between one and two of these. [HALF_SPAN] for 0-RTT tickets; the lifetime of a
     * NEW_TOKEN token for [AddressTokens], so a token is never forgotten while it could still be shown.
     */
    private val halfSpan: Duration = HALF_SPAN,
) {
    init {
        require(stripeCount > 0 && stripeCount and (stripeCount - 1) == 0 && stripeCount <= 64) { "stripes: a power of two up to 64" }
        require(slots >= 4 && slots and (slots - 1) == 0) { "slots: a power of two of at least 4" }
        require(halfSpan.isPositive()) { "halfSpan must be positive" }
    }

    /** A register keyed from [random] (two values, in this order). */
    constructor(
        random: Random,
        stripeCount: Int = STRIPES,
        slots: Int = SLOTS,
        halfSpan: Duration = HALF_SPAN,
    ) : this(random.nextLong(), random.nextLong(), stripeCount, slots, halfSpan)

    private class Stripe(
        slots: Int,
    ) {
        val lock = SpinLock() // a few instructions per holder
        var current = LongArray(slots)
        var previous = LongArray(slots)

        /** Fingerprints (live plus tombstones) a half of the current size holds before it grows, compacts or fails closed: 3/4. */
        val limit: Int get() = current.size * 3 / 4
        var live = 0 // fingerprints in [current]
        var tombstones = 0 // released slots of [current]
        var start = TimeMark.NEVER

        // the wall clock against the monotonic one (milliseconds): see [wallClockStepped]
        var clockSeen = false
        var offsetHigh = 0L // highest wall - monotonic seen
        var wallHigh = 0L // latest wall clock of an admission
    }

    private val stripes = Array(stripeCount) { Stripe(minOf(slots, INITIAL_SLOTS)) }

    /**
     * Fingerprints in the current halves still inside the window at [now] (the resource probe; storage itself is fixed). A stripe
     * rotates only on an admission, so a quiet stripe's count is stale once two halves passed: it counts as zero.
     */
    fun liveEntries(now: TimeMark): Int =
        stripes.sumOf { s -> locked(s) { if (s.start == TimeMark.NEVER || now >= s.start + halfSpan * 2) 0 else s.live } }

    /** Bytes of fingerprint storage now (it grows with the load, up to stripes x slots x 2 halves x 8 bytes). */
    val memoryBytes: Long get() = stripes.sumOf { s -> locked(s) { (s.current.size + s.previous.size).toLong() * 8 } }

    private fun fingerprint(id: ByteArray): Long {
        val h = SipHash.hash24(k0, k1, id)
        return if (h == EMPTY || h == TOMBSTONE) 1L else h
    }

    private inline fun <T> locked(
        s: Stripe,
        block: () -> T,
    ): T = s.lock.withLock(block)

    private fun stripeOf(fp: Long) = stripes[((fp ushr 58).toInt()) and (stripeCount - 1)]

    private fun rotate(
        s: Stripe,
        now: TimeMark,
    ) {
        if (s.start == TimeMark.NEVER) {
            s.start = now
            return
        }
        if (now < s.start + halfSpan) return
        if (now < s.start + halfSpan * 2) {
            // one half passed: the current half becomes the previous one, the oldest is reused for the new half
            val oldest = s.previous
            s.previous = s.current
            s.current = oldest.also { it.fill(EMPTY) }
        } else {
            // idle for two halves or more: nothing in either half is fresh. Clear both and keep them distinct arrays —
            // aliasing them made every later rotation clear the only table (a replay right after a rotation got through).
            s.previous.fill(EMPTY)
            s.current.fill(EMPTY)
        }
        s.live = 0
        s.tombstones = 0
        s.start = now
    }

    private fun find(
        table: LongArray,
        fp: Long,
    ): Int {
        val mask = table.size - 1
        var i = (fp.toInt() and mask)
        repeat(table.size) {
            val v = table[i]
            if (v == EMPTY) return -1
            if (v == fp) return i
            i = (i + 1) and mask
        }
        return -1
    }

    /** [table]'s fingerprints (tombstones dropped) in a new table of [size] slots. */
    private fun rehash(
        table: LongArray,
        size: Int,
    ): LongArray {
        val out = LongArray(size)
        val mask = size - 1
        for (v in table) {
            if (v == EMPTY || v == TOMBSTONE) continue
            var i = (v.toInt() and mask)
            while (out[i] != EMPTY) i = (i + 1) and mask
            out[i] = v
        }
        return out
    }

    /** Doubles both halves of [s]: what either remembers is kept, so growing never forgets a fingerprint. */
    private fun grow(s: Stripe) {
        val size = s.current.size * 2
        s.current = rehash(s.current, size)
        s.previous = rehash(s.previous, size)
        s.tombstones = 0
    }

    /**
     * True while a backward wall-clock step could make a forgotten hello fresh again. OpenSSL judges a ticket's age by the
     * wall clock and accepts a hello within 10 s of the age it passed with the first time (age in [claimed - 1 s,
     * claimed + 9 s]); the register forgets by the monotonic clock after at least [halfSpan]. Without a step, a forgotten
     * hello is stale for good; after the wall clock fell back by more than [WALL_SLACK] against the monotonic one, every
     * hello this stripe admitted could still be fresh until the wall clock passes the latest of them plus [halfSpan], so
     * the stripe refuses early data until then and then takes the new offset as its baseline.
     */
    private fun wallClockStepped(
        s: Stripe,
        now: TimeMark,
        wallMillis: Long,
    ): Boolean {
        val offset = wallMillis - now.nanos / 1_000_000
        if (!s.clockSeen) {
            s.clockSeen = true
            s.offsetHigh = offset
            return false
        }
        if (offset >= s.offsetHigh - WALL_SLACK.inWholeMilliseconds) {
            if (offset > s.offsetHigh) s.offsetHigh = offset
            return false
        }
        if (wallMillis <= s.wallHigh + halfSpan.inWholeMilliseconds) return true
        s.offsetHigh = offset
        return false
    }

    /** Rebuilds [Stripe.current] without its tombstones, so released slots do not lengthen probes or count as load. */
    private fun compact(s: Stripe) {
        s.current = rehash(s.current, s.current.size)
        s.tombstones = 0
    }

    /**
     * True when [id] was not seen within the window (and is reserved now); false for a replay, a full register or a wall
     * clock ([wallMillis], what OpenSSL's ticket age uses) stepped back (see [wallClockStepped]). The
     * reservation is what makes two concurrent hellos with one ticket get early data once; it stays only if TLS accepts the
     * early data (ticket decrypted, binder verified, fresh, same configuration), otherwise [release] frees it at once.
     */
    fun admit(
        id: ByteArray,
        now: TimeMark,
        wallMillis: Long = now.nanos / 1_000_000,
    ): Boolean {
        val fp = fingerprint(id)
        val s = stripeOf(fp)
        return locked(s) {
            if (wallClockStepped(s, now, wallMillis)) return@locked false
            rotate(s, now)
            if (find(s.current, fp) >= 0 || find(s.previous, fp) >= 0) return@locked false
            if (s.live >= s.limit) {
                if (s.current.size >= slots) return@locked false
                grow(s)
            }
            if (s.live + s.tombstones >= s.limit) compact(s)
            val mask = s.current.size - 1
            var i = (fp.toInt() and mask)
            while (s.current[i] != EMPTY && s.current[i] != TOMBSTONE) i = (i + 1) and mask
            if (s.current[i] == TOMBSTONE) s.tombstones--
            s.current[i] = fp
            s.live++
            if (wallMillis > s.wallHigh) s.wallHigh = wallMillis
            true
        }
    }

    /** Forgets [id]: TLS refused the early data it was reserved for (a forged or stale ticket, another configuration). */
    fun release(id: ByteArray) {
        val fp = fingerprint(id)
        val s = stripeOf(fp)
        locked(s) {
            val i = find(s.current, fp)
            if (i >= 0) {
                s.current[i] = TOMBSTONE
                s.live--
                s.tombstones++
            }
        }
    }

    /** Fingerprints held (both halves); tests. */
    internal fun liveForTest(): Int = stripes.sumOf { s -> locked(s) { s.live + s.previous.count { it != EMPTY && it != TOMBSTONE } } }

    companion object {
        const val STRIPES = 64
        const val SLOTS = 1024
        const val CAPACITY = STRIPES * SLOTS

        /** Slots per half a stripe starts with: 64 stripes x 128 x 2 halves x 8 bytes = 128 KiB at first. */
        const val INITIAL_SLOTS = 128

        private const val EMPTY = 0L
        private const val TOMBSTONE = -1L

        /** One half of the window: more than OpenSSL's 10 s ticket-age allowance plus clock slack. */
        val HALF_SPAN = 20.seconds

        /**
         * A backward wall-clock step the register tolerates: a replay after an entry expired needs the wall clock back by at
         * least [HALF_SPAN] minus OpenSSL's 10 s window, so a smaller step (an NTP correction) never reopens one.
         */
        val WALL_SLACK = 5.seconds
    }
}
