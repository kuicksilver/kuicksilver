// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)

package io.kuicksilver.quic.endpoint

import io.kuicksilver.quic.core.AddressClass
import kotlin.concurrent.atomics.AtomicArray
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.decrementAndFetch
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.random.Random

/**
 * The slots of `QuicEndpointConfig.maxConnections` and `maxConnectionsPerIp`. Every connection an endpoint holds takes one
 * from its creation until it is removed; a server connection also takes one of its client's IP address, reserved when its
 * Initial passes the hard limits and given back when no connection comes of it. The loops of a group share one [Shared], so
 * both limits bound the endpoint as a whole, whatever loop a connection lives on (SO_REUSEPORT spreads one address's ports
 * over the loops, the in-process dispatch hashes connection IDs). A lone endpoint keeps a [Local] one, as before.
 * At most one entry per address that holds a connection: the table never grows past the connections themselves.
 */
internal sealed class ConnectionSlots {
    /** Connections holding a slot. */
    abstract val total: Int

    /**
     * Takes a server connection's slot and one of [ip], or nothing: [FULL] when [maxTotal] slots are taken, [PER_IP_FULL] when
     * [maxPerIp] of [ip] are (null: no per-address limit), else the connections of [ip] before this one.
     */
    abstract fun acquire(
        ip: AddressClass.IpKey,
        maxTotal: Int,
        maxPerIp: Int?,
    ): Int

    /** Takes a slot past the limits: a client connection, which the application asked for. */
    abstract fun acquireUnchecked()

    /** Gives back a slot taken by [acquire] (with its [ip]) or [acquireUnchecked] (null). */
    abstract fun release(ip: AddressClass.IpKey?)

    /** Addresses holding connections, for `QuicResourceProbe` (which counts a group's shared slots once). */
    abstract val addresses: Int

    /** When the per-address limit was last said to the logger (monotonic nanoseconds); a loop group's loops share it. */
    private val perIpWarned = kotlin.concurrent.atomics.AtomicLong(Long.MIN_VALUE)

    /**
     * True at most once per [PER_IP_WARNING_INTERVAL] (by [nowNanos]): whether a refusal by the per-address limit is
     * logged now. The first refusal always is.
     */
    fun perIpWarningDue(nowNanos: Long): Boolean {
        val last = perIpWarned.load()
        if (last != Long.MIN_VALUE && nowNanos - last < PER_IP_WARNING_INTERVAL.inWholeNanoseconds) return false
        return perIpWarned.compareAndSet(last, nowNanos)
    }

    /** One endpoint's slots, used on its loop's thread only. */
    class Local : ConnectionSlots() {
        private val perIp = HashMap<AddressClass.IpKey, Int>()
        override var total: Int = 0
            private set

        override fun acquire(
            ip: AddressClass.IpKey,
            maxTotal: Int,
            maxPerIp: Int?,
        ): Int {
            if (total >= maxTotal) return FULL
            val n = perIp[ip] ?: 0
            if (maxPerIp != null && n >= maxPerIp) return PER_IP_FULL
            perIp[ip] = n + 1
            total++
            return n
        }

        override fun acquireUnchecked() {
            total++
        }

        override fun release(ip: AddressClass.IpKey?) {
            total--
            if (ip == null) return
            val n = (perIp[ip] ?: 1) - 1
            if (n <= 0) perIp.remove(ip) else perIp[ip] = n
        }

        override val addresses: Int get() = perIp.size
    }

    /**
     * A loop group's slots, taken and given back from every loop's thread. The total is one atomic counter raised by
     * compare-and-set below the limit. The addresses are kept as [ResetTokenIndex] keeps its tokens: [BUCKETS] buckets chosen
     * by SipHash under a random key (a client cannot aim its addresses at one bucket), each a short immutable array replaced
     * with a compare-and-set, so a loop preempted in the middle of a change never stalls another. Only admissions and removals
     * come here, never a packet of an established connection.
     */
    class Shared(
        random: Random,
    ) : ConnectionSlots() {
        private val k0 = random.nextLong()
        private val k1 = random.nextLong()
        private val count = AtomicInt(0)
        private val held = AtomicInt(0)

        private class Entry(
            val hash: Long,
            val ip: AddressClass.IpKey,
            val n: Int,
        )

        private val buckets = AtomicArray(Array(BUCKETS) { EMPTY })

        override val total: Int get() = count.load()

        override fun acquire(
            ip: AddressClass.IpKey,
            maxTotal: Int,
            maxPerIp: Int?,
        ): Int {
            // the address first, the total last: a full address never holds one of the last total slots, even briefly, so
            // it cannot make a concurrent Initial of another address be refused
            if (count.load() >= maxTotal) return FULL
            val before = change(ip) { n -> if (maxPerIp != null && n >= maxPerIp) n else n + 1 }
            if (maxPerIp != null && before >= maxPerIp) return PER_IP_FULL
            while (true) {
                val t = count.load()
                if (t >= maxTotal) {
                    change(ip) { n -> if (n > 0) n - 1 else 0 } // the endpoint filled up meanwhile: the address slot goes back
                    return FULL
                }
                if (count.compareAndSet(t, t + 1)) return before
            }
        }

        override fun acquireUnchecked() {
            count.incrementAndFetch()
        }

        override fun release(ip: AddressClass.IpKey?) {
            if (ip != null) change(ip) { n -> if (n > 0) n - 1 else 0 }
            count.decrementAndFetch()
        }

        override val addresses: Int get() = held.load()

        /** Replaces the count of [ip] by [update] of it (0: the entry goes) with one compare-and-set of its bucket; the count before. */
        private inline fun change(
            ip: AddressClass.IpKey,
            update: (Int) -> Int,
        ): Int {
            val h = SipHash.hash24(k0, k1, ip.bytes)
            val at = (h and (BUCKETS - 1).toLong()).toInt()
            while (true) {
                val b = buckets.loadAt(at)
                var k = -1
                for (i in b.indices) {
                    if (b[i].hash == h && b[i].ip == ip) {
                        k = i
                        break
                    }
                }
                val old = if (k >= 0) b[k].n else 0
                val n = update(old)
                if (n == old) return old
                val next: Array<Entry> =
                    when {
                        n == 0 -> Array(b.size - 1) { b[if (it < k) it else it + 1] }
                        k < 0 -> Array(b.size + 1) { if (it < b.size) b[it] else Entry(h, ip, n) }
                        else -> b.copyOf().also { it[k] = Entry(h, ip, n) }
                    }
                if (buckets.compareAndSetAt(at, b, next)) {
                    if (old == 0) {
                        held.incrementAndFetch()
                    } else if (n == 0) {
                        held.decrementAndFetch()
                    }
                    return old
                }
            }
        }

        private companion object {
            const val BUCKETS = 1024
            val EMPTY = emptyArray<Entry>()
        }
    }

    companion object {
        /** [acquire]: the endpoint holds `maxConnections`. */
        const val FULL: Int = -1

        /** [acquire]: the address holds `maxConnectionsPerIp`. */
        const val PER_IP_FULL: Int = -2

        /** The most places [reserved] keeps, whatever the limit. */
        const val MAX_RESERVED: Int = 256

        /**
         * The last places of a [limit] that only a client whose address a token proved may take: a quarter of them, at least
         * one, at most [MAX_RESERVED]. An Initial's source address costs its sender nothing, so handshakes nobody proved an
         * address for never hold every place; a Retry gets a client one of these (RFC 9000 section 8.1).
         */
        fun reserved(limit: Int): Int = minOf(limit / 4 + (if (limit % 4 == 0) 0 else 1), MAX_RESERVED)

        /** The least time between two log lines about the per-address limit. */
        val PER_IP_WARNING_INTERVAL: kotlin.time.Duration = kotlin.time.Duration.parse("5m")
    }
}
