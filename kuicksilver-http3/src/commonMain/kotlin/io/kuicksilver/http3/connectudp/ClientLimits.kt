// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalAtomicApi::class, InternalKuicksilverApi::class)

package io.kuicksilver.http3.connectudp

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http3.message.UdpHost
import io.kuicksilver.quic.ipLiteral
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.AtomicLongArray
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch

/**
 * The key a client's limits are kept under: its IPv4 address, or its IPv6 address cut to [ipv6Prefix] bits (a /64 is one
 * subscriber's network: a client with a /64 must not count as 2^64 clients). An IPv4-mapped address is its IPv4 address.
 */
internal fun clientKey(
    remote: InetSocketAddress,
    ipv6Prefix: Int,
): String {
    val literal = remote.ipLiteral().substringBefore('%')
    UdpHost.parseIpv4(literal)?.let { return literal }
    val b = UdpHost.parseIpv6(literal) ?: return literal
    if ((0 until 10).all { b[it] == 0.toByte() } && b[10] == 0xff.toByte() && b[11] == 0xff.toByte()) {
        return (12 until 16).joinToString(".") { (b[it].toInt() and 0xff).toString() }
    }
    for (bit in ipv6Prefix until 128) {
        b[bit / 8] = (b[bit / 8].toInt() and (0x80 ushr (bit % 8)).inv()).toByte()
    }
    return UdpHost.ipv6Text(b) + "/" + ipv6Prefix
}

/**
 * A token bucket several coroutines share, without a lock: GCRA (the theoretical arrival time of the next packet, one
 * compare-and-set per take). [rate] per second, [burst] at once; [now] in nanoseconds.
 */
internal class SharedTokenBucket(
    rate: Int,
    burst: Int,
    private val now: () -> Long,
) {
    private val interval = 1_000_000_000L / rate.coerceAtLeast(1)
    private val tolerance = interval * burst.coerceAtLeast(1)
    private val tat = AtomicLong(Long.MIN_VALUE)

    fun tryTake(): Boolean {
        while (true) {
            val t = now()
            val old = tat.load()
            val base = if (old == Long.MIN_VALUE || old < t) t else old
            val next = base + interval
            if (next - t > tolerance) return false
            if (tat.compareAndSet(old, next)) return true
        }
    }
}

/**
 * The starts of the latest payloads a tunnel sent to its target, for the RFC 8085 section 5.2 check of an ICMP unreachable:
 * one that quotes none of them did not answer this tunnel's traffic. No allocation per datagram; written by the tunnel's
 * sender only, read by whoever takes the reports.
 *
 * Two records. The [SLOTS] latest payloads keep their first [PREFIX] bytes, each slot under a sequence number (odd while it is
 * written) so a read that overlaps a write is not trusted: a quote that is only a part of a payload is compared with these.
 * A quote that has all of the first [PREFIX] bytes (or the whole of a shorter payload of at least [MIN_QUOTE] bytes), as a
 * host's own port unreachable has, is compared with every payload of the last [KEEP] by a 64-bit hash of them ([FullQuotes]):
 * a report answers a payload sent a round trip ago, and at thousands of payloads a second the latest few say nothing of it.
 */
internal class SentPrefixes {
    private val full = FullQuotes()
    private val bytes = ByteArray(SLOTS * PREFIX)
    private val lens = IntArray(SLOTS)
    private val seq = Array(SLOTS) { AtomicInt(0) }
    private var next = 0 // the sender's only

    /** Keeps the start of `d[off, off + len)`, sent at [now] (nanoseconds). The sender's thread only. */
    fun record(
        d: ByteArray,
        off: Int,
        len: Int,
        now: Long = 0,
    ) {
        val i = next
        next = (i + 1) % SLOTS
        val n = minOf(len, PREFIX)
        seq[i].incrementAndFetch() // odd: being written
        d.copyInto(bytes, i * PREFIX, off, off + n)
        lens[i] = n
        seq[i].incrementAndFetch()
        full.record(if (n >= MIN_QUOTE) hash(d, off, n) else 0, now)
    }

    /** Forgets the latest [record]ed payload: the socket refused it, so it never left. The sender's thread only. */
    fun forgetLatest() {
        next = (next + SLOTS - 1) % SLOTS
        seq[next].incrementAndFetch()
        lens[next] = 0
        seq[next].incrementAndFetch()
        full.forgetLatest()
    }

    /**
     * Whether [quote] is the start of one of the kept payloads and long enough to say so: at least [MIN_QUOTE] bytes, or
     * the whole payload when it was shorter. A forger guessing a byte or two would match too often.
     */
    fun matches(quote: ByteArray): Boolean {
        if (quote.isEmpty()) return false
        if (quote.size in MIN_QUOTE..PREFIX && full.contains(hash(quote, 0, quote.size))) return true
        for (i in 0 until SLOTS) {
            val before = seq[i].load()
            if (before == 0 || before % 2 == 1) continue
            val n = lens[i]
            val ok =
                quote.size <= n && quote.size >= minOf(MIN_QUOTE, n) &&
                    (quote.indices).all { quote[it] == bytes[i * PREFIX + it] }
            if (ok && seq[i].load() == before) return true
        }
        return false
    }

    companion object {
        const val SLOTS = 16
        const val PREFIX = 64

        /** The shortest quote of a longer payload taken as evidence: a UDP payload start of 8 bytes. */
        const val MIN_QUOTE = 8

        /** How long a payload is kept for a report that quotes it: the periodic look of a second and a round trip. */
        const val KEEP = 2_000_000_000L

        /** FNV-1a over the length and the bytes of `b[off, off + n)`; never 0, which stands for no payload. */
        private fun hash(
            b: ByteArray,
            off: Int,
            n: Int,
        ): Long {
            var h = (-0x340d631b7bdddcdbL xor n.toLong()) * FNV_PRIME
            for (i in off until off + n) h = (h xor (b[i].toLong() and 0xff)) * FNV_PRIME
            return if (h == 0L) 1 else h
        }

        private const val FNV_PRIME = 0x100000001b3L
    }
}

/**
 * The hashes of the payloads of the last [SentPrefixes.KEEP], a ring that starts at [MIN] entries and doubles when it would
 * overwrite a younger one, up to [MAX]: 2 s at 4096 payloads a second, 0.4 s at the default rate limit; 128 KiB a tunnel. One
 * writer; a reader sees each entry whole, and the ring it grew into.
 */
private class FullQuotes {
    @kotlin.concurrent.Volatile
    private var ring = AtomicLongArray(MIN)
    private var times = LongArray(MIN) // the writer's only, as next
    private var next = 0

    /** [hash] sent at [now]; 0: a payload that is not kept here. */
    fun record(
        hash: Long,
        now: Long,
    ) {
        val old = ring
        if (old.size < MAX && old.loadAt(next) != 0L && now - times[next] < SentPrefixes.KEEP) {
            val r = AtomicLongArray(old.size * 2)
            val t = LongArray(r.size)
            for (i in 0 until old.size) { // the oldest first
                r.storeAt(i, old.loadAt((next + i) % old.size))
                t[i] = times[(next + i) % old.size]
            }
            next = old.size
            times = t
            ring = r
        }
        ring.storeAt(next, hash)
        times[next] = now
        next = (next + 1) % ring.size
    }

    fun forgetLatest() {
        next = (next + ring.size - 1) % ring.size
        ring.storeAt(next, 0)
    }

    fun contains(hash: Long): Boolean {
        val r = ring
        for (i in 0 until r.size) if (r.loadAt(i) == hash) return true
        return false
    }

    private companion object {
        const val MIN = 16
        const val MAX = 8192
    }
}

/** How many payloads a client sent to one target and whether that target ever answered (RFC 9298 section 7). */
internal class TargetAnswer {
    val sent = AtomicLong(0)
    val answered = AtomicBoolean(false)
}

/**
 * What a proxy keeps per client ([clientKey]) across its tunnels: how many are open, one token bucket for all of them (a
 * client's 64 tunnels share one rate), and per target whether it answered, so reopening a tunnel to a silent target does not
 * give a fresh `unansweredLimit`. Kept a retention period after the last tunnel closed (the proxy's lock).
 */
internal class ClientState(
    val bucket: SharedTokenBucket,
) {
    var tunnels = 0
    var idleSince = 0L

    /** Name lookups of this client not returned yet (a blocking one counts until its call returns). */
    val lookups = AtomicInt(0)

    /** At most [MAX_TARGETS] targets, the oldest forgotten first. */
    private val targets = LinkedHashMap<String, TargetAnswer>()

    /** The record of [target]; under the proxy's lock. */
    fun answerFor(target: InetSocketAddress): TargetAnswer {
        val k = target.ipLiteral() + "|" + target.port
        targets.remove(k)?.let {
            targets[k] = it // most recent last
            return it
        }
        if (targets.size >= MAX_TARGETS) targets.remove(targets.keys.first())
        return TargetAnswer().also { targets[k] = it }
    }

    companion object {
        const val MAX_TARGETS = 256
    }
}
