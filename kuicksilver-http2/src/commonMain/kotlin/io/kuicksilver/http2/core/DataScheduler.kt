// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.core

/**
 * Chooses the stream whose DATA frame goes next (RFC 9218 section 10, as the QUIC transport's scheduler does for HTTP/3):
 * the most urgent level first ("It is RECOMMENDED that, when possible, servers respect the urgency parameter"); within it
 * non-incremental streams in ascending id order ("Non-incremental responses of the same urgency SHOULD be served by
 * prioritizing bandwidth allocation in ascending order of the stream ID") and incremental streams round-robin
 * ("Incremental responses of the same urgency SHOULD be served by sharing bandwidth among them").
 *
 * Two exceptions keep a stream from starving, as on HTTP/3. Within one level the incremental and the non-incremental
 * streams take turns frame by frame (section 10 recommends that servers "avoid such starvation where possible"), and a
 * [tunnel][H2Stream.tunnel] gets one frame in [TUNNEL_TURN] whatever its urgency (section 10.1: "servers SHOULD allocate
 * some amount of bandwidths to streams acting as tunnels").
 *
 * A stream is in the set while it has a DATA frame queued or its writer was just told to hand over its next one (see
 * [H2ConnectionCore]). Streams whose writers wait for connection window are kept beside it ([await]) and chosen by the same
 * rules ([nextWaiting]), so the window the peer gives back goes in the order the frames do; a tunnel counts its turns while
 * it is in either. Both hold at most one entry per stream the peer let us open, so a pass over them per frame (at most
 * `SETTINGS_MAX_CONCURRENT_STREAMS` entries for a 16 KiB frame) costs little and allocates nothing.
 */
internal class DataScheduler {
    private val ready = ArrayList<H2Stream>()
    private val waiting = ArrayList<H2Stream>()

    /** Bit `u` is set when the last frame sent at urgency `u` came from an incremental stream. */
    private var lastIncremental = 0

    /** Frames sent from other streams since a tunnel last sent one while a tunnel was in the set or waited. */
    private var sinceTunnel = 0
    private var tunnels = 0

    /** The last place given in the round-robin: to a stream as it first came in, and to one that just sent a frame. */
    private var places = 0L

    val size: Int get() = ready.size

    /** Whether a writer waits for connection window. */
    val anyWaiting: Boolean get() = waiting.isNotEmpty()

    fun add(s: H2Stream) {
        if (s.dataReady) return
        enter(s)
        s.dataReady = true
        ready += s
    }

    fun remove(s: H2Stream) {
        if (!s.dataReady) return
        s.dataReady = false
        ready.remove(s)
        left(s)
    }

    /** The writer of [s] waits for connection window. */
    fun await(s: H2Stream) {
        if (s.awaitsConnection) return
        enter(s)
        s.awaitsConnection = true
        waiting += s
    }

    fun unawait(s: H2Stream) {
        if (!s.awaitsConnection) return
        s.awaitsConnection = false
        waiting.remove(s)
        left(s)
    }

    private fun enter(s: H2Stream) {
        if (s.place == 0L) s.place = ++places
        if (s.tunnel && !s.dataReady && !s.awaitsConnection) tunnels++
    }

    private fun left(s: H2Stream) {
        if (s.tunnel && !s.dataReady && !s.awaitsConnection && --tunnels == 0) sinceTunnel = 0
    }

    /** Runs [action] for every stream in the set, in no particular order. */
    inline fun forEach(action: (H2Stream) -> Unit) {
        for (i in ready.indices) action(ready[i])
    }

    fun clear() {
        for (s in ready) s.dataReady = false
        for (s in waiting) s.awaitsConnection = false
        ready.clear()
        waiting.clear()
        tunnels = 0
        sinceTunnel = 0
    }

    /** The stream that goes next, or null when the set is empty. */
    fun next(): H2Stream? = choose(ready, NONE)

    /**
     * The waiting stream that connection window goes to next: the one that would go next if it had some, or null while a
     * stream of the set goes before it. [ahead]: the first of those that wait, whatever is in the set.
     */
    fun nextWaiting(ahead: Boolean): H2Stream? {
        if (waiting.isEmpty()) return null
        return choose(waiting, if (ahead) NONE else ready)?.takeIf { it.awaitsConnection }
    }

    private fun choose(
        some: ArrayList<H2Stream>,
        others: ArrayList<H2Stream>,
    ): H2Stream? {
        if (some.isEmpty() && others.isEmpty()) return null
        var urgency = Int.MAX_VALUE
        var tunnel: H2Stream? = null
        for (i in 0 until some.size + others.size) {
            val s = if (i < some.size) some[i] else others[i - some.size]
            if (s.urgency < urgency) urgency = s.urgency
            if (s.tunnel && (tunnel == null || s.place < tunnel.place)) tunnel = s
        }
        if (tunnel != null && sinceTunnel >= TUNNEL_TURN - 1) return tunnel
        var nonIncremental: H2Stream? = null
        var incremental: H2Stream? = null
        for (i in 0 until some.size + others.size) {
            val s = if (i < some.size) some[i] else others[i - some.size]
            if (s.urgency != urgency) continue
            if (s.incremental) {
                if (incremental == null || s.place < incremental.place) incremental = s
            } else if (nonIncremental == null || s.id < nonIncremental.id) {
                nonIncremental = s
            }
        }
        return if (incremental != null &&
            (nonIncremental == null || lastIncremental and (1 shl urgency) == 0)
        ) {
            incremental
        } else {
            nonIncremental
        }
    }

    /** [s], the stream [next] chose, sent a frame: the round-robin and the turns advance. */
    fun onServed(s: H2Stream) {
        s.place = ++places
        lastIncremental = if (s.incremental) lastIncremental or (1 shl s.urgency) else lastIncremental and (1 shl s.urgency).inv()
        if (s.tunnel) {
            sinceTunnel = 0
        } else if (tunnels > 0) {
            sinceTunnel++
        }
    }

    internal companion object {
        /** A tunnel in the set sends at least one frame in this many (about 6 %), as on HTTP/3. */
        const val TUNNEL_TURN = 16
        private val NONE = ArrayList<H2Stream>(0)
    }
}
