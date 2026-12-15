// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import io.ktor.network.sockets.InetSocketAddress

/**
 * The peer address of every path a connection's core had at the start of this drain of its events or the last one: a path the
 * core drops before its event is drained (a failed preferred-address probe, an eviction, a revert's victim, an application's
 * `closePath`) still reports its own address, not the connection's. Usually at most eight (four paths, and four dropped since),
 * but nothing in the core proves that bound for every mix of removals, so the table grows instead of skipping a path. Loop
 * dispatcher only.
 */
internal class PathRemotes {
    private var ids = IntArray(8)
    private var remotes = arrayOfNulls<InetSocketAddress>(8)

    /** Paths remembered. */
    var size: Int = 0
        private set

    /** Remembers [remote] as the address of path [id] (the latest one wins). */
    fun note(
        id: Int,
        remote: InetSocketAddress,
    ) {
        var j = 0
        while (j < size && ids[j] != id) j++
        if (j == size) {
            if (size == ids.size) {
                ids = ids.copyOf(size * 2)
                remotes = remotes.copyOf(size * 2)
            }
            ids[size++] = id
        }
        remotes[j] = remote
    }

    /** The address last noted for path [id], or null. */
    fun remoteOf(id: Int): InetSocketAddress? {
        for (j in 0 until size) if (ids[j] == id) return remotes[j]
        return null
    }

    /** Keeps only the paths [keep] selects (the core still has them). */
    inline fun retain(keep: (Int) -> Boolean) {
        var k = 0
        for (j in 0 until size) {
            if (!keep(ids[j])) continue
            ids[k] = ids[j]
            remotes[k++] = remotes[j]
        }
        for (j in k until size) remotes[j] = null
        size = k
    }
}
