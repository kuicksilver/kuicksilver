// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * One connection at a time looks into a [TofuStore] and writes to it for a name, so that of several first contacts at once
 * one stores its key and the others find it. By store and name, process-wide: configurations share a store, and a store that
 * is slow for one name holds no other up. Only first contacts under way are kept here.
 */
internal object TofuTurns {
    private class Turn(
        val store: TofuStore,
        val name: String,
    ) {
        val mutex = Mutex()

        /** The connections in the turn or waiting for it; under [lock]. */
        var users = 0
    }

    private val lock = BlockingLock()
    private val turns = ArrayList<Turn>()

    /** Names with a first contact under way (tests). */
    internal fun underWay(): Int = lock.withLock { turns.size }

    /** [block]'s result; nothing suspends once it returned, so a write that finished as a deadline fired counts. */
    suspend fun <T> inTurn(
        store: TofuStore,
        name: String,
        block: suspend () -> T,
    ): T {
        val turn =
            lock.withLock {
                val t = turns.firstOrNull { it.store === store && it.name == name } ?: Turn(store, name).also { turns += it }
                t.also { it.users++ }
            }
        try {
            return turn.mutex.withLock { block() }
        } finally {
            lock.withLock { if (--turn.users == 0) turns -= turn }
        }
    }
}
