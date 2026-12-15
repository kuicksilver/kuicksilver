// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.runtime

import io.ktor.network.sockets.InetSocketAddress
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class PathRemotesTest {
    /**
     * More paths dropped between two drains than four paths and four dropped (evictions, a revert's victim and an application's
     * closePath together): every one still reports its own peer address. Until 0.3.0 the table had eight fixed slots and a
     * ninth path was skipped, so its event reported the connection's address.
     */
    @Test fun moreThanEightPathsBetweenTwoDrainsKeepTheirOwnAddresses() {
        val r = PathRemotes()
        for (id in 0 until 20) r.note(id, InetSocketAddress("10.0.0.${id + 1}", 4000 + id))
        assertEquals(20, r.size)
        for (id in 0 until 20) assertEquals(InetSocketAddress("10.0.0.${id + 1}", 4000 + id), r.remoteOf(id))
        r.note(3, InetSocketAddress("10.9.9.9", 1)) // a handshake-time rebind moves a path: the latest address wins
        assertEquals(InetSocketAddress("10.9.9.9", 1), r.remoteOf(3))
        r.retain { it % 2 == 0 }
        assertEquals(10, r.size)
        assertNull(r.remoteOf(3))
        assertEquals(InetSocketAddress("10.0.0.19", 4018), r.remoteOf(18))
    }
}
