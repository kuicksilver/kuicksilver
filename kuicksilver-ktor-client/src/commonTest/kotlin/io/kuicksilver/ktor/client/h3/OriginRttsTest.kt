// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client.h3

import io.kuicksilver.ktor.client.AltSvcCache
import io.kuicksilver.ktor.client.ExpiryClock
import io.kuicksilver.ktor.network.TcpAddress
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.milliseconds

/** What an origin's RTT is good for: an hour, and the interface it was measured on (RFC 8305 section 4). */
class OriginRttsTest {
    private var now = 0L
    private val rtts = OriginRtts(ExpiryClock { now })
    private val wifi = TcpAddress(byteArrayOf(10, 0, 0, 9), 0)
    private val path = QuicPath(TcpAddress(byteArrayOf(9, 0, 0, 1), 443), wifi)

    private fun rttOf(
        origin: String,
        source: TcpAddress? = wifi,
    ) = rtts.find(origin)?.rttVia { source }

    @Test fun negative_anRttCountsForAnHour() {
        rtts.remember("a", 40.milliseconds, path)
        now += PATH_HISTORY_MILLIS - 1
        assertEquals(40.milliseconds, rttOf("a"))
        now += 1
        assertNull(rttOf("a"))
        assertEquals(0, rtts.size, "kept for nothing")
        rtts.remember("a", 50.milliseconds, path)
        assertEquals(50.milliseconds, rttOf("a"), "measured again")
    }

    @Test fun negative_anRttIsNotUsedThroughAnotherInterface() {
        rtts.remember("a", 40.milliseconds, path)
        assertNull(rttOf("a", TcpAddress(byteArrayOf(100, 64, 0, 1), 0)))
        assertNull(rttOf("a", null), "no route now")
        assertEquals(40.milliseconds, rttOf("a"), "back on the interface")
    }

    /** The last connection's path is not known: the RTT of the one before says nothing about it. */
    @Test fun negative_aConnectionWithoutAPathLeavesNoRtt() {
        rtts.remember("a", 40.milliseconds, path)
        rtts.remember("a", 50.milliseconds, null)
        assertNull(rttOf("a"))
    }

    @Test fun negative_theOriginsKeptAreBounded() {
        repeat(AltSvcCache.MAX_ORIGINS + 50) { rtts.remember("o$it", 10.milliseconds, path) }
        assertEquals(AltSvcCache.MAX_ORIGINS, rtts.size)
        assertNull(rttOf("o0"))
    }

    @Test fun clearForgetsOneOriginOrAll() {
        for (o in listOf("a", "b", "c")) rtts.remember(o, 10.milliseconds, path)
        rtts.clear("a")
        assertNull(rttOf("a"))
        assertEquals(2, rtts.size)
        rtts.clear(null)
        assertEquals(0, rtts.size)
    }
}
