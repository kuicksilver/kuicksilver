// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.frame

import java.lang.management.ManagementFactory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** What a received DATA frame costs in memory. */
class FrameStorageTest {
    /** Bytes this thread allocates for a decoded frame of [wire]: the least of several batches; other threads do not count. */
    private fun perFrame(
        wire: ByteArray,
        content: Int,
    ): Long {
        val mx = ManagementFactory.getThreadMXBean() as com.sun.management.ThreadMXBean
        val decoder = FrameDecoder()
        return (0..BATCHES).minOf {
            val before = mx.currentThreadAllocatedBytes
            repeat(FRAMES) {
                var at = 0
                while (at < wire.size) at += decoder.feed(wire, at, minOf(1_000, wire.size - at))
                assertEquals(content, (decoder.next() as Frame.Data).data.size)
            }
            (mx.currentThreadAllocatedBytes - before) / FRAMES
        }
    }

    /** The array a frame was gathered in is its content: no second one of its size, whoever would make it. */
    @Test fun anUnpaddedFrameIsStoredOnce() {
        val bytes = perFrame(FrameEncoder.data(1, ByteArray(SIZE), 0, SIZE, endStream = false), SIZE)
        assertTrue(bytes in SIZE..SIZE + SIZE / 4, "$bytes bytes allocated for a frame of $SIZE")
    }

    private companion object {
        const val SIZE = 16_384
        const val FRAMES = 500
        const val BATCHES = 5
    }
}
