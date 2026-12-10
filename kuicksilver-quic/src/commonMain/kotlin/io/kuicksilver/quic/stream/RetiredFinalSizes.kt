// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.stream

/**
 * The final sizes of the streams retired most recently, for RFC 9000 section 4.5: "A receiver SHOULD treat receipt of
 * data at or beyond the final size as an error of type FINAL_SIZE_ERROR, even after a stream is closed." The section adds
 * that this "means that the endpoint needs to maintain the final size state for closed streams, which could mean a
 * significant state commitment": the commitment here is bounded, the last [MAX] streams (16 bytes each, none before the
 * first retirement, grown by doubling), the oldest record making room for the newest. A frame for a stream retired
 * longer ago is ignored, as every frame for a closed stream was before.
 */
internal class RetiredFinalSizes {
    private var ids = EMPTY
    private var sizes = EMPTY
    private var count = 0

    /** Where the next record goes once [MAX] are kept: the oldest one. */
    private var oldest = 0

    /** Stream [id] retired with [finalSize] as the final size of its receiving half. */
    fun add(
        id: Long,
        finalSize: Long,
    ) {
        if (count == ids.size && count < MAX) {
            val capacity = if (count == 0) FIRST else count * 2
            ids = ids.copyOf(capacity)
            sizes = sizes.copyOf(capacity)
        }
        if (count < ids.size) {
            ids[count] = id
            sizes[count] = finalSize
            count++
            return
        }
        ids[oldest] = id
        sizes[oldest] = finalSize
        oldest = (oldest + 1) % MAX
    }

    /** The final size stream [id] retired with, or -1 when it is not among the last [MAX] retired. */
    fun finalSizeOf(id: Long): Long {
        for (i in 0 until count) if (ids[i] == id) return sizes[i]
        return -1
    }

    /** Forgets the streams [gone] names: their IDs are used again (a client's streams after a rejected 0-RTT). */
    fun removeIf(gone: (Long) -> Boolean) {
        // in the order of their age, so the ring stays a ring: the kept records move to the front, oldest first
        val n = count
        val keptIds = LongArray(n)
        val keptSizes = LongArray(n)
        var kept = 0
        for (k in 0 until n) {
            val i = if (n < MAX) k else (oldest + k) % MAX
            if (gone(ids[i])) continue
            keptIds[kept] = ids[i]
            keptSizes[kept] = sizes[i]
            kept++
        }
        for (k in 0 until kept) {
            ids[k] = keptIds[k]
            sizes[k] = keptSizes[k]
        }
        count = kept
        oldest = 0
    }

    val size: Int get() = count

    companion object {
        /** The streams whose final size is kept after their retirement. */
        const val MAX = 64
        private const val FIRST = 8
        private val EMPTY = LongArray(0)
    }
}
