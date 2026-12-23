// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.core

/**
 * Content of one stream that arrived and was not read yet, in order. The peer's window counts its bytes, and the arrays
 * that hold them stay in proportion to those: at most two for each [SEGMENT] bytes held and one more, no larger than twice
 * what is held, however small the DATA frames were (RFC 9113 section 6.1 sets no lower bound on one). A frame that does not
 * fit the last segment is kept as it came, not copied.
 *
 * Not thread-safe: the owner's lock covers every call. A [ContentPiece] taken out may be read without it: what is added
 * afterwards goes behind it in the array or into another one.
 */
internal class ContentQueue {
    /** Content up to [end] of [bytes]; what follows it is free when the array was made here ([own]). */
    private class Segment(
        var bytes: ByteArray,
        var end: Int,
        var own: Boolean,
    )

    private val segments = ArrayDeque<Segment>()

    /** Bytes of the first segment taken already. */
    private var head = 0

    /** Bytes held. */
    var size: Long = 0
        private set

    /** How many arrays hold the content, and their size together (test hooks: the memory behind [size]). */
    internal val arrayCount: Int get() = segments.size
    internal val capacity: Long get() = segments.sumOf { it.bytes.size.toLong() }

    fun isEmpty(): Boolean = size == 0L

    /** Adds [data], which the caller gives away. */
    fun add(data: ByteArray) {
        if (data.isEmpty()) return
        size += data.size
        val last = segments.lastOrNull()
        val from = if (segments.size == 1) head else 0
        if (last == null || last.end - from + data.size > SEGMENT) {
            segments.addLast(Segment(data, data.size, own = false))
            return
        }
        if (!last.own || last.end + data.size > last.bytes.size) {
            // room for as much again, so each byte is copied about once however small the pieces are; what was taken out
            // keeps the old array
            val held = last.end - from
            val grown = ByteArray((2 * (held + data.size)).coerceIn(MIN_ARRAY, SEGMENT))
            last.bytes.copyInto(grown, 0, from, last.end)
            last.bytes = grown
            last.end = held
            last.own = true
            if (segments.size == 1) head = 0
        }
        data.copyInto(last.bytes, last.end)
        last.end += data.size
    }

    /** Takes up to [max] bytes off the front, in order. */
    fun take(max: Long): List<ContentPiece> {
        if (isEmpty() || max <= 0) return emptyList()
        val taken = ArrayList<ContentPiece>(minOf(segments.size, 8))
        var left = minOf(max, size)
        while (left > 0) {
            val s = segments.first()
            val k = minOf((s.end - head).toLong(), left).toInt()
            taken += ContentPiece(s.bytes, head, head + k)
            left -= k
            size -= k
            head += k
            if (head == s.end) {
                segments.removeFirst()
                head = 0
            }
        }
        return taken
    }

    /** Drops everything; returns how many bytes that was. */
    fun clear(): Long {
        val dropped = size
        segments.clear()
        head = 0
        size = 0
        return dropped
    }

    internal companion object {
        /** Small frames are gathered in arrays of up to this size. */
        const val SEGMENT = 4_096
        private const val MIN_ARRAY = 64
    }
}

/** Bytes [from] until [to] of [bytes]: content taken off a [ContentQueue]. */
internal class ContentPiece(
    val bytes: ByteArray,
    val from: Int,
    val to: Int,
)
