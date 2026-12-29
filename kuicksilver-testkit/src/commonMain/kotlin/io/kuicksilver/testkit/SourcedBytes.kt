// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testkit

import kotlin.math.abs

/**
 * The bytes one sender writes, each computed from [connection], [stream] and its offset, so that a byte that turns up where it
 * does not belong says whose it is and from where ([SourcedCheck], [sourceOf]). The numbers are the test's own; a sender in
 * each direction takes a stream number of its own.
 *
 * Each [CELL] bytes are one cell: the three numbers and a check of them, mixed so that no two cells are alike and none looks
 * like text, a frame header or zeros. A run of [ENOUGH] bytes holds a whole cell wherever it was cut, and needs no list of the
 * streams there are to be read.
 */
public class SourcedBytes(
    /** 0..2^24-1. */
    public val connection: Int,
    /** 0..2^40-1. */
    public val stream: Long,
) {
    init {
        require(connection in 0 until (1 shl 24)) { "connection $connection" }
        require(stream in 0L until (1L shl 40)) { "stream $stream" }
    }

    /** Writes the bytes of the stream's [offset] and on into [into], from [from] until [until]. */
    public fun fill(
        into: ByteArray,
        offset: Long,
        from: Int = 0,
        until: Int = into.size,
    ) {
        var at = offset
        var i = from
        while (i < until) {
            val cell = cell(at / CELL)
            var k = (at % CELL).toInt()
            while (k < CELL && i < until) {
                into[i++] = cell.byteAt(k++)
                at++
            }
        }
    }

    /** The [size] bytes from [offset] on. */
    public fun bytes(
        offset: Long,
        size: Int,
    ): ByteArray = ByteArray(size).also { fill(it, offset) }

    /** A check for the reader of these bytes. */
    public fun check(): SourcedCheck = SourcedCheck(this)

    private fun cell(index: Long): Cell {
        val who = (connection.toLong() shl 40) or stream
        return Cell.encode(who, (index shl 24) or checkOf(who, index))
    }

    override fun toString(): String = "connection $connection stream $stream"

    public companion object {
        /** Bytes of one cell. */
        public const val CELL: Int = 16

        /** So many bytes in a row hold a whole cell, wherever they begin. */
        public const val ENOUGH: Int = 2 * CELL - 1
    }
}

/** Where a byte comes from: the byte of [offset] that [connection]'s [stream] writes. */
public data class ByteSource(
    public val connection: Int,
    public val stream: Long,
    public val offset: Long,
) {
    override fun toString(): String = "connection $connection stream $stream offset $offset"
}

/** Whose the byte at [from] is, by the first whole cell of [bytes] in [from] until [until]; null: no [SourcedBytes] are there. */
public fun sourceOf(
    bytes: ByteArray,
    from: Int = 0,
    until: Int = bytes.size,
): ByteSource? {
    for (at in from..until - SourcedBytes.CELL) {
        val cell = Cell.decode(bytes, at) ?: continue
        val offset = cell.offset - (at - from)
        // a stream that begins within these bytes: the ones before it are not its own
        if (offset >= 0) return cell.copy(offset = offset)
    }
    return null
}

/** Bytes that are not the ones their stream was given. */
public class CorruptDataError(
    message: String,
) : AssertionError(message)

/**
 * Reads what arrived of [expected] in order. The first byte that is not the stream's own fails the check with whose it is and
 * its offset there, once [LOOK] bytes from it on were seen or the reader asks for the end: [prefix] where the stream was cut,
 * [whole] where it ended well. One of the two must be called, or a wrong byte among the last ones goes unreported.
 *
 * For one coroutine at a time.
 */
public class SourcedCheck(
    private val expected: SourcedBytes,
) {
    /** Bytes that were the stream's own. */
    public var received: Long = 0L
        private set

    private var own = ByteArray(0)
    private val seen = ByteArray(LOOK)
    private var seenCount = 0

    /** Takes the next bytes that arrived: those of [bytes] from [from] until [until]. */
    public fun accept(
        bytes: ByteArray,
        from: Int = 0,
        until: Int = bytes.size,
    ) {
        var at = from
        if (seenCount == 0) {
            val size = until - from
            if (own.size < size) own = ByteArray(size)
            expected.fill(own, received, 0, size)
            while (at < until && bytes[at] == own[at - from]) at++
            received += at - from
        }
        if (at == until) return
        val take = minOf(until - at, LOOK - seenCount)
        bytes.copyInto(seen, seenCount, at, at + take)
        seenCount += take
        if (seenCount == LOOK) fail()
    }

    /** The stream was cut: what came is the beginning of it. Returns its length. */
    public fun prefix(): Long {
        if (seenCount > 0) fail()
        return received
    }

    /** The stream ended well: it is [size] bytes long and all of them came. */
    public fun whole(size: Long) {
        prefix()
        if (received != size) throw CorruptDataError("$expected: it ended after $received bytes, and $size were written")
    }

    private fun fail(): Nothing =
        throw CorruptDataError(
            "$expected offset $received: ${verdict()} Got ${hex(
                seen,
                seenCount,
            )}, not ${hex(expected.bytes(received, seenCount), seenCount)}",
        )

    private fun verdict(): String {
        // the first whole cell of anyone's but the stream's own in its place
        for (at in 0..seenCount - SourcedBytes.CELL) {
            val cell = Cell.decode(seen, at) ?: continue
            if (cell.own() && cell.offset == received + at) return "$at bytes ${ofNobody(at)}, then it goes on as it should."
            val before = minOf(at.toLong(), cell.offset).toInt()
            val source = SourcedBytes(cell.connection, cell.stream)
            val begins = cell.offset - before
            val theirs = source.bytes(begins, seenCount - (at - before))
            var first = at - before
            while (seen[first] != theirs[first - (at - before)]) first++
            var end = at
            while (end < seenCount && seen[end] == theirs[end - (at - before)]) end++
            val from = begins + first - (at - before)
            val lead = if (first == 0) "" else "$first bytes ${ofNobody(first)}, then "
            val run = "${end - first}${if (end == seenCount) " or more" else ""} bytes"
            return if (cell.own()) {
                "$lead$run of its own from offset $from, ${shift(
                    from - received - first,
                )}."
            } else {
                "$lead$run of $source from offset $from."
            }
        }
        shiftOfAFew()?.let { return it }
        return if (seenCount <
            SourcedBytes.ENOUGH
        ) {
            "$seenCount bytes at its end, too few to say whose."
        } else {
            "$seenCount or more bytes ${ofNobody(seenCount)}."
        }
    }

    private fun ByteSource.own() = connection == expected.connection && stream == expected.stream

    private fun ofNobody(count: Int) = if (count < SourcedBytes.ENOUGH) "that hold no whole cell of anyone" else "that are nobody's"

    /** The last bytes of a stream, too few for a whole cell, are its own from near by: the usual lost or doubled piece. */
    private fun shiftOfAFew(): String? {
        if (seenCount < FEW) return null
        val first = maxOf(0L, received - NEAR)
        val near = expected.bytes(first, (received - first).toInt() + NEAR + seenCount)
        val found =
            (0..near.size - seenCount)
                .filter { at -> (0 until seenCount).all { near[at + it] == seen[it] } }
                .minByOrNull { abs(first + it - received) } ?: return null
        val from = first + found
        return "its last $seenCount bytes are its own from offset $from, ${shift(from - received)}."
    }

    private fun shift(by: Long): String = if (by > 0) "$by ahead: as many are lost or late" else "${-by} back: they came before"

    private companion object {
        /** Bytes looked at from the first wrong one on: three whole cells, wherever they begin. */
        const val LOOK = 4 * SourcedBytes.CELL

        /** Fewer bytes than this are found by chance. */
        const val FEW = 4

        /** How far from its place a short piece is looked for. */
        const val NEAR = 1 shl 16

        fun hex(
            bytes: ByteArray,
            count: Int,
        ): String = bytes.copyOf(minOf(count, 24)).toHexString() + if (count > 24) "..." else ""
    }
}

/** The 24 bits that tell a cell from 16 bytes of anything else. */
private fun checkOf(
    who: Long,
    index: Long,
): Long = mix(who xor mix(index)) ushr 40

/** One cell: two words, scrambled by three rounds of a Feistel network, which can be undone. */
private class Cell(
    private val a: Long,
    private val b: Long,
) {
    fun byteAt(k: Int): Byte = (if (k < 8) a ushr (8 * k) else b ushr (8 * (k - 8))).toByte()

    companion object {
        private const val K1 = 0x243f6a8885a308d3L
        private const val K2 = 0x13198a2e03707344L
        private const val K3 = 0x24a4093822299f31L

        fun encode(
            who: Long,
            where: Long,
        ): Cell {
            var a = who
            var b = where
            b = b xor mix(a + K1)
            a = a xor mix(b + K2)
            b = b xor mix(a + K3)
            return Cell(a, b)
        }

        /** The source of the cell that begins at [at]; null when none does. */
        fun decode(
            bytes: ByteArray,
            at: Int,
        ): ByteSource? {
            var a = word(bytes, at)
            var b = word(bytes, at + 8)
            b = b xor mix(a + K3)
            a = a xor mix(b + K2)
            b = b xor mix(a + K1)
            val index = b ushr 24
            if (b and 0xffffffL != checkOf(a, index)) return null
            return ByteSource((a ushr 40).toInt(), a and 0xffffffffffL, index * SourcedBytes.CELL)
        }

        private fun word(
            bytes: ByteArray,
            at: Int,
        ): Long {
            var w = 0L
            for (k in 7 downTo 0) w = (w shl 8) or (bytes[at + k].toLong() and 0xff)
            return w
        }
    }
}

/** The finalizer of MurmurHash3: every bit of the result depends on every bit of [x]. */
internal fun mix(x: Long): Long {
    var h = x
    h = (h xor (h ushr 33)) * -0xae502812aa7333L
    h = (h xor (h ushr 33)) * -0x3b314601e57a13adL
    return h xor (h ushr 33)
}
