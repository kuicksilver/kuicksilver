// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

/**
 * The values of the `content-length` field lines in the first field section a server sent on a connection, in order, read
 * from its octets: HPACK (RFC 7541 section 6) or, with [qpack], QPACK without a dynamic table (RFC 9204 section 4.5). A
 * client's own parser is no witness here: it makes several equal lines one before a test sees them. Only the field's static
 * names and the digits' Huffman codes are known; every other field is skipped.
 */
internal fun contentLengthLines(
    section: ByteArray,
    qpack: Boolean,
): List<String> = ContentLengthReader(section, qpack).read()

private class ContentLengthReader(
    private val bytes: ByteArray,
    private val qpack: Boolean,
) {
    private var at = 0

    private fun octet() = bytes[at].toInt() and 0xff

    /** An integer with a prefix of [bits] bits (RFC 7541 section 5.1). */
    private fun int(bits: Int): Int {
        val max = (1 shl bits) - 1
        var v = octet() and max
        at++
        if (v < max) return v
        var shift = 0
        while (true) {
            val b = octet()
            at++
            v += (b and 0x7f) shl shift
            shift += 7
            if (b and 0x80 == 0) return v
        }
    }

    /** A string whose length has a prefix of [bits] bits, the Huffman flag in front of it; "?" for a coded one that is not digits. */
    private fun string(bits: Int = 7): String {
        val coded = octet() and (1 shl bits) != 0
        val n = int(bits)
        val raw = bytes.copyOfRange(at, at + n)
        at += n
        return if (coded) digits(raw) else raw.decodeToString()
    }

    private fun digits(raw: ByteArray): String {
        val bits = raw.joinToString("") { (it.toInt() and 0xff).toString(2).padStart(8, '0') }
        val out = StringBuilder()
        var i = 0
        while (i < bits.length) {
            val rest = bits.substring(i)
            if (rest.length < 8 && rest.all { it == '1' }) return out.toString() // the padding (RFC 7541 section 5.2)
            val d = DIGIT_CODES.indexOfFirst { rest.startsWith(it) }
            if (d < 0) return "?"
            out.append(d)
            i += DIGIT_CODES[d].length
        }
        return out.toString()
    }

    fun read(): List<String> = if (qpack) qpack() else hpack()

    private fun qpack(): List<String> {
        val out = ArrayList<String>()
        int(8) // Required Insert Count
        int(7) // Base
        while (at < bytes.size) {
            val b = octet()
            when {
                b and 0x80 != 0 -> {
                    check(b and 0x40 != 0) { "a dynamic reference: this client allows no dynamic table" }
                    if (int(6) == 4) out += "0" // static entry 4 is content-length: 0
                }

                b and 0x40 != 0 -> {
                    check(b and 0x10 != 0) { "a dynamic name reference: this client allows no dynamic table" }
                    val name = int(4)
                    val value = string()
                    if (name == 4) out += value
                }

                else -> {
                    check(b and 0x20 != 0) { "a post-base reference: this client allows no dynamic table" }
                    val name = string(3)
                    val value = string()
                    if (name == "content-length") out += value
                }
            }
        }
        return out
    }

    private fun hpack(): List<String> {
        val out = ArrayList<String>()
        val table = ArrayDeque<String?>() // the dynamic table, newest first: a content-length's value, null for another field

        fun literal(
            prefix: Int,
            keep: Boolean,
        ) {
            val index = int(prefix)
            val length = if (index == 0) string() == "content-length" else index == 28 || (index > 61 && table[index - 62] != null)
            val value = string()
            if (length) out += value
            if (keep) table.addFirst(value.takeIf { length })
        }
        while (at < bytes.size) {
            val b = octet()
            when {
                b and 0x80 != 0 -> {
                    val index = int(7)
                    if (index > 61) table[index - 62]?.let { out += it }
                }

                b and 0x40 != 0 -> {
                    literal(6, keep = true)
                }

                b and 0x20 != 0 -> {
                    int(5) // a table size update
                }

                else -> {
                    literal(4, keep = false)
                }
            }
        }
        return out
    }

    private companion object {
        /** The Huffman codes of '0' to '9' (RFC 7541 appendix B). */
        val DIGIT_CODES =
            listOf("00000", "00001", "00010", "011001", "011010", "011011", "011100", "011101", "011110", "011111")
    }
}
