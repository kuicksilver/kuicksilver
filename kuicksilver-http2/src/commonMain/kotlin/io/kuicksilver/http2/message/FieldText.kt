// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.message

/*
 * Field values between the application's text and the wire's octets. RFC 9110 section 5.5: a field value is octets, "a
 * recipient SHOULD treat other allowed octets in field content (i.e., obs-text) as opaque data", obs-text being 0x80-0xFF,
 * and none has a character encoding of its own. As over HTTP/1.1, a value with characters outside ASCII is sent as UTF-8,
 * and a received one is read as UTF-8 when it is that, else octet by octet as ISO-8859-1.
 *
 * HPACK, its tables and every field section size take a value as octets, one char for each (U+0000-U+00FF), so the
 * conversion is made once on the way out, before a section is measured, and once on the way in, after it was. It covers
 * the regular fields: a pseudo-header field's value (a method, a scheme, an authority, a path, a status) is ASCII where it
 * is valid, and stays as it is. The HTTP/3 copy has the same rules (ADR-0017).
 */

/** The octets [value] is sent as: UTF-8, for which it must have no unpaired surrogate (the field checks refuse one). ASCII is its own octets. */
internal fun fieldOctets(value: String): String {
    if (value.isAscii()) return value
    require(!value.hasUnpairedSurrogate()) { "a field value with an unpaired surrogate has no UTF-8 octets" }
    val octets = value.encodeToByteArray()
    return CharArray(octets.size) { (octets[it].toInt() and 0xFF).toChar() }.concatToString()
}

/** The text of a value received as [octets]: UTF-8 where they are that (RFC 3629, strictly), else ISO-8859-1. */
internal fun fieldText(octets: String): String =
    if (octets.isAscii() || !octets.isUtf8()) octets else ByteArray(octets.length) { octets[it].code.toByte() }.decodeToString()

/** [fieldOctets] of the regular fields' values; [this] when all are ASCII. */
internal fun List<Pair<String, String>>.withOctetValues(): List<Pair<String, String>> = mapValues(::fieldOctets)

/** [fieldText] of the regular fields' values; [this] when all are ASCII. */
internal fun List<Pair<String, String>>.withTextValues(): List<Pair<String, String>> = mapValues(::fieldText)

private inline fun List<Pair<String, String>>.mapValues(convert: (String) -> String): List<Pair<String, String>> =
    if (all { it.second.isAscii() }) {
        this
    } else {
        map { f -> if (f.first.startsWith(':') || f.second.isAscii()) f else f.first to convert(f.second) }
    }

private fun String.isAscii(): Boolean = all { it.code < 0x80 }

/** A surrogate that is no half of a pair: no character, so UTF-8 has no octets for it (RFC 3629 section 3). */
internal fun String.hasUnpairedSurrogate(): Boolean {
    var i = 0
    while (i < length) {
        val c = this[i++]
        if (!c.isSurrogate()) continue
        if (c.isLowSurrogate() || i == length || !this[i].isLowSurrogate()) return true
        i++
    }
    return false
}

/** Whether the octets of [this] are well-formed UTF-8 (RFC 3629 section 4): no overlong form, surrogate or value above U+10FFFF. */
private fun String.isUtf8(): Boolean {
    var i = 0
    while (i < length) {
        val lead = this[i++].code
        if (lead < 0x80) continue
        // how many octets follow, and the range of the first of them, which excludes what is not well-formed
        val (more, first) =
            when (lead) {
                in 0xC2..0xDF -> 1 to 0x80..0xBF
                0xE0 -> 2 to 0xA0..0xBF
                0xED -> 2 to 0x80..0x9F
                in 0xE1..0xEF -> 2 to 0x80..0xBF
                0xF0 -> 3 to 0x90..0xBF
                in 0xF1..0xF3 -> 3 to 0x80..0xBF
                0xF4 -> 3 to 0x80..0x8F
                else -> return false
            }
        if (i + more > length || this[i].code !in first) return false
        for (k in 1 until more) if (this[i + k].code !in 0x80..0xBF) return false
        i += more
    }
    return true
}
