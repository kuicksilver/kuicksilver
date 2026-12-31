// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network.http1

import io.kuicksilver.annotations.InternalKuicksilverApi

/** One transfer coding of a Transfer-Encoding value (RFC 9112 section 6.1): its name, lower-cased, and whether it has parameters. */
@InternalKuicksilverApi
public class TransferCoding(
    public val name: String,
    public val hasParameters: Boolean,
)

/**
 * The transfer codings that the Transfer-Encoding field lines [values] list, in order, or null when the value is not
 * `#transfer-coding` (RFC 9112 section 6.1): `token *( OWS ";" OWS transfer-parameter )` with
 * `transfer-parameter = token BWS "=" BWS ( token / quoted-string )` (section 7.3), elements separated by `OWS "," OWS`
 * and empty elements ignored (RFC 9110 section 5.6.1). OWS and BWS are only SP and HTAB (RFC 9110 section 5.6.3): VT,
 * FF or U+00A0 next to `chunked` make the value invalid, not `chunked`. Names are case-insensitive (RFC 9112 section 7).
 */
@InternalKuicksilverApi
public fun transferCodingsOf(values: List<CharSequence>): List<TransferCoding>? {
    val result = ArrayList<TransferCoding>()
    for (s in values) {
        var i = 0

        fun ows() {
            while (i < s.length && isOws(s[i])) i++
        }

        fun token(): Boolean {
            val start = i
            while (i < s.length && isTchar(s[i])) i++
            return i > start
        }

        fun quotedString(): Boolean {
            if (i >= s.length || s[i] != '"') return false
            i++
            while (i < s.length) {
                val c = s[i++]
                when {
                    c == '"' -> return true
                    c == '\\' -> if (i < s.length && isQuotedPairChar(s[i])) i++ else return false
                    !isQdtext(c) -> return false
                }
            }
            return false
        }

        while (true) {
            ows()
            if (i >= s.length) break
            if (s[i] == ',') {
                i++
                continue
            }
            val start = i
            if (!token()) return null
            val name = s.substring(start, i).lowercase()
            var hasParameters = false
            while (true) {
                ows()
                if (i >= s.length || s[i] != ';') break
                i++
                ows()
                if (!token()) return null
                ows()
                if (i >= s.length || s[i] != '=') return null
                i++
                ows()
                if (!token() && !quotedString()) return null
                hasParameters = true
            }
            if (i < s.length && s[i] != ',') return null
            result += TransferCoding(name, hasParameters)
        }
    }
    return result
}

/**
 * The one length that every Content-Length value in [values] states, or null when one is not `1*DIGIT` or they differ
 * (RFC 9110 section 8.6: a list of identical values may be taken as that one value). Only SP and HTAB are OWS around a
 * value or a list element (RFC 9110 section 5.6.3). Any number of digits is valid ("Any Content-Length field value
 * greater than or equal to zero is valid", section 8.6, and a recipient MUST prevent parsing errors due to integer
 * conversion overflows): leading zeros count for nothing, and a length of 10^18 or more, which neither engine takes
 * (more than a client reads, more than a server can), is [CONTENT_LENGTH_TOO_LARGE]. One copy for both engines.
 */
@InternalKuicksilverApi
public fun contentLengthOf(values: List<CharSequence>): Long? {
    if (values.size == 1) shortLength(values[0])?.let { return it }
    var result: String? = null
    for (v in values) {
        for (part in v.split(',')) {
            val t = part.trim(::isOws)
            if (t.isEmpty() || t.any { it !in '0'..'9' }) return null
            val n = t.trimStart('0').ifEmpty { "0" }
            if (result != null && result != n) return null
            result = n
        }
    }
    return result?.let { if (it.length > 18) CONTENT_LENGTH_TOO_LARGE else it.toLong() }
}

/**
 * The length [value] states when it is 1 to 18 digits and nothing else, as almost every one is: read in place, without the
 * lists and strings that take a list apart. Null for any other value, which [contentLengthOf] judges.
 */
private fun shortLength(value: CharSequence): Long? {
    if (value.length !in 1..18) return null
    var n = 0L
    for (c in value) {
        if (c !in '0'..'9') return null
        n = n * 10 + (c - '0')
    }
    return n
}

/** What [contentLengthOf] returns for a valid length of 10^18 or more. */
@InternalKuicksilverApi
public const val CONTENT_LENGTH_TOO_LARGE: Long = Long.MAX_VALUE

/** OWS (RFC 9110 section 5.6.3). */
private fun isOws(c: Char) = c == ' ' || c == '\t'

/** tchar (RFC 9110 section 5.6.2). */
internal fun isTchar(c: Char): Boolean = c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c in "!#$%&'*+-.^_`|~"

/** obs-text (RFC 9110 section 5.5): a byte above 0x7F, here a decoded character above U+007F. */
private fun isObsText(c: Char) = c.code >= 0x80

/** qdtext (RFC 9110 section 5.6.4). */
private fun isQdtext(c: Char) = c == '\t' || c == ' ' || c.code == 0x21 || c.code in 0x23..0x5B || c.code in 0x5D..0x7E || isObsText(c)

/** What may follow a backslash in a quoted-pair (RFC 9110 section 5.6.4). */
private fun isQuotedPairChar(c: Char) = c == '\t' || c == ' ' || c.code in 0x21..0x7E || isObsText(c)

/** tchar (RFC 9110 section 5.6.2) as a byte: the request and response heads and the chunked coding's lines share it. */
@InternalKuicksilverApi
public fun isTcharByte(b: Byte): Boolean {
    val c = b.toInt() and 0xFF
    return c in 'a'.code..'z'.code || c in 'A'.code..'Z'.code || c in '0'.code..'9'.code || c.toChar() in "!#$%&'*+-.^_`|~"
}
