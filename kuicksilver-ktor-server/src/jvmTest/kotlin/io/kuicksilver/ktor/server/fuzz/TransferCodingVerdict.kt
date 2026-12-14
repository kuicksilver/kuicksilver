// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server.fuzz

// This file is the same in the fuzz packages of kuicksilver-ktor-client and kuicksilver-ktor-server but for its package
// line: tools/check/fuzz-case-sync.sh fails when a copy drifts. Change them together. It shares nothing with the engines'
// own reading of Transfer-Encoding (h1/FramingFields.kt), which the HTTP/1.1 targets compare with it.

/** What a Transfer-Encoding field says about the framing of a message. */
internal enum class TransferCodingVerdict {
    /** The value is not `#transfer-coding`, chunked is listed twice, or the final chunked has parameters. */
    INVALID,

    /** chunked is the final coding, once and without parameters. */
    CHUNKED_FINAL,

    /** No coding, or a final coding other than chunked. */
    OTHER,
}

/**
 * The verdict on the Transfer-Encoding field lines [values], read from the ABNF alone: RFC 9112 section 6.1
 * `Transfer-Encoding = #transfer-coding`, section 7.3 `transfer-coding = token *( OWS ";" OWS transfer-parameter )`,
 * `transfer-parameter = token BWS "=" BWS ( token / quoted-string )`; RFC 9110 section 5.6.1 lists (elements separated by
 * `OWS "," OWS`, empty elements ignored; each field line a list of its own, their elements in order), 5.6.2 token, 5.6.3
 * OWS and BWS (SP and HTAB only), 5.6.4 quoted-string with qdtext and quoted-pair (obs-text: any character above U+007F,
 * the bytes of a decoded field). Coding names are case-insensitive (RFC 9112 section 7). chunked twice is invalid
 * (section 6.1: a sender MUST NOT apply it more than once), and so are parameters on the final chunked (section 7.1
 * defines none).
 */
internal fun transferCodingVerdict(values: List<String>): TransferCodingVerdict {
    val codings = ArrayList<Pair<String, Boolean>>() // name, has parameters
    // each field line is a list of its own (a quoted-string never runs on into the next line); their codings add up
    for (s in values) {
        var at = 0
        while (true) {
            at = OWS.find(s, at)!!.range.last + 1
            if (at >= s.length) break
            if (s[at] == ',') {
                at++ // an empty element
                continue
            }
            val nameEnd = tokenEnd(s, at)
            if (nameEnd == at) return TransferCodingVerdict.INVALID
            val paramsEnd = parametersEnd(s, nameEnd)
            codings += s.substring(at, nameEnd).lowercase() to (paramsEnd > nameEnd)
            at = paramsEnd
            val end = SEPARATOR.find(s, at)?.takeIf { it.range.first == at } ?: return TransferCodingVerdict.INVALID
            at = end.range.last + 1
        }
    }
    if (codings.count { it.first == "chunked" } > 1) return TransferCodingVerdict.INVALID
    val last = codings.lastOrNull() ?: return TransferCodingVerdict.OTHER
    if (last.first != "chunked") return TransferCodingVerdict.OTHER
    return if (last.second) TransferCodingVerdict.INVALID else TransferCodingVerdict.CHUNKED_FINAL
}

// The element is scanned by hand, not with a regex: java.util.regex recurses once per repetition of a group, so a long
// quoted-string or many parameters overflowed the stack of the fuzz target (an oracle failure, not the engine's).

private fun isTchar(c: Char): Boolean = c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c in "!#$%&'*+.^_`|~-"

private fun isQdtext(c: Char): Boolean =
    c == '\t' || c == ' ' || c == '\u0021' || c in '\u0023'..'\u005B' || c in '\u005D'..'\u007E' || c >= '\u0080'

private fun isQuotedPairChar(c: Char): Boolean = c == '\t' || c == ' ' || c in '\u0021'..'\u007E' || c >= '\u0080'

/** The end of the token at [from] (RFC 9110 section 5.6.2), [from] itself when there is none. */
private fun tokenEnd(
    s: String,
    from: Int,
): Int {
    var i = from
    while (i < s.length && isTchar(s[i])) i++
    return i
}

private fun owsEnd(
    s: String,
    from: Int,
): Int {
    var i = from
    while (i < s.length && (s[i] == ' ' || s[i] == '\t')) i++
    return i
}

/** The end of the quoted-string at [from] (RFC 9110 section 5.6.4), or -1 when there is none. */
private fun quotedEnd(
    s: String,
    from: Int,
): Int {
    if (from >= s.length || s[from] != '"') return -1
    var i = from + 1
    while (i < s.length) {
        val c = s[i]
        when {
            c == '"' -> return i + 1
            c == '\\' -> if (i + 1 < s.length && isQuotedPairChar(s[i + 1])) i += 2 else return -1
            isQdtext(c) -> i++
            else -> return -1
        }
    }
    return -1
}

/**
 * The end of the `*( OWS ";" OWS transfer-parameter )` after a coding name at [from]: each parameter is taken whole or
 * not at all, as the regex `(?:PARAMETER)*` did (a parameter that does not complete leaves the end before it).
 */
private fun parametersEnd(
    s: String,
    from: Int,
): Int {
    var end = from
    while (true) {
        var i = owsEnd(s, end)
        if (i >= s.length || s[i] != ';') return end
        i = owsEnd(s, i + 1)
        val name = tokenEnd(s, i)
        if (name == i) return end
        i = owsEnd(s, name)
        if (i >= s.length || s[i] != '=') return end
        i = owsEnd(s, i + 1)
        val value = tokenEnd(s, i).takeIf { it > i } ?: quotedEnd(s, i)
        if (value < 0) return end
        end = value
    }
}

private val OWS = Regex("\\G[ \\t]*")
private val SEPARATOR = Regex("\\G[ \\t]*(?:,|\\z)")
