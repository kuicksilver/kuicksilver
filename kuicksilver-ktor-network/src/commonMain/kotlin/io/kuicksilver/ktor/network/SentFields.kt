// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.kuicksilver.annotations.InternalKuicksilverApi

/**
 * Fails with IllegalArgumentException when the header field an application set does not match the grammar a sender MUST
 * keep to (RFC 9110 section 2.2): a name that is no token (section 5.1), a value with a control character other than HTAB,
 * with DEL (section 5.5) or with an unpaired surrogate, which has no octets to be sent as, or a Content-Length that is not
 * `1*DIGIT` (section 8.6). Whitespace around a value is not part of it and passes. Ktor's own check of a header stops only
 * characters below SP and delimiters. The message names the field, never its value.
 *
 * A value with a character outside ASCII is within the grammar (obs-text, sent as UTF-8); it fails too when
 * [allowNonAscii] is false, the engines' `allowNonAsciiFieldValues`.
 *
 * One check for both engines and every version of HTTP, run before anything of the message goes out.
 */
@InternalKuicksilverApi
public fun checkSentField(
    name: String,
    value: String,
    allowNonAscii: Boolean,
) {
    require(
        name.isToken(),
    ) { "the header field name \"${name.escaped()}\" is not a token (RFC 9110 section 5.1)" }
    var i = 0
    while (i < value.length) {
        val c = value[i++]
        require(
            (c >= ' ' || c == '\t') && c != '\u007f',
        ) { "the value of the header field $name has a control character (RFC 9110 section 5.5)" }
        if (c.code < 0x80) continue
        require(allowNonAscii) { "the value of the header field $name has a character outside ASCII, and allowNonAsciiFieldValues is off" }
        if (!c.isSurrogate()) continue
        require(c.isHighSurrogate() && i < value.length && value[i].isLowSurrogate()) {
            "the value of the header field $name has an unpaired surrogate, which cannot be sent"
        }
        i++
    }
    if (name.equals("Content-Length", ignoreCase = true)) {
        val length = value.trim(' ', '\t')
        require(
            length.isNotEmpty() && length.all { it in '0'..'9' },
        ) { "the value of Content-Length is not 1*DIGIT (RFC 9110 section 8.6)" }
    }
}

/** Fails with IllegalArgumentException when [method] is no token (RFC 9110 section 9.1), as [checkSentField] for a field. */
@InternalKuicksilverApi
public fun checkSentMethod(method: String) {
    require(method.isToken()) { "the method \"${method.escaped()}\" is not a token (RFC 9110 section 9.1)" }
}

private fun String.isToken(): Boolean = isNotEmpty() && all(::isTchar)

/** RFC 9110 section 5.6.2. */
private fun isTchar(c: Char): Boolean = c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c in "!#$%&'*+-.^_`|~"

/** Printable, for a message or a log. */
private fun String.escaped(): String =
    take(100).map { if (it in ' '..'~') it.toString() else "\\u" + it.code.toString(16).padStart(4, '0') }.joinToString("")
