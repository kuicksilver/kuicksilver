// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import io.ktor.websocket.WebSocketExtensionHeader
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.ktor.network.http1.isTchar

/**
 * The extensions of the `Sec-WebSocket-Extensions` field [values] of one handshake message, in order, or null when they
 * do not conform to the ABNF of RFC 6455 section 9.1 (the recipient of such a value "MUST immediately _Fail the WebSocket
 * Connection_"). The one reading of the field on both sides: names, parameters and the check come from it.
 *
 * ```
 * extension-list = 1#extension
 * extension = token *( ";" extension-param )
 * extension-param = token [ "=" (token | quoted-string) ]
 * ```
 *
 * The rules are RFC 2616's: several fields are one list (section 4.2), a list may have empty elements but not only them
 * (section 2.1), and SP and HTAB, never another space, may stand between the tokens. A quoted value must be a token once
 * unescaped; a parameter is given as `name` or `name=value`, unescaped. No field at all is an empty list.
 */
@InternalKuicksilverApi
public fun parseWebSocketExtensionList(values: List<String>): List<WebSocketExtensionHeader>? {
    val list = ArrayList<WebSocketExtensionHeader>()
    for (value in values) if (!ExtensionListReader(value).readInto(list)) return null
    return list.takeIf { it.isNotEmpty() || values.isEmpty() }
}

/** The extension names of `Sec-WebSocket-Extensions` field [values], lower-cased, in order; null when they are malformed ([parseWebSocketExtensionList]). */
@InternalKuicksilverApi
public fun webSocketExtensionNames(values: List<String>): List<String>? = parseWebSocketExtensionList(values)?.map { it.name.lowercase() }

/** One pass over one field value ([parseWebSocketExtensionList]). */
private class ExtensionListReader(
    private val value: String,
) {
    private var at = 0

    fun readInto(list: MutableList<WebSocketExtensionHeader>): Boolean {
        while (true) {
            skipOws()
            if (at == value.length) return true
            if (skip(',')) continue // an empty list element
            list += extension() ?: return false
            skipOws()
            if (at < value.length && !skip(',')) return false
        }
    }

    private fun extension(): WebSocketExtensionHeader? {
        val name = token() ?: return null
        val parameters = ArrayList<String>()
        while (true) {
            skipOws()
            if (!skip(';')) return WebSocketExtensionHeader(name, parameters)
            skipOws()
            val parameter = token() ?: return null
            skipOws()
            if (skip('=')) {
                skipOws()
                parameters += parameter + "=" + (parameterValue() ?: return null)
            } else {
                parameters += parameter
            }
        }
    }

    private fun token(): String? {
        val from = at
        while (at < value.length && isTchar(value[at])) at++
        return if (at > from) value.substring(from, at) else null
    }

    /** `token | quoted-string`: a quote decides which, and a quoted-string that fails is never read on as a token. */
    private fun parameterValue(): String? = if (skip('"')) restOfQuotedToken() else token()

    /** The rest of a quoted-string, its opening quote read, whose unescaped content is a token; null for anything else. */
    private fun restOfQuotedToken(): String? {
        val b = StringBuilder()
        while (at < value.length) {
            var c = value[at++]
            if (c == '"') return b.toString().ifEmpty { null }
            if (c == '\\') c = if (at < value.length) value[at++] else return null
            if (!isTchar(c)) return null
            b.append(c)
        }
        return null
    }

    private fun skip(c: Char): Boolean = (at < value.length && value[at] == c).also { if (it) at++ }

    private fun skipOws() {
        while (at < value.length && (value[at] == ' ' || value[at] == '\t')) at++
    }
}
