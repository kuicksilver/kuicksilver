// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.request.HttpRequestData
import io.ktor.http.HttpMethod
import io.ktor.http.Url
import io.ktor.http.fullPath
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.ktor.network.http1.isTcharByte

/**
 * The target of a request for this URL, one text for every protocol: the origin-form of HTTP/1.1 (`absolute-path [ "?"
 * query ]`, RFC 9112 section 3.2.1; the end of the absolute-form too) and the `:path` of HTTP/2 and HTTP/3 (RFC 9113 section
 * 8.3.1, RFC 9114 section 4.3.1). A URL without a path has the path `/`, also before a query (`?a=1` is `/?a=1`, RFC 9110
 * section 4.2.3); for an OPTIONS ([method]) whose URL has neither it is [SERVER_WIDE] (RFC 9112 section 3.2.4 and the two
 * sections above). No fragment.
 *
 * Ktor's parser encodes a path and keeps a query as it was typed, so what RFC 3986 has no place for in a path or a query
 * (`pchar / "/" / "?"`, sections 3.3 and 3.4) is percent-encoded here as UTF-8 (section 2.5): a space, `|`, `"`, `{`, `[`,
 * a letter outside ASCII. An escape that is there stays as written; a `%` that starts none (Ktor's parser
 * lets none through) would be data, `%25`. A control character fails with [IllegalArgumentException]: no URL has one.
 */
internal fun Url.requestTarget(method: HttpMethod? = null): String {
    val path = fullPath
    if (path.isEmpty() && method == HttpMethod.Options) return SERVER_WIDE
    val target = if (path.startsWith('/')) path else "/$path"
    if (target.indices.all { target.isTargetChar(it) }) return target
    return buildString(target.length + 16) {
        var i = 0
        while (i < target.length) {
            val c = target[i]
            val pair = c.isHighSurrogate() && i + 1 < target.length && target[i + 1].isLowSurrogate()
            when {
                target.isTargetChar(i) -> append(c)

                c < ' ' || c == '\u007f' -> throw IllegalArgumentException("a control character in the path or query of the request's URL")

                // half a pair stands for no character: U+FFFD, on every platform
                c.isSurrogate() && !pair -> appendEscaped("\uFFFD")

                else -> appendEscaped(target.substring(i, if (pair) i + 2 else i + 1))
            }
            i += if (pair) 2 else 1
        }
    }
}

/** Whether the character at [i] goes into a request-target as it is: a `pchar`, `/`, `?`, or the `%` of an escape. */
private fun String.isTargetChar(i: Int): Boolean =
    when (val c = this[i]) {
        in 'a'..'z', in 'A'..'Z', in '0'..'9' -> true
        '%' -> i + 2 < length && this[i + 1].isHexDigit() && this[i + 2].isHexDigit()
        else -> c in "-._~!$&'()*+,;=:@/?"
    }

private fun Char.isHexDigit(): Boolean = this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'

private fun StringBuilder.appendEscaped(text: String) {
    for (b in text.encodeToByteArray()) {
        append('%').append(HEX[(b.toInt() shr 4) and 0xF]).append(HEX[b.toInt() and 0xF])
    }
}

private const val HEX = "0123456789ABCDEF"

/** This method's name, which is a token (RFC 9110 section 9.1), else [IllegalArgumentException]. */
@OptIn(InternalKuicksilverApi::class)
internal fun HttpMethod.requireToken(): String {
    require(value.isNotEmpty() && value.all { it.code < 0x80 && isTcharByte(it.code.toByte()) }) {
        "the request's method is not a token (RFC 9110 section 9.1)"
    }
    return value
}

/** Fails with [IllegalArgumentException] when [request] has a method, a target or a Content-Length no protocol can send. */
internal fun requireSendable(request: HttpRequestData) {
    request.method.requireToken()
    request.url.requestTarget()
    declaredContentLength(request)
}
