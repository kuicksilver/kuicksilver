// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import io.ktor.http.Headers
import io.ktor.http.HeadersBuilder
import io.ktor.http.HttpHeaders
import io.kuicksilver.ktor.server.h3.hostField
import kotlin.io.encoding.Base64
import kotlin.random.Random

/**
 * The one place an HTTP/2 or HTTP/3 request's fields become Ktor's headers, for every call over either protocol, an
 * Extended CONNECT for a WebSocket included ([webSocketUpgradeHeaders]): [fields] (lower-case names, wire order) as
 * they came, the split `cookie` fields joined into one with "; " (RFC 9113 section 8.2.3, RFC 9114 section 4.2.1), and,
 * when the request has no `host` field, `Host` from [authority] without the userinfo a scheme other than http and https
 * may carry ([hostField]; Host is `uri-host [ ":" port ]`, RFC 9110 section 7.2), which HTTP/1.1 routing and Ktor's
 * `host()` matchers rely on.
 */
internal fun requestHeaders(
    fields: List<Pair<String, String>>,
    authority: String?,
): HeadersBuilder {
    val b = HeadersBuilder()
    val cookies = ArrayList<String>()
    for ((n, v) in fields) if (n == "cookie") cookies += v else b.append(n, v)
    if (cookies.isNotEmpty()) b.append("cookie", cookies.joinToString("; "))
    if (b["host"] == null) authority?.let { b.append("host", hostField(it)) }
    return b
}

/**
 * The synthetic HTTP/1.1 upgrade request Ktor's `webSocket {}` routes know, for an Extended CONNECT with `:protocol =
 * websocket` over HTTP/2 (RFC 8441) or HTTP/3 (RFC 9220): the request's headers as every other call's
 * ([requestHeaders]), then `Connection: Upgrade`, `Upgrade: websocket` and a random `Sec-WebSocket-Key` in place of any
 * the client sent, which Ktor's handshake needs (RFC 8441 section 5: the key and its accept are not part of the
 * exchange; neither goes on the wire). The client's `sec-websocket-version` is used as RFC 6455 defines it: none, or one
 * other than 13, is refused (`webSocketHandshakeRefusal`), never made up here.
 */
internal fun webSocketUpgradeHeaders(
    fields: List<Pair<String, String>>,
    authority: String?,
): Headers {
    val b = requestHeaders(fields, authority)
    b[HttpHeaders.Connection] = "Upgrade"
    b[HttpHeaders.Upgrade] = WEBSOCKET_PROTOCOL
    joinWebSocketLists(b)
    b.remove(HttpHeaders.SecWebSocketKey)
    b.append(HttpHeaders.SecWebSocketKey, Base64.encode(Random.nextBytes(16)))
    return b.build()
}

/**
 * The list fields of a WebSocket opening handshake, which "MAY appear multiple times in an HTTP request (which is
 * logically the same as a single [one] that contains all values)" (RFC 6455 sections 11.3.2 and 11.3.4).
 */
private val WEBSOCKET_LIST_FIELDS = listOf(HttpHeaders.SecWebSocketExtensions, HttpHeaders.SecWebSocketProtocol)

/** Whether [headers] has one of the [WEBSOCKET_LIST_FIELDS] more than once. */
internal fun hasSplitWebSocketLists(headers: Headers): Boolean = WEBSOCKET_LIST_FIELDS.any { (headers.getAll(it)?.size ?: 0) > 1 }

/**
 * Joins each of the [WEBSOCKET_LIST_FIELDS] of an upgrade request that [b] has more than once into one, in order: Ktor's
 * WebSocket plugin and its routes read the first field only.
 */
internal fun joinWebSocketLists(b: HeadersBuilder) {
    for (name in WEBSOCKET_LIST_FIELDS) {
        val values = b.getAll(name) ?: continue
        if (values.size > 1) b[name] = values.joinToString(", ")
    }
}

/**
 * How many field lines an HTTP/2 or HTTP/3 request's header section [fields] (regular fields, pseudo-header fields left
 * out) counts against `maxFieldLines`, as an HTTP/1.1 head counts its lines: one per field, the `cookie` fields a client
 * split into crumbs (RFC 9113 section 8.2.3, RFC 9114 section 4.2.1) as the one field they are joined into
 * ([requestHeaders]), so a browser's many crumbs are one line, as they are over HTTP/1.1.
 */
internal fun fieldLineCount(fields: List<Pair<String, String>>): Int {
    var count = 0
    var cookie = false
    for ((n, _) in fields) if (n == "cookie") cookie = true else count++
    return if (cookie) count + 1 else count
}

/** 431 Request Header Fields Too Large (RFC 6585 section 5): the answer to a header section over `maxFieldLines`. */
internal const val REQUEST_HEADER_FIELDS_TOO_LARGE: Int = 431

/**
 * The `:protocol` of a WebSocket Extended CONNECT (RFC 8441 section 4, RFC 9220 section 3) and the `Upgrade` token it
 * stands for (RFC 6455 section 4.1): the one value of both engines' WebSocket upgrades.
 */
internal const val WEBSOCKET_PROTOCOL: String = "websocket"
