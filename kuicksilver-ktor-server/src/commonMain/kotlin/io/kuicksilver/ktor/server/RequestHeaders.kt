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
    b[HttpHeaders.Upgrade] = "websocket"
    b.remove(HttpHeaders.SecWebSocketKey)
    b.append(HttpHeaders.SecWebSocketKey, Base64.encode(Random.nextBytes(16)))
    return b.build()
}
