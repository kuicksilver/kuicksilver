// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

/**
 * [host] as a socket address takes it: an IPv6 literal without its URL brackets. Ktor keeps the brackets in `Url.host`
 * ("[::1]"); the JVM resolver accepts them, but Kotlin/Native resolves through `getaddrinfo`, which rejects them
 * (EAI_NONAME, surfaced by ktor-network as "POSIX error 0").
 */
internal fun socketHost(host: String): String {
    val bare = unbracketed(host)
    val percent = bare.indexOf('%')
    if (percent < 0 || ':' !in bare) return bare
    // the zone as the platform's scope lookup takes it (RFC 4007 section 11): decoded once, the URL's own `%25` dropped
    return bare.substring(0, percent + 1) + percentDecoded(urlZone(bare.substring(percent + 1)))
}

/** [host] (a URL host) is an IPv6 literal with a zone (RFC 4007 section 11). */
internal fun hasZone(host: String): Boolean = '%' in host && ':' in host

/** [host] without the brackets of an IPv6 literal, its zone as written. */
internal fun unbracketed(host: String): String =
    if (host.length > 2 && host.startsWith('[') && host.endsWith(']')) host.substring(1, host.length - 1) else host

/**
 * The zone of an IPv6 literal from the text after its `%`: a URL writes `%25` before it (the form of RFC 6874, which RFC
 * 9844 obsoletes; Ktor's `Url` keeps it as written); without it the text is the zone itself, as curl takes `fe80::1%en0`. A zone written
 * `%25` as its own first characters is read as the URL form.
 */
internal fun urlZone(afterPercent: String): String = if (afterPercent.startsWith("25")) afterPercent.substring(2) else afterPercent

private fun percentDecoded(text: String): String {
    if ('%' !in text) return text
    val out = StringBuilder()
    var i = 0
    while (i < text.length) {
        val c = text[i]
        val hex = if (c == '%' && i + 2 < text.length) text.substring(i + 1, i + 3).toIntOrNull(16) else null
        if (hex != null) {
            out.append(hex.toChar())
            i += 3
        } else {
            out.append(c)
            i++
        }
    }
    return out.toString()
}

/**
 * [host] (a URL host) as the client's own rules compare it: proxy bypass lists, [HostPort] entries, what a proxy script or
 * the system's proxy settings are asked about, the cleartext policy's and the pins' addresses, one connecting WebSocket per
 * host. One text for one remote host, so that a rule for it cannot be missed by another spelling:
 * - an address in any form the client connects to without a lookup ([literalAddressOf]) as a dotted quad or in the text RFC
 *   5952 recommends, without brackets and without its zone (which is this host's own, [wireHost]), an IPv4-mapped one as the
 *   IPv4 address the connection goes to;
 * - a name in lower case (ASCII letters) without one final dot, as DNS and the TLS layer compare it.
 *
 * It never goes on the wire, and it is no key of a connection: a certificate tells an IPv4-mapped address from the IPv4
 * one, a socket one zone from another, and an origin `a.test.` from `a.test` ([canonicalHost]).
 */
@OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class) // TcpAddress.hostText
internal fun policyHost(host: String): String {
    val bare = socketHost(host)
    literalAddressOf(bare)?.let {
        return io.kuicksilver.ktor.network
            .TcpAddress(unmapped(it), 0)
            .hostText
    }
    return asciiLowercase(bare).removeSuffix(".")
}

/**
 * [host] (a URL host) as origins and pooled connections are told apart, a host that can be used as one: a name in lower case
 * (ASCII letters, RFC 6454 section 4), its final dot kept (`example.com.` and `example.com` are two origins), an IPv6 address
 * in brackets in the text RFC 5952 recommends, an IPv4-mapped one an address of its own, its zone kept as given behind
 * [zoneMark]: the default is a URL's, so that [socketHost] of the result is the host given.
 */
@OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class) // TcpAddress.hostText
internal fun canonicalHost(
    host: String,
    zoneMark: String = "%25",
): String {
    val raw = socketHost(host)
    if (':' !in raw) return asciiLowercase(raw)
    // the zone (an interface name, `%eth0`) is split off first and keeps its case
    val zoneAt = raw.indexOf('%')
    val zone = if (zoneAt >= 0) zoneMark + raw.substring(zoneAt + 1) else ""
    val literal = asciiLowercase(if (zoneAt >= 0) raw.substring(0, zoneAt) else raw)
    val ip = parseIpLiteral(literal)?.takeIf { it.size == 16 } ?: return "[$literal$zone]"
    val text =
        io.kuicksilver.ktor.network
            .TcpAddress(ip, 0)
            .hostText
    return "[$text$zone]"
}

/**
 * [host] (a URL host) as it goes in a request: in Host, `:authority`, a CONNECT target, the absolute-form, so to a server
 * or a proxy. An IPv6 literal goes without its zone: a zone identifier has meaning only on the node that wrote it (RFC
 * 4007 section 6; RFC 9844, which obsoletes RFC 6874's zones in URIs). Accepting a zone in a URL host at all is a
 * leniency for local use, as curl's. An IPv6 literal always gets its brackets (RFC 9110 section 7.2: `uri-host`), also when
 * the URL host has none (a Url built with `URLBuilder(host = "::1")`).
 */
internal fun wireHost(host: String): String = uriHost(unbracketed(host).substringBefore('%'))

/** The `Alt-Used` value of an alternative (RFC 7838 section 5: `uri-host [":" port]`), without a zone ([wireHost]). */
internal fun altUsedValue(
    host: String,
    port: Int,
): String = "${wireHost(host)}:$port"

/** The authority a request names ([wireHost]): the port only when it is not the scheme's default (RFC 9112 section 3.2). */
internal fun io.ktor.http.Url.wireAuthority(): String = if (port == protocol.defaultPort) wireHost(host) else "${wireHost(host)}:$port"

/** The request-target of a server-wide OPTIONS, the asterisk-form (RFC 9112 section 3.2.4). */
internal const val SERVER_WIDE = "*"

/** [wireHost] with the port, always (a CONNECT target, RFC 9110 section 9.3.6). */
internal fun io.ktor.http.Url.wireHostWithPort(): String = "${wireHost(host)}:$port"

/**
 * [host] as an RFC 3986 `uri-host` (used in `Alt-Used`, RFC 7838 section 5): an IPv6 literal gets its brackets, a name or
 * an IPv4 address stays as it is.
 */
internal fun uriHost(host: String): String = if (':' in host && !host.startsWith('[')) "[$host]" else host
