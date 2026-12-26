// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.kuicksilver.annotations.ExperimentalKuicksilverApi

/**
 * Whether this certificate's subjectAltName names [host] (RFC 9525 section 6.3), the name check a client makes before it
 * attributes authority for [host] to a server presenting it (RFC 9110 section 4.3.4); trust in the chain is not looked at.
 *
 * An IP literal (IP-ID) matches an iPAddress entry of the same bytes; an IPv4 literal written with leading zeros
 * (`127.000.000.001`) is a reg-name in RFC 3986 section 3.2.2, not the address, and matches nothing. A DNS name (DNS-ID)
 * matches a dNSName entry equal to it after ASCII lower-casing, or a wildcard entry whose left-most label is `*` alone and
 * which has at least two more labels (`*.example.com`): the `*` stands for exactly one non-empty label. Partial wildcards
 * (`f*.example.com`) and wildcards anywhere else never match, as with OpenSSL's `X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS`,
 * which the client verifier uses. An entry with a character outside ASCII matches nothing, nor does one that ends in a dot:
 * only [host] is normalized. The answers are those of OpenSSL's matcher, which a handshake asks. The subject common name is
 * never used (RFC 9110 section 4.3.4: no CN-ID). A certificate whose names cannot be read matches nothing.
 */
@ExperimentalKuicksilverApi
public fun Certificate.matchesHost(host: HostName): Boolean {
    val (dns, ips) =
        try {
            dnsNames to ipAddresses
        } catch (_: TlsException) {
            return false
        }
    if (host.isIpLiteral) {
        val bytes = ipLiteralBytes(host.value) ?: return false
        return ips.any { it.contentEquals(bytes) }
    }
    val name = host.value
    return dns.any { presented ->
        // all ASCII from here on, so lowercase() is ASCII lower-casing
        if (presented.any { it.code >= 0x80 }) return@any false
        val p = presented.lowercase()
        when {
            '*' !in p -> {
                p == name
            }

            p.startsWith("*.") && '*' !in p.substring(2) && p.substring(2).contains('.') -> {
                val dot = name.indexOf('.')
                dot > 0 && name.substring(dot + 1) == p.substring(2)
            }

            else -> {
                false
            }
        }
    }
}

/**
 * The bytes of the IP literal [s] (without brackets): an IPv4 dotted quad of ASCII decimal octets without leading zeros, or
 * an IPv6 address of ASCII hex groups (RFC 4291 section 2.2, an IPv4 tail allowed, no zone ID); null for anything else.
 * [HostName.normalize] decides with it whether a name is an IP literal, so the two never disagree.
 */
internal fun ipLiteralBytes(s: String): ByteArray? {
    if (':' !in s) {
        val parts = s.split('.')
        if (parts.size != 4) return null
        return ByteArray(4) { i ->
            (
                parts[i]
                    .takeIf { it.length in 1..3 && it.all { c -> c in '0'..'9' } && (it.length == 1 || it[0] != '0') }
                    ?.toInt()
                    ?.takeIf { it <= 255 } ?: return null
            ).toByte()
        }
    }
    val doubleColon = s.indexOf("::")
    if (doubleColon >= 0 && s.indexOf("::", doubleColon + 1) >= 0) return null

    fun groups(part: String): List<String> = if (part.isEmpty()) emptyList() else part.split(':')
    val head = groups(if (doubleColon >= 0) s.substring(0, doubleColon) else s)
    val tail = if (doubleColon >= 0) groups(s.substring(doubleColon + 2)) else emptyList()

    fun words(gs: List<String>): List<Int>? =
        gs.withIndex().flatMap { (i, g) ->
            if ('.' in g) {
                if (i != gs.lastIndex) return null
                val v4 = ipLiteralBytes(g)?.takeIf { it.size == 4 } ?: return null
                listOf(
                    ((v4[0].toInt() and 0xff) shl 8) or (v4[1].toInt() and 0xff),
                    ((v4[2].toInt() and 0xff) shl 8) or (v4[3].toInt() and 0xff),
                )
            } else {
                if (g.length !in 1..4 || !g.all { c -> c in '0'..'9' || c in 'a'..'f' || c in 'A'..'F' }) return null
                listOf(g.toInt(16))
            }
        }
    val h = words(head) ?: return null
    val t = words(tail) ?: return null
    val zeros = 8 - h.size - t.size
    if ((doubleColon < 0 && zeros != 0) || (doubleColon >= 0 && zeros < 1)) return null
    val all = h + List(if (doubleColon >= 0) zeros else 0) { 0 } + t
    return ByteArray(16) { i -> (all[i / 2] shr (if (i % 2 == 0) 8 else 0)).toByte() }
}

/** The eight 16-bit groups of the IPv6 address [ip]. */
private fun ipv6Groups(ip: ByteArray): List<Int> = List(8) { ((ip[2 * it].toInt() and 0xff) shl 8) or (ip[2 * it + 1].toInt() and 0xff) }

/** The last four of [ip]'s 16 bytes as a dotted quad. */
private fun dottedTail(ip: ByteArray): String = (12 until 16).joinToString(".") { (ip[it].toInt() and 0xff).toString() }

/**
 * The text RFC 5952 recommends for the IPv6 address [ip] (16 bytes): lower-case hex without leading zeros, the longest run of
 * two or more zero groups, the first of equal ones, as `::` (section 4), an IPv4-mapped address as `::ffff:a.b.c.d` (section 5).
 */
internal fun ipv6Text(ip: ByteArray): String {
    val groups = ipv6Groups(ip)
    if (groups.take(5).all { it == 0 } && groups[5] == 0xffff) return "::ffff:" + dottedTail(ip)
    val run = zeroRuns(groups).filter { it.count() > 1 }.maxByOrNull { it.count() } // the first of equal ones
    return joinGroups(groups.map { it.toString(16) }, run)
}

/** Every range of [groups] whose groups are all zero, the parts of a longer one included, from the first group on. */
private fun zeroRuns(groups: List<Int>): List<IntRange> =
    groups.indices.flatMap { from ->
        (from until groups.size).takeWhile { groups[it] == 0 }.map { from..it }
    }

/** [groups] joined with colons, those of [run] as `::`. */
private fun joinGroups(
    groups: List<String>,
    run: IntRange?,
): String =
    if (run == null) {
        groups.joinToString(":")
    } else {
        groups.take(run.first).joinToString(":") + "::" + groups.drop(run.last + 1).joinToString(":")
    }

/**
 * The usual spellings of the IPv6 address [ip] (16 bytes), in lower case: the groups with all their leading zeros, or the
 * non-zero ones of the first so many padded and the rest without leading zeros (none, a prefix as in `2001:0db8::1`, all as in
 * `2001:0db8:0:0::0001`); the last two in hex or as a dotted quad; no `::` or one for any run of zero groups (RFC 4291
 * section 2.2). At most 134, which `TofuOverlapTest` counts. A spelling that pads otherwise is not among them.
 */
internal fun ipv6Spellings(ip: ByteArray): Set<String> {
    val groups = ipv6Groups(ip)
    val out = LinkedHashSet<String>()
    for (dotted in listOf(false, true)) {
        val hex = if (dotted) groups.take(6) else groups
        val tail = if (dotted) listOf(dottedTail(ip)) else emptyList()
        val plain = hex.map { it.toString(16) }
        val padded = plain.map { it.padStart(4, '0') }
        val prefixes = (0..hex.size).map { n -> hex.indices.map { if (it < n && hex[it] != 0) padded[it] else plain[it] } }
        val runs = listOf(null) + zeroRuns(hex)
        for (text in (prefixes + listOf(padded)).distinct()) {
            for (run in runs) out += joinGroups(text + tail, run)
        }
    }
    return out
}
