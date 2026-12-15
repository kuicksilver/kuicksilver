// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.http.Url
import kotlin.test.Test
import kotlin.test.assertEquals

class SocketHostTest {
    /** Ktor keeps the brackets of an IPv6 literal in `Url.host`; a socket address needs the bare literal (Kotlin/Native's `getaddrinfo` rejects "[::1]"). */
    @Test fun ipv6LiteralLosesItsBrackets() {
        assertEquals("[::1]", Url("https://[::1]:8443/").host)
        assertEquals("::1", socketHost(Url("https://[::1]:8443/").host))
        assertEquals("fe80::1", socketHost("[fe80::1]"))
    }

    @Test fun namesAndIpv4StayAsTheyAre() {
        assertEquals("127.0.0.1", socketHost("127.0.0.1"))
        assertEquals("example.com", socketHost("example.com"))
        assertEquals("::1", socketHost("::1"))
    }

    /**
     * An IPv6 zone (RFC 4007 section 11) is this host's own: the socket takes it decoded once (Ktor keeps the URL's `%25`
     * and the zone's percent-encoded octets as written), and nothing that goes in a request carries it (RFC 9844, RFC
     * 4007: a zone identifier has meaning only on the node), neither Host, `:authority` nor a CONNECT target.
     */
    @Test fun negative_aZoneIsDecodedForTheSocketAndNeverSent() {
        assertEquals("[fe80::1%25en0]", Url("https://[fe80::1%25en0]:8443/").host)
        assertEquals("fe80::1%en0", socketHost("[fe80::1%25en0]"))
        assertEquals("fe80::1%en0", socketHost("[fe80::1%25en%30]"))
        assertEquals("fe80::1%en0", socketHost("fe80::1%en0"))
        assertEquals("fe80::1%3", socketHost("fe80::1%3"))
        assertEquals("[fe80::1]", wireHost("[fe80::1%25en0]"))
        assertEquals("[fe80::1]", wireHost("fe80::1%en0"))
        assertEquals("[::1]", wireHost("[::1]"))
        assertEquals("example.com", wireHost("example.com"))
        assertEquals("[fe80::1]:8443", Url("https://[fe80::1%25en0]:8443/").wireAuthority())
        assertEquals("[fe80::1]", Url("https://[fe80::1%25en0]/").wireAuthority())
        assertEquals("[fe80::1]:443", Url("https://[fe80::1%25en0]/").wireHostWithPort())
        assertEquals("x.test:8080", Url("http://x.test:8080/").wireAuthority())
    }

    /**
     * An IPv6 literal goes in Host and `:authority` with its brackets also when the URL host has none (a Url built with
     * `URLBuilder(host = "::1")`): RFC 9110 section 7.2's uri-host is an IP-literal in brackets. Before, only a zoned
     * literal was bracketed, and `Host: ::1:8443` went out.
     */
    @Test fun negative_anUnbracketedIpv6HostIsSentBracketed() {
        assertEquals("[::1]", wireHost("::1"))
        assertEquals("[2001:db8::1]", wireHost("2001:db8::1"))
        val url =
            io.ktor.http
                .URLBuilder(protocol = io.ktor.http.URLProtocol.HTTPS, host = "::1", port = 8443)
                .build()
        assertEquals("[::1]:8443", url.wireAuthority())
        assertEquals("[::1]:8443", url.wireHostWithPort())
        assertEquals("127.0.0.1", wireHost("127.0.0.1"))
    }

    /** TLS verifies the certificate against the address without its zone, and sends no SNI for it (RFC 6066 section 3). */
    @Test fun negative_tlsTakesTheAddressWithoutItsZone() {
        val tls = KuicksilverEngineConfig().tlsConfigFor("[fe80::1%25en0]", listOf("h2"), quic = false)
        assertEquals("[fe80::1]", tls.serverName)
    }

    /**
     * RFC 7838 section 5: Alt-Used is `uri-host [":" port]` of the alternative, whose host is the origin's when the Alt-Svc
     * entry names none: an IPv6 zone of the origin (RFC 4007, local meaning only; RFC 9844) never goes in it. Before, the
     * zone went to the server as `alt-used: [fe80::1%25en0]:443`.
     */
    @Test fun negative_altUsedCarriesNoZone() {
        assertEquals("[fe80::1]:443", altUsedValue("[fe80::1%25en0]", 443))
        assertEquals("[fe80::1]:8443", altUsedValue("fe80::1%en0", 8443))
        assertEquals("[::1]:443", altUsedValue("::1", 443))
        assertEquals("alt.example:443", altUsedValue("alt.example", 443))
    }

    @Test fun altUsedHostIsBracketedForIpv6() {
        // RFC 7838 section 5: Alt-Used carries uri-host [":" port]; an IPv6 literal needs its brackets
        assertEquals("[::1]", uriHost("::1"))
        assertEquals("[2001:db8::1]", uriHost("2001:db8::1"))
        assertEquals("[::1]", uriHost("[::1]"))
        assertEquals("alt.example", uriHost("alt.example"))
        assertEquals("127.0.0.1", uriHost("127.0.0.1"))
    }
}
