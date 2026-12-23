// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http2.message

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/** RFC 9113 section 8 beyond the shared vectors (HttpFieldVectorsTest): what the engines read back from a valid message. */
class H2MessagesTest {
    @Test fun requestControlDataComesFirstWithAuthority() {
        val f = H2Messages.buildRequest("GET", "https", "example.com:8443", "/a?b", listOf("accept" to "*/*"))
        // section 8.3.1: clients generating HTTP/2 requests directly use :authority, not host
        assertEquals(listOf(":method", ":scheme", ":authority", ":path", "accept"), f.map { it.first })
        H2Messages.requireValidRequest(f)
    }

    /** A producer writes the scheme lowercase (RFC 3986 section 3.1); a value that is no scheme is left for the checks to refuse. */
    @Test fun buildRequestLowercasesTheScheme() {
        for ((given, sent) in listOf(
            "HTTPS" to "https",
            "Http" to "http",
            "coAP+tcp" to "coap+tcp",
            "\uff48ttps" to "\uff48ttps",
            "\u212attp" to "\u212attp",
        )) {
            val f = H2Messages.buildRequest("GET", given, "a.example", "/", emptyList())
            assertEquals(sent, f.single { it.first == ":scheme" }.second, given)
        }
        assertFailsWith<IllegalArgumentException> {
            H2Messages.requireValidRequest(H2Messages.buildRequest("GET", "\u212attp", "a.example", "/", emptyList()))
        }
    }

    @Test fun negative_invalidOwnRequestIsIllegalArgument() {
        assertFailsWith<IllegalArgumentException> {
            H2Messages.requireValidRequest(H2Messages.buildRequest("GET", "https", "example.com", "/", listOf("connection" to "close")))
        }
        assertFailsWith<IllegalArgumentException> {
            H2Messages.requireValidRequest(H2Messages.buildRequest("GET", "https", "example.com", "/", listOf("x" to "a\r\nb")))
        }
    }

    @Test fun responseStatusAndContentLength() {
        val r = H2Messages.parseResponse(listOf(":status" to "200", "content-length" to "5", "content-length" to "5", "x" to "y"))
        assertEquals(200, r.status)
        assertEquals(5L, r.contentLength)
        assertEquals(listOf("content-length" to "5", "x" to "y"), r.fields) // identical values collapse to one (RFC 9110 section 8.6)
        assertEquals(-1L, H2Messages.parseResponse(listOf(":status" to "204")).contentLength)
    }

    /**
     * Three digits outside 100..599 are an invalid status code, which "A client ... SHOULD process ... as if it had a 5xx
     * (Server Error) status code" (RFC 9110 section 15): a 500, with the code as sent beside it. A 0xx is no interim response.
     */
    @Test fun anInvalidStatusCodeIsProcessedAs5xx() {
        for (s in listOf("600", "999", "099", "042", "000")) {
            val r = H2Messages.parseResponse(listOf(":status" to s, "content-length" to "3"))
            assertEquals(500 to s.toInt(), r.status to r.receivedStatus, s)
            assertEquals(3L, r.contentLength)
        }
        for (s in listOf("100", "200", "599")) {
            val r = H2Messages.parseResponse(listOf(":status" to s))
            assertEquals(s.toInt() to s.toInt(), r.status to r.receivedStatus, s)
        }
    }

    @Test fun negative_teIsRequestOnly() {
        assertFailsWith<MalformedMessage> { H2Messages.parseResponse(listOf(":status" to "200", "te" to "trailers")) }
        H2Messages.parseRequest(
            listOf(":method" to "GET", ":scheme" to "https", ":authority" to "a.example", ":path" to "/", "te" to "trailers"),
            connectProtocolEnabled = false,
        )
    }

    @Test fun negative_extendedConnectNeedsTheSetting() {
        val f =
            listOf(":method" to "CONNECT", ":protocol" to "websocket", ":scheme" to "https", ":authority" to "a.example", ":path" to "/")
        assertFailsWith<MalformedMessage> { H2Messages.parseRequest(f, connectProtocolEnabled = false) } // RFC 8441 section 4
        assertEquals("websocket", H2Messages.parseRequest(f, connectProtocolEnabled = true).protocol)
    }

    /**
     * RFC 8441 section 4: `:protocol` "contains a value from the 'Hypertext Transfer Protocol (HTTP) Upgrade Token
     * Registry'", whose names are tokens (RFC 9110 section 16.7); an empty or non-token value is malformed.
     */
    @Test fun negative_extendedConnectProtocolIsAToken() {
        fun f(p: String) =
            listOf(
                ":method" to "CONNECT",
                ":protocol" to p,
                ":scheme" to "https",
                ":authority" to "a.example",
                ":path" to "/",
            )
        for (p in listOf("", "web socket", "a/b", "\"ws\"")) {
            assertFailsWith<MalformedMessage>(p) { H2Messages.parseRequest(f(p), connectProtocolEnabled = true) }
            assertFailsWith<IllegalArgumentException>(p) { H2Messages.requireValidRequest(f(p), connectProtocolEnabled = true) }
        }
        assertEquals("WebSocket", H2Messages.parseRequest(f("WebSocket"), connectProtocolEnabled = true).protocol)
    }

    /**
     * RFC 9113 section 8.3.1: `host` that identifies another entity than `:authority` is malformed. RFC 9110 section 4.2.3:
     * the host is case-insensitive and an empty or default port is the scheme's default, so these name the same entity.
     */
    @Test fun hostAndAuthorityCompareAsTheSameOrigin() {
        fun req(
            authority: String,
            host: String,
            scheme: String = "https",
        ) = H2Messages.parseRequest(
            listOf(":method" to "GET", ":scheme" to scheme, ":authority" to authority, ":path" to "/", "host" to host),
            connectProtocolEnabled = false,
        )
        req("Example.COM", "example.com")
        req("example.com:443", "example.com")
        req("example.com", "EXAMPLE.com:443")
        req("example.com:80", "example.com", scheme = "http")
        req("[::1]:443", "[::1]")
        // userinfo names no other entity: a scheme other than http and https may carry it in :authority, never in host
        req("u:p@h.example", "h.example", scheme = "ftp")
        req("u@H.example:21", "h.example:21", scheme = "ftp")
        assertFailsWith<MalformedMessage> { req("u@h.example", "other.example", scheme = "ftp") }
        // the port is a number (RFC 3986 section 3.2.3: `*DIGIT`): leading zeros name the same one
        req("h.example:000443", "h.example")
        req("h.example:08443", "h.example:8443")
        assertFailsWith<MalformedMessage> { req("h.example:000444", "h.example") }
        assertFailsWith<MalformedMessage> { req("h.example:0", "h.example") }
        assertFailsWith<MalformedMessage> { req("example.com", "example.net") }
        assertFailsWith<MalformedMessage> { req("example.com:8443", "example.com") }
        assertFailsWith<MalformedMessage> { req("example.com:80", "example.com") } // https: 80 is not the default
    }

    private val get = listOf(":method" to "GET", ":scheme" to "https", ":authority" to "a.example", ":path" to "/")

    private fun bad(
        f: List<Pair<String, String>>,
        connect: Boolean = false,
    ) = assertFailsWith<MalformedMessage>("$f") { H2Messages.parseRequest(f, connectProtocolEnabled = connect) }

    private fun List<Pair<String, String>>.set(
        name: String,
        value: String,
    ) = map { if (it.first == name) name to value else it }

    /**
     * A scheme is case-insensitive (RFC 3986 section 3.1, RFC 9110 section 4.2.3), so `HTTPS` is `https`: its `:authority`
     * MUST NOT carry userinfo and MUST be present (RFC 9113 section 8.3.1) whatever the case of `:scheme`, the default port
     * of `host` and `:authority` is the scheme's, and the request reads back the normalised lowercase scheme (RFC 3986
     * section 6.2.2.1). netty@8b53199 and netty@17a4a22
     * closed the same userinfo-to-Host path in netty.
     */
    @Test fun negative_schemeComparedCaseInsensitively() {
        val noAuthority = get.filter { it.first != ":authority" }
        for (s in listOf("HTTPS", "Http", "hTtPs", "HTTP", "httpS")) {
            bad(get.set(":scheme", s).set(":authority", "user:pw@victim.example"))
            bad(get.set(":scheme", s).set(":authority", "user@victim.example"))
            bad(noAuthority.set(":scheme", s))
            bad(noAuthority.set(":scheme", s) + ("host" to "user@victim.example"))
            bad(noAuthority.set(":scheme", s) + ("host" to ""))
            bad(
                listOf(":method" to "CONNECT", ":protocol" to "websocket", ":scheme" to s, ":authority" to "u@a.example", ":path" to "/"),
                connect = true,
            )
            assertFailsWith<IllegalArgumentException>(s) {
                H2Messages.requireValidRequest(H2Messages.buildRequest("GET", s, "user@victim.example", "/", emptyList()))
            }
            assertEquals(s.lowercase(), H2Messages.parseRequest(get.set(":scheme", s), connectProtocolEnabled = false).scheme, s)
        }
        // section 8.3.1 with RFC 9110 section 4.2.3: the default port of HTTPS is https's
        H2Messages.parseRequest(get.set(":scheme", "HTTPS").set(":authority", "a.example:443") + ("host" to "a.example"), false)
        H2Messages.parseRequest(get.set(":scheme", "HTTP").set(":authority", "a.example:80") + ("host" to "a.example"), false)
    }

    /**
     * Self-attack on the case-insensitive scheme: whitespace, separators, control and non-ASCII lookalikes are no scheme
     * (RFC 3986 section 3.1 is ASCII; `\u017f` and `\u212a` lowercase or uppercase into ASCII letters), so they never
     * reach the lowercase comparison; userinfo hidden behind a backslash, a second `@` or a percent-encoded `@` stays
     * userinfo or stays out of the host.
     */
    @Test fun negative_schemeAndAuthorityLookalikes() {
        for (s in listOf(
            "https ",
            " https",
            "https\t",
            "https:",
            "https://",
            "ht tps",
            "http\u017f",
            "\u212attp",
            "\uff48ttps",
            "h\u0000ttps",
        )) {
            bad(get.set(":scheme", s))
        }
        for (a in listOf(
            "victim.example\\@evil",
            "a@b@victim.example",
            "user%40x@victim.example",
            "@victim.example",
            "USER@VICTIM.EXAMPLE",
        )) {
            for (s in listOf("https", "HTTPS", "Http")) bad(get.set(":scheme", s).set(":authority", a))
        }
        // a percent-encoded `@` is no delimiter (RFC 3986 section 2.1): the reg-name keeps it, no userinfo is split off
        assertEquals("victim%40evil.example", H2Messages.parseRequest(get.set(":authority", "victim%40evil.example"), false).authority)
    }

    /**
     * The Host field is `uri-host [ ":" port ]` (RFC 9110 section 7.2) for every scheme: userinfo is never part of it, even
     * where the scheme lets `:authority` carry it.
     */
    @Test fun negative_hostFieldCarriesNoUserinfo() {
        val ftp = listOf(":method" to "GET", ":scheme" to "ftp", ":path" to "/")
        bad(ftp + ("host" to "u:p@h.example"))
        bad(ftp + (":authority" to "u:p@h.example") + ("host" to "u:p@h.example"))
        assertEquals("u:p@h.example", H2Messages.parseRequest(ftp + (":authority" to "u:p@h.example"), false).authority)
        assertEquals("h.example", H2Messages.parseRequest(ftp + ("host" to "h.example"), false).authority)
    }

    /**
     * Pseudo-header fields MUST NOT appear in a trailer section (RFC 9113 section 8.1): one there is malformed (section
     * 8.1.1). A `host` there is no pseudo-header: a recipient keeps it among the trailers and MUST NOT merge it into the
     * header section (RFC 9110 section 6.5.1), while our own trailers never carry it, nor `content-length`: a sender MUST
     * NOT generate a field in trailers whose definition does not permit it (section 6.5.1, routing and framing).
     */
    @Test fun negative_trailersCarryNoAuthorityOrHost() {
        for (p in listOf(":authority", ":scheme", ":method", ":path", ":protocol", ":status", ":Authority")) {
            assertFailsWith<MalformedMessage>(p) { H2Messages.parseTrailers(listOf(p to "victim.example")) }
            assertFailsWith<MalformedMessage>(p) { H2Messages.parseTrailers(listOf("x-a" to "1", p to "victim.example")) }
        }
        assertEquals(listOf("host" to "victim.example"), H2Messages.parseTrailers(listOf("host" to "victim.example")))
        for (n in listOf("host", "content-length")) {
            H2Messages.parseTrailers(listOf(n to "1")) // a peer's: kept, not malformed
            assertNotNull(H2Messages.ownTrailerFault(listOf("x-a" to "1", n to "1")), n)
        }
        assertNull(H2Messages.ownTrailerFault(listOf("grpc-status" to "0", "x-checksum" to "1")))
    }
}
