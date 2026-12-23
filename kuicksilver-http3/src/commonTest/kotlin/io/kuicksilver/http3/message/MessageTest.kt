// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.message

import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3Settings
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.StreamPriority
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class FieldValidatorTest {
    @Test fun negative_h3FieldCrLfNul() {
        assertNotNull(FieldValidator.checkName("x\r"))
        assertNotNull(FieldValidator.checkName("x\ny"))
        assertNotNull(FieldValidator.checkName("x\u0000"))
        assertNotNull(FieldValidator.checkValue("a\nb"))
        assertNotNull(FieldValidator.checkValue("a\rb"))
        assertNotNull(FieldValidator.checkValue("a\u0000b"))
        assertNull(FieldValidator.checkName("x-ok"))
        assertNull(FieldValidator.checkValue("fine value\twith tab"))
    }

    /**
     * RFC 9114 section 10.3: a field value with a character not permitted by RFC 9110 section 5.5 is malformed. HTAB is
     * the only control character field-content allows; SP and obs-text (0x80-0xFF) stay valid.
     */
    @Test fun negative_h3FieldControlChars() {
        for (c in listOf(0x01, 0x08, 0x0b, 0x0c, 0x0e, 0x1b, 0x1f, 0x7f)) {
            assertNotNull(FieldValidator.checkValue("a${c.toChar()}b"), "0x${c.toString(16)}")
        }
        assertNull(FieldValidator.checkValue("a\tb"))
        assertNull(FieldValidator.checkValue("a b"))
        assertNull(FieldValidator.checkValue("\u00FF\u0080"))
        assertFailsWith<MalformedMessage> {
            PseudoHeaders.parseRequest(
                listOf(
                    ":method" to "GET",
                    ":scheme" to "https",
                    ":authority" to "example.com",
                    ":path" to "/a\u007f",
                ),
                false,
            )
        }
        assertFailsWith<MalformedMessage> { PseudoHeaders.parseResponse(listOf(":status" to "200", "x-a" to "a\u0001b")) }
        assertFailsWith<MalformedMessage> { PseudoHeaders.parseTrailers(listOf("x-a" to "a\u001bb")) }
    }

    /**
     * RFC 9110 section 5.5: a value may carry any text, sent as UTF-8 ([fieldOctets]); a name is a token, and a
     * pseudo-header field's value never needs a character above U+00FF.
     */
    @Test fun negative_textOutsideAsciiIsForValuesOnly() {
        for (v in listOf("caf\u00E9", "\u20AC", "a\u010Ab", "\u0416")) assertNull(FieldValidator.checkValue(v))
        assertNotNull(FieldValidator.checkName("a\u010A"))
        assertNotNull(FieldValidator.checkName("a\u00E9"))
        assertNotNull(FieldValidator.checkPseudoValue("/\u0416"))
        assertNotNull(FieldValidator.checkPseudoValue("/a\u010Ab"))
        val get = listOf(":method" to "GET", ":scheme" to "https", ":authority" to "a.example", ":path" to "/\u0416")
        assertFailsWith<MalformedMessage> { PseudoHeaders.parseRequest(get, false) }
    }

    @Test fun uppercaseNameRejected() {
        assertNotNull(FieldValidator.checkName("Content-Type"))
        assertNotNull(FieldValidator.checkName(""))
        assertNotNull(FieldValidator.checkName("a b"))
    }

    @Test fun leadingTrailingWhitespaceRejected() {
        assertNotNull(FieldValidator.checkValue(" a"))
        assertNotNull(FieldValidator.checkValue("a\t"))
        assertNull(FieldValidator.checkValue(""))
    }

    @Test fun connectionSpecificRejected() {
        for (n in listOf("connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade")) {
            assertFailsWith<MalformedMessage> { PseudoHeaders.parseRequest(req + (n to "x"), false) }
        }
    }

    @Test fun teOnlyTrailers() {
        PseudoHeaders.parseRequest(req + ("te" to "trailers"), false)
        assertFailsWith<MalformedMessage> { PseudoHeaders.parseRequest(req + ("te" to "gzip"), false) }
    }

    /**
     * RFC 9114 section 4.2 allows only "trailers" in `te`; that is a quoted string of the ABNF of RFC 9110 section 10.1.4,
     * which section 2.1 takes from RFC 5234, and "ABNF strings are case insensitive" (RFC 5234 section 2.3).
     */
    @Test fun teTrailersCaseInsensitive() {
        PseudoHeaders.parseRequest(req + ("te" to "Trailers"), false)
        PseudoHeaders.parseRequest(req + ("te" to "TRAILERS"), false)
        assertFailsWith<MalformedMessage> { PseudoHeaders.parseRequest(req + ("te" to "trailers, gzip"), false) }
    }

    /** RFC 9110 section 10.1.4: `te` is a request field; a response (or trailers) carrying it is malformed. */
    @Test fun teInResponseIsMalformed() {
        assertFailsWith<MalformedMessage> { PseudoHeaders.parseResponse(listOf(":status" to "200", "te" to "trailers")) }
        assertFailsWith<MalformedMessage> { PseudoHeaders.parseTrailers(listOf("te" to "trailers")) }
    }

    private val req = listOf(":method" to "GET", ":scheme" to "https", ":authority" to "example.com", ":path" to "/")
}

class PseudoHeadersTest {
    private val base = listOf(":method" to "GET", ":scheme" to "https", ":authority" to "example.com", ":path" to "/a?b")

    private fun bad(
        f: List<Pair<String, String>>,
        connect: Boolean = false,
    ) = assertFailsWith<MalformedMessage> {
        PseudoHeaders.parseRequest(f, connect)
    }

    @Test fun validRequest() {
        val r = PseudoHeaders.parseRequest(base + ("accept" to "*/*"), false)
        assertEquals("GET", r.method)
        assertEquals("https", r.scheme)
        assertEquals("example.com", r.authority)
        assertEquals("/a?b", r.path)
        assertNull(r.protocol)
        assertEquals(listOf("accept" to "*/*"), r.regular.fields)
    }

    /** Nineteen digits pass a length check but can exceed Long.MAX_VALUE; such a content-length is malformed, not ignored. */
    @Test fun contentLengthOverflowIsMalformed() {
        bad(base + ("content-length" to "9223372036854775808"))
        bad(base + ("content-length" to "9999999999999999999"))
        assertEquals(
            "9223372036854775807",
            PseudoHeaders.parseRequest(base + ("content-length" to "9223372036854775807"), false).regular["content-length"],
        )
    }

    @Test fun missingPathRejected() {
        bad(base.filter { it.first != ":path" })
        bad(
            base.map {
                if (it.first ==
                    ":path"
                ) {
                    ":path" to ""
                } else {
                    it
                }
            },
        )
    }

    @Test fun missingMethodOrSchemeRejected() {
        bad(base.filter { it.first != ":method" })
        bad(base.filter { it.first != ":scheme" })
    }

    @Test fun pseudoAfterRegularRejected() {
        bad(
            listOf(
                ":method" to "GET",
                "accept" to "*/*",
                ":scheme" to "https",
                ":authority" to "a",
                ":path" to "/",
            ),
        )
    }

    @Test fun duplicatePseudoRejected() {
        bad(base + (":path" to "/x"))
    }

    @Test fun unknownOrResponsePseudoRejected() {
        bad(base + (":foo" to "x"))
        bad(base + (":status" to "200"))
    }

    @Test fun connectAuthorityOnly() {
        val r = PseudoHeaders.parseRequest(listOf(":method" to "CONNECT", ":authority" to "proxy:443"), false)
        assertEquals("proxy:443", r.authority)
        assertNull(r.path)
        bad(listOf(":method" to "CONNECT", ":authority" to "proxy:443", ":path" to "/"))
        bad(listOf(":method" to "CONNECT"))
    }

    /**
     * A classic CONNECT names the host and port to connect to (RFC 9114 section 4.4): its `:authority` is the authority-form
     * `uri-host ":" port` (RFC 9110 section 9.3.6), so a missing, empty or zero port is malformed. Extended CONNECT
     * (RFC 9220) carries a URI authority, whose port stays optional.
     */
    @Test fun negative_classicConnectNeedsAPort() {
        for (a in listOf("proxy", "proxy:", "[::1]", "[::1]:", "proxy:0", "proxy:00")) {
            bad(listOf(":method" to "CONNECT", ":authority" to a))
        }
        for (a in listOf("proxy:443", "[::1]:8443", "127.0.0.1:1")) {
            assertEquals(a, PseudoHeaders.parseRequest(listOf(":method" to "CONNECT", ":authority" to a), false).authority)
        }
        val extended = listOf(":method" to "CONNECT", ":protocol" to "websocket", ":scheme" to "https", ":authority" to "a", ":path" to "/")
        assertEquals("a", PseudoHeaders.parseRequest(extended, true).authority)
    }

    @Test fun extendedConnectNeedsSetting() {
        val f = listOf(":method" to "CONNECT", ":protocol" to "websocket", ":scheme" to "https", ":authority" to "a", ":path" to "/chat")
        bad(f, connect = false)
        assertEquals("websocket", PseudoHeaders.parseRequest(f, true).protocol)
        bad(
            listOf(":method" to "GET", ":protocol" to "websocket", ":scheme" to "https", ":authority" to "a", ":path" to "/"),
            connect = true,
        )
    }

    /**
     * RFC 8441 section 4 (RFC 9220 section 3): `:protocol` "contains a value from the 'Hypertext Transfer Protocol (HTTP)
     * Upgrade Token Registry'", whose names are tokens (RFC 9110 section 16.7); an empty or non-token value is malformed.
     */
    @Test fun negative_protocolIsAToken() {
        fun ext(p: String) = listOf(":method" to "CONNECT", ":protocol" to p, ":scheme" to "https", ":authority" to "a", ":path" to "/")
        for (p in listOf("", "web socket", "a/b", "a,b", "\"ws\"", "ws\t")) bad(ext(p), connect = true)
        for (p in listOf("websocket", "WebSocket", "webtransport-h3", "connect-udp", "x!#$%&'*+-.^_`|~1")) {
            assertEquals(p, PseudoHeaders.parseRequest(ext(p), true).protocol)
        }
    }

    @Test fun authorityHostMismatch() {
        bad(base + ("host" to "other.com"))
        PseudoHeaders.parseRequest(base + ("host" to "example.com"), false)
    }

    @Test fun hostWithoutAuthorityAccepted() {
        assertEquals(
            "h.example",
            PseudoHeaders.parseRequest(base.filter { it.first != ":authority" } + ("host" to "h.example"), false).authority,
        )
    }

    private fun with(
        name: String,
        value: String,
    ) = base.map { if (it.first == name) name to value else it }

    /** RFC 9114 section 4.3.1 and RFC 9110 section 9.1: `:method` is a token (quic-go validMethod). */
    @Test fun negative_h3MethodMustBeToken() {
        bad(with(":method", "GET /admin X"))
        bad(with(":method", "GET\t"))
        bad(with(":method", "G(T"))
        assertEquals("M-SEARCH", PseudoHeaders.parseRequest(with(":method", "M-SEARCH"), false).method)
    }

    /** `:path` is path-absolute plus query, or `*` for OPTIONS (RFC 9114 section 4.3.1, quic-go headers.go). */
    @Test fun negative_h3PathMustBeAbsoluteOrAsterisk() {
        bad(with(":path", "http://evil/x"))
        bad(with(":path", "a b"))
        bad(with(":path", "../x"))
        bad(with(":path", "*"))
        assertEquals(
            "*",
            PseudoHeaders
                .parseRequest(
                    with(":method", "OPTIONS").let { f ->
                        f.map {
                            if (it.first ==
                                ":path"
                            ) {
                                ":path" to "*"
                            } else {
                                it
                            }
                        }
                    },
                    false,
                ).path,
        )
        // Extended CONNECT carries a path too
        bad(
            listOf(":method" to "CONNECT", ":protocol" to "websocket", ":scheme" to "https", ":authority" to "a", ":path" to "chat"),
            connect = true,
        )
    }

    /** `:authority` (or the `host` it falls back to) MUST NOT carry userinfo for http and https (RFC 9114 section 4.3.1). */
    @Test fun negative_h3UserinfoInAuthorityRejected() {
        bad(with(":authority", "user@example.com"))
        bad(with(":authority", "user:pass@example.com") + ("host" to "user:pass@example.com"))
        bad(base.filter { it.first != ":authority" } + ("host" to "user@h.example"))
        bad(listOf(":method" to "CONNECT", ":authority" to "user@proxy:443"))
    }

    /**
     * A scheme is case-insensitive (RFC 3986 section 3.1, RFC 9110 section 4.2.3), so `HTTPS` is `https`: its `:authority`
     * MUST NOT carry userinfo and MUST be present (RFC 9114 section 4.3.1) whatever the case of `:scheme`, and the request
     * reads back the normalised lowercase scheme (RFC 3986 section 6.2.2.1). netty@8b53199 and netty@17a4a22
     * closed the same userinfo-to-Host path in netty.
     */
    @Test fun negative_h3SchemeComparedCaseInsensitively() {
        val noAuthority = base.filter { it.first != ":authority" }
        for (s in listOf("HTTPS", "Http", "hTtPs", "HTTP", "httpS")) {
            bad(with(":scheme", s).map { if (it.first == ":authority") it.first to "user:pw@victim.example" else it })
            bad(with(":scheme", s).map { if (it.first == ":authority") it.first to "user@victim.example" else it })
            bad(noAuthority.map { if (it.first == ":scheme") it.first to s else it })
            bad(noAuthority.map { if (it.first == ":scheme") it.first to s else it } + ("host" to "user@victim.example"))
            bad(noAuthority.map { if (it.first == ":scheme") it.first to s else it } + ("host" to ""))
            bad(
                listOf(":method" to "CONNECT", ":protocol" to "websocket", ":scheme" to s, ":authority" to "u@a.example", ":path" to "/"),
                connect = true,
            )
            assertEquals(s.lowercase(), PseudoHeaders.parseRequest(with(":scheme", s), false).scheme, s)
        }
    }

    /**
     * Self-attack on the case-insensitive scheme: whitespace, separators, control and non-ASCII lookalikes are no scheme
     * (RFC 3986 section 3.1 is ASCII; `\u017f` and `\u212a` lowercase or uppercase into ASCII letters), so they never
     * reach the lowercase comparison; userinfo hidden behind a backslash, a second `@` or a percent-encoded `@` stays
     * userinfo or stays out of the host.
     */
    @Test fun negative_h3SchemeAndAuthorityLookalikes() {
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
            bad(with(":scheme", s))
        }
        for (a in listOf(
            "victim.example\\@evil",
            "a@b@victim.example",
            "user%40x@victim.example",
            "@victim.example",
            "USER@VICTIM.EXAMPLE",
        )) {
            for (s in listOf("https", "HTTPS", "Http")) bad(with(":scheme", s).map { if (it.first == ":authority") it.first to a else it })
        }
        // a percent-encoded `@` is no delimiter (RFC 3986 section 2.1): the reg-name keeps it, no userinfo is split off
        assertEquals("victim%40evil.example", PseudoHeaders.parseRequest(with(":authority", "victim%40evil.example"), false).authority)
    }

    /**
     * The Host field is `uri-host [ ":" port ]` (RFC 9110 section 7.2) for every scheme: userinfo is never part of it,
     * even where the scheme lets `:authority` carry it.
     */
    @Test fun negative_h3HostFieldCarriesNoUserinfo() {
        val ftp = listOf(":method" to "GET", ":scheme" to "ftp", ":path" to "/")
        bad(ftp + ("host" to "u:p@h.example"))
        bad(ftp + (":authority" to "u:p@h.example") + ("host" to "u:p@h.example"))
        assertEquals("h.example", PseudoHeaders.parseRequest(ftp + ("host" to "h.example"), false).authority)
    }

    /**
     * `:authority` and `host` are an RFC 3986 authority, `host [":" port]` (RFC 9114 section 4.3.1, RFC 9110 section 7.2):
     * a path, query, fragment, space or bracket outside an IP literal is malformed. The value becomes Ktor's `Host`, which
     * HTTP/1.1 refuses with these characters (0.2.1 review).
     */
    @Test fun negative_h3AuthoritySyntax() {
        for (a in listOf(
            "a.example/x?y",
            "a b",
            "x#y",
            "a.example/",
            "a.example?q",
            "[::1",
            "::1",
            "[::1]x",
            "a.example:8o",
            "a.example:80:1",
            "a.example:65536",
            "[a/b]",
            "a%zz.example",
            "a\"b",
            "a.example:-1",
            ":443",
            "a<b>",
        )) {
            bad(with(":authority", a))
            bad(base.filter { it.first != ":authority" } + ("host" to a))
        }
        bad(listOf(":method" to "CONNECT", ":authority" to "proxy/x:443"))
        bad(
            listOf(":method" to "CONNECT", ":protocol" to "websocket", ":scheme" to "https", ":authority" to "a b", ":path" to "/"),
            connect = true,
        )
        for (a in listOf(
            "example.com",
            "example.com:8443",
            "EXAMPLE.com",
            "127.0.0.1:80",
            "[::1]",
            "[::1]:443",
            "[v7.fe80::1+eth0]",
            "xn--bcher-kva.example",
            "a-b_c~d.example",
            "a%41.example",
            "example.com:",
            "!$&'()*+,;=.example",
        )) {
            assertEquals(a, PseudoHeaders.parseRequest(with(":authority", a), false).authority, a)
        }
        // userinfo stays allowed where the scheme permits it (only http and https deprecate it)
        val ftp = listOf(":method" to "GET", ":scheme" to "ftp", ":authority" to "u:p@h", ":path" to "/")
        assertEquals("u:p@h", PseudoHeaders.parseRequest(ftp, false).authority)
    }

    /**
     * Three digits outside 100..599 are an invalid status code, which "A client ... SHOULD process ... as if it had a 5xx
     * (Server Error) status code" (RFC 9110 section 15): a 500, with the code as sent beside it. A 0xx is no interim response.
     */
    @Test fun anInvalidStatusCodeIsProcessedAs5xx() {
        for (s in listOf("600", "999", "099", "042", "000")) {
            val r = PseudoHeaders.parseResponse(listOf(":status" to s, "content-length" to "3"))
            assertEquals(500 to s.toInt(), r.status to r.receivedStatus, s)
        }
        for (s in listOf("100", "200", "599")) {
            val r = PseudoHeaders.parseResponse(listOf(":status" to s))
            assertEquals(s.toInt() to s.toInt(), r.status to r.receivedStatus, s)
        }
    }

    /** RFC 9114 section 4.3.1: Host and :authority MUST match; a second Host is malformed too (quic-go: too many Host headers). */
    @Test fun negative_h3SecondHostRejected() {
        bad(base + ("host" to "example.com") + ("host" to "other.com"))
        bad(base + ("host" to "example.com") + ("host" to "example.com"))
        bad(base.filter { it.first != ":authority" } + ("host" to "h.example") + ("host" to "h.example"))
    }

    @Test fun responseStatusRange() {
        assertEquals(204, PseudoHeaders.parseResponse(listOf(":status" to "204", "x" to "y")).status)
        for (s in listOf(
            "99",
            "20x",
            "2000",
            "",
        )) {
            assertFailsWith<MalformedMessage> { PseudoHeaders.parseResponse(listOf(":status" to s)) }
        }
        assertFailsWith<MalformedMessage> { PseudoHeaders.parseResponse(listOf("x" to "y")) }
        assertFailsWith<MalformedMessage> { PseudoHeaders.parseResponse(listOf(":status" to "200", ":path" to "/")) }
    }

    @Test fun trailersWithoutPseudo() {
        assertEquals(1, PseudoHeaders.parseTrailers(listOf("x-checksum" to "1")).size)
        assertFailsWith<MalformedMessage> { PseudoHeaders.parseTrailers(listOf(":status" to "200")) }
    }

    /**
     * Pseudo-header fields MUST NOT appear in a trailer section (RFC 9114 section 4.3): one there is malformed (section
     * 4.1.2). A `host` there is no pseudo-header: a recipient keeps it among the trailers and MUST NOT merge it into the
     * header section (RFC 9110 section 6.5.1), while our own trailers never carry it, nor `content-length`: a sender MUST
     * NOT generate a field in trailers whose definition does not permit it (section 6.5.1, routing and framing).
     */
    @Test fun negative_h3TrailersCarryNoAuthorityOrHost() {
        for (p in listOf(":authority", ":scheme", ":method", ":path", ":protocol", ":status", ":Authority")) {
            assertFailsWith<MalformedMessage>(p) { PseudoHeaders.parseTrailers(listOf(p to "victim.example")) }
            assertFailsWith<MalformedMessage>(p) { PseudoHeaders.parseTrailers(listOf("x-a" to "1", p to "victim.example")) }
            assertFailsWith<IllegalArgumentException>(p) { PseudoHeaders.requireValidTrailers(listOf(p to "victim.example")) }
        }
        assertEquals(listOf("host" to "victim.example"), PseudoHeaders.parseTrailers(listOf("host" to "victim.example")).fields)
        for (n in listOf("host", "content-length")) {
            assertFailsWith<IllegalArgumentException>(n) { PseudoHeaders.requireValidTrailers(listOf(n to "1")) }
        }
        PseudoHeaders.requireValidTrailers(listOf("grpc-status" to "0", "x-checksum" to "1"))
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
            val f = PseudoHeaders.buildRequest(http3Request("GET", "a.example", "/") { scheme = given })
            assertEquals(sent, f.single { it.first == ":scheme" }.second, given)
        }
        assertFailsWith<IllegalArgumentException> {
            PseudoHeaders.requireValidRequest(
                PseudoHeaders.buildRequest(http3Request("GET", "a.example", "/") { scheme = "\u212attp" }),
                false,
            )
        }
    }

    @Test fun buildRequestRoundTrip() {
        val r =
            http3Request("POST", "example.com", "/up") {
                headers = Http3Headers.of("content-type" to "text/plain")
                priority = StreamPriority(1, true)
            }
        val f = PseudoHeaders.buildRequest(r)
        assertEquals(
            listOf(
                ":method" to "POST",
                ":scheme" to "https",
                ":authority" to "example.com",
                ":path" to "/up",
                "content-type" to "text/plain",
                "priority" to "u=1, i",
            ),
            f,
        )
        assertEquals("/up", PseudoHeaders.parseRequest(f, false).path)
    }

    /**
     * [Http3Request.priority] schedules the stream and is the signal the server gets: it replaces a `priority` field among
     * the headers, so the wire and our own scheduling never disagree. The default sends no field at all.
     */
    @Test fun priorityReplacesThePriorityHeader() {
        fun fields(p: StreamPriority) =
            PseudoHeaders
                .buildRequest(
                    http3Request("GET", "example.com", "/") {
                        headers = Http3Headers.of("priority" to "u=7", "x-a" to "1", "priority" to "i")
                        priority = p
                    },
                ).filter { it.first == "priority" || it.first == "x-a" }
        assertEquals(listOf("x-a" to "1", "priority" to "u=0"), fields(StreamPriority(0)))
        assertEquals(listOf("x-a" to "1"), fields(StreamPriority.Default))
    }

    /**
     * A CONNECT (a tunnel, or an Extended CONNECT such as a WebTransport session) whose caller set the priority explicitly
     * always carries the field, even RFC 9218's defaults (section 4.2, "The default value of the incremental parameter is
     * false (0)"): a server may give a CONNECT without the field a tunnel default of its own (ours did, incremental,
     * before 0.3.0 settled on the RFC's defaults), so the caller's u=3, i=?0 would be lost. An ordinary request at the
     * defaults sends none.
     */
    @Test fun negative_explicitDefaultPriorityOnAConnectIsSent() {
        fun field(r: io.kuicksilver.http3.Http3Request) = PseudoHeaders.buildRequest(r).filter { it.first == "priority" }.map { it.second }
        val tunnel =
            http3Request("CONNECT", "example.com", null) { priority = StreamPriority(3, incremental = false) }
        val extended =
            http3Request("CONNECT", "example.com", "/wt") {
                protocol = "webtransport-h3"
                priority = StreamPriority(3, incremental = false)
            }
        assertEquals(listOf("i=?0"), field(tunnel))
        assertEquals(listOf("i=?0"), field(extended))
        assertEquals(StreamPriority(3, incremental = false), PriorityField.parse(field(extended).single()))
        assertEquals(listOf("u=1"), field(http3Request("CONNECT", "example.com", null) { priority = StreamPriority(1) }))
        // no explicit priority: the request's own headers as given; an ordinary request at the defaults: no field
        assertEquals(emptyList(), field(http3Request("CONNECT", "example.com", null)))
        assertEquals(emptyList(), field(http3Request("GET", "example.com", "/") { priority = StreamPriority.Default }))
    }
}

class PriorityFieldTest {
    @Test
    fun defaults() {
        assertEquals(StreamPriority.Default, PriorityField.parse(null))
        assertEquals(StreamPriority.Default, PriorityField.parse(""))
        assertNull(PriorityField.format(StreamPriority.Default))
    }

    /** RFC 8941 section 4.2: a value that fails to parse is no signal ("treated as if the field were not present"). */
    @Test fun negative_unparseableValueIsNoSignal() {
        assertFalse(PriorityField.isSignal(null))
        assertFalse(PriorityField.isSignal("U=1"))
        assertFalse(PriorityField.isSignal("u=1,"))
        assertTrue(PriorityField.isSignal("u=1"))
        assertTrue(PriorityField.isSignal("u=9, x")) // a valid dictionary whose `u` is out of range is still one
    }

    /** RFC 9218 section 8: a parameter the field leaves out keeps the value it had ("disinterest to change"). */
    @Test fun mergeKeepsAbsentParameters() {
        val base = StreamPriority(5, true)
        assertEquals(StreamPriority(1, true), PriorityField.merge(base, "u=1"))
        assertEquals(StreamPriority(5, false), PriorityField.merge(base, "i=?0"))
        assertEquals(base, PriorityField.merge(base, "garbage"))
        assertEquals(base, PriorityField.merge(base, null))
        assertEquals(base, PriorityField.merge(base, "u=99, i=7, ;;"))
    }

    @Test fun parsesUAndI() {
        assertEquals(StreamPriority(1, true), PriorityField.parse("u=1, i"))
        assertEquals(StreamPriority(5, false), PriorityField.parse("u=5"))
        assertEquals(StreamPriority(3, true), PriorityField.parse("i=?1"))
        assertEquals(StreamPriority(0, false), PriorityField.parse("u=0, i=?0"))
        assertEquals("u=0", PriorityField.format(StreamPriority(0, false)))
        assertEquals("i", PriorityField.format(StreamPriority(3, true)))
    }

    @Test fun ignoresUnknownAndOutOfRange() {
        assertEquals(StreamPriority.Default, PriorityField.parse("u=9, x=?1"))
        assertEquals(StreamPriority(2, false), PriorityField.parse("x=1;a=b, u=2"))
        assertEquals(StreamPriority.Default, PriorityField.parse("garbage ,,, u="))
        assertEquals(StreamPriority(3, false), PriorityField.parse("i=5"))
    }

    /** RFC 8941 section 4.2: a valid dictionary, with OWS between members, parameters and SP around the value. */
    @Test fun strictValidFields() {
        assertEquals(StreamPriority(5, true), PriorityField.parse("u=5, i"))
        assertEquals(StreamPriority(1, true), PriorityField.parse("u=1;foo=bar, i=?1"))
        assertEquals(StreamPriority(0, true), PriorityField.parse("i, u=0"))
        assertEquals(StreamPriority(1, true), PriorityField.parse("u=1,\ti"))
        assertEquals(StreamPriority(1, true), PriorityField.parse("  u=1 ,i;a  "))
        assertEquals(StreamPriority(2, true), PriorityField.parse("u=2;a;b=?0;*c=-1.5, i;x=\"y\""))
        assertEquals(StreamPriority(0, false), PriorityField.parse("u=-0"))
        assertEquals(StreamPriority(1, false), PriorityField.parse("u=1; i")) // SP after ';' is allowed: `i` is a parameter of `u`
    }

    /** RFC 8941 section 4.2.2: a key seen again overwrites the earlier value. */
    @Test fun duplicateKeysLastWins() {
        assertEquals(StreamPriority(4, false), PriorityField.parse("u=1, u=4"))
        assertEquals(StreamPriority(3, false), PriorityField.parse("i, i=?0"))
        assertEquals(StreamPriority(3, true), PriorityField.parse("u=1, i, u=9"))
    }

    /** Unknown members of every bare item type, and Inner Lists, are parsed and then ignored (RFC 9218 section 4). */
    @Test fun unknownMembersOfEveryTypeAreHarmless() {
        val unknown =
            listOf(
                "a=1",
                "a=-123456789012345",
                "a=123456789012345",
                "a=-1.5",
                "a=123456789012.123",
                "a=\"x, y\\\"z\\\\ ;=()\"",
                "a=\"\"",
                "a=tok:en/x*",
                "a=*t",
                "a=:YWJj+/==:",
                "a=::",
                "a=:AA:",
                "a=:AAA=:",
                "a=?0",
                "a",
                "a;p",
                "a=(1 \"a, b\" b;q=1 :AA==: ?1);p=*x",
                "a=()",
                "a=( 1  2 )",
                "*k.-_9=1",
            )
        for (m in unknown) {
            assertEquals(StreamPriority(2, true), PriorityField.parse("u=2, $m, i"), m)
        }
    }

    private fun assertIgnored(value: String) {
        assertEquals(StreamPriority.Default, PriorityField.parse(value), value)
        val base = StreamPriority(5, true)
        assertEquals(base, PriorityField.merge(base, value), value)
    }

    /** RFC 8941 section 4.2: one syntax error fails the whole field, which is then ignored (RFC 9218 section 4). */
    @Test fun badKeyFailsTheField() {
        assertIgnored("u=1, i, Foo=1")
        assertIgnored("u=1, i, 1a=2")
        assertIgnored("u=1, i, _a")
        assertIgnored("u=1;A=1, i")
        assertIgnored("u=1;, i")
    }

    @Test fun trailingCommaFailsTheField() {
        assertIgnored("u=1, i,")
        assertIgnored("u=1, i, ")
    }

    @Test fun emptyMemberFailsTheField() {
        assertIgnored("u=1, , i")
        assertIgnored("u=1,,i")
        assertIgnored(", u=1, i")
        assertIgnored("u=, i")
    }

    @Test fun longIntegerFailsTheField() {
        assertIgnored("u=1, i, x=1234567890123456")
        assertIgnored("u=1, i, x=-1234567890123456")
        assertIgnored("u=1, i, x=-")
        assertIgnored("u=1, i, x=-a")
    }

    @Test fun badDecimalFailsTheField() {
        assertIgnored("u=1, i, x=1.2345")
        assertIgnored("u=1, i, x=1.")
        assertIgnored("u=1, i, x=1234567890123.1")
        assertIgnored("u=1, i, x=1.2.3")
    }

    @Test fun unterminatedStringFailsTheField() {
        assertIgnored("u=1, i, x=\"abc")
        assertIgnored("u=1, i, x=\"abc\\")
    }

    @Test fun badEscapeFailsTheField() {
        assertIgnored("u=1, i, x=\"a\\nb\"")
        assertIgnored("u=1, i, x=\"a\\'b\"")
    }

    @Test fun nonAsciiOrControlInStringFailsTheField() {
        assertIgnored("u=1, i, x=\"é\"")
        assertIgnored("u=1, i, x=\"a\tb\"")
        assertIgnored("u=1, i, x=\"a\u007fb\"")
        assertIgnored("u=1, i, x=\"a\u0000b\"")
    }

    @Test fun badTokenFailsTheField() {
        assertIgnored("u=1, i, x=/abc")
        assertIgnored("u=1, i, x=_abc")
        assertIgnored("u=1, i, x=#a")
        assertIgnored("u=1, i, x=a\"b\"")
        assertIgnored("u=1, i, x=té")
    }

    @Test fun badByteSequenceFailsTheField() {
        assertIgnored("u=1, i, x=:ab-c:")
        assertIgnored("u=1, i, x=:ab_c:")
        assertIgnored("u=1, i, x=:abc")
        assertIgnored("u=1, i, x=:a=bc:")
        assertIgnored("u=1, i, x=:AAAAA:")
        assertIgnored("u=1, i, x=:AA=:")
        assertIgnored("u=1, i, x=:A===:")
    }

    @Test fun badBooleanFailsTheField() {
        assertIgnored("u=1, i=?2")
        assertIgnored("u=1, i=?")
        assertIgnored("u=1, i=?10")
    }

    @Test fun garbageAfterValueFailsTheField() {
        assertIgnored("i, u=1 x")
        assertIgnored("u=1 i")
        assertIgnored("u=1, i x")
        assertIgnored("u=1, i;a=")
        assertIgnored("\tu=1, i")
    }

    @Test fun badInnerListFailsTheField() {
        assertIgnored("u=1, i, x=(1 2")
        assertIgnored("u=1, i, x=(1\"a\")")
        assertIgnored("u=1, i, x=((1))")
        assertIgnored("u=1, i, x=(1,2)")
    }

    /** RFC 9218 sections 4.1 and 4.2: a `u` or `i` of the wrong type or range is ignored, the rest of the field still counts. */
    @Test fun invalidParameterValueIsIgnoredAlone() {
        assertEquals(StreamPriority(3, true), PriorityField.parse("u=9, i"))
        assertEquals(StreamPriority(3, true), PriorityField.parse("u=-1, i"))
        assertEquals(StreamPriority(3, true), PriorityField.parse("u=1.5, i"))
        assertEquals(StreamPriority(3, true), PriorityField.parse("u=\"1\", i"))
        assertEquals(StreamPriority(3, true), PriorityField.parse("u=(1), i"))
        assertEquals(StreamPriority(3, true), PriorityField.parse("u, i"))
        assertEquals(StreamPriority(3, true), PriorityField.parse("u=a, i"))
        assertEquals(StreamPriority(1, false), PriorityField.parse("u=1, i=1"))
        assertEquals(StreamPriority(1, false), PriorityField.parse("u=1, i=\"?1\""))
        assertEquals(StreamPriority(1, false), PriorityField.parse("u=1, i=(?1)"))
        val base = StreamPriority(5, true)
        assertEquals(StreamPriority(5, false), PriorityField.merge(base, "u=9, i=?0"))
        assertEquals(StreamPriority(1, true), PriorityField.merge(base, "u=1, i=1"))
    }
}

class Http3ExceptionTest {
    @Test fun unknownCodeIsNoError() {
        val e = Http3Exception.fromQuic(QuicException.ConnectionLost.ApplicationClosed(0x52, "", Initiator.Peer))
        assertEquals(Http3ErrorCode.NO_ERROR, assertIs<Http3Exception.Protocol>(e).h3Code)
        assertEquals(
            Http3ErrorCode.FRAME_ERROR,
            assertIs<Http3Exception.Protocol>(
                Http3Exception.fromQuic(QuicException.ConnectionLost.ApplicationClosed(0x106, "", Initiator.Peer)),
            ).h3Code,
        )
    }

    @Test fun fromQuicMapsRejectedToRequestNotProcessed() {
        assertTrue(
            assertIs<Http3Exception.RequestNotProcessed>(
                Http3Exception.fromQuic(QuicException.StreamError.Reset(4, 0x10b, Initiator.Peer)),
            ).retrySafe,
        )
        assertEquals(
            4L,
            assertIs<Http3Exception.Protocol>(Http3Exception.fromQuic(QuicException.StreamError.Reset(4, 0x10c, Initiator.Peer))).streamId,
        )
        assertEquals(
            0x201L,
            assertIs<Http3Exception.Qpack>(
                Http3Exception.fromQuic(QuicException.ConnectionLost.ApplicationClosed(0x201, "", Initiator.Peer)),
            ).code,
        )
        val t = QuicException.ConnectionLost.StatelessReset()
        assertEquals(t, Http3Exception.fromQuic(t))
    }

    /**
     * H3_REQUEST_REJECTED says that one request, whose stream carries it, was not processed (RFC 9114 section 4.1.1). As the
     * code of a connection's close it says nothing about the requests on it: "use of an error code in an unexpected context
     * ... MUST be treated as equivalent to H3_NO_ERROR" (section 8), so none of them reads as safe to repeat.
     */
    @Test fun negative_aConnectionClosedAsRejectedDoesNotSayThatItsRequestsWereNotProcessed() {
        for (initiator in Initiator.entries) {
            val e = Http3Exception.fromQuic(QuicException.ConnectionLost.ApplicationClosed(0x10b, "bye", initiator))
            assertIs<Http3Exception.Protocol>(e)
            assertEquals(Triple(Http3ErrorCode.NO_ERROR, initiator, null), Triple(e.h3Code, e.initiator, e.streamId))
            assertTrue("H3_REQUEST_REJECTED" in e.message.orEmpty(), "the code that came is told: ${e.message}")
        }
        assertIs<Http3Exception.RequestNotProcessed>(Http3Exception.fromQuic(QuicException.StreamError.Stopped(4, 0x10b, Initiator.Peer)))
    }

    @Test fun copyable() {
        val e = Http3Exception.Protocol(Http3ErrorCode.FRAME_ERROR, Initiator.Local, 8)
        val c = e.createCopy()
        assertEquals(e.h3Code, c.h3Code)
        assertEquals(e.streamId, c.streamId)
        assertEquals(e.message, c.message)
        assertIs<kotlinx.io.IOException>(Http3Exception.Settings("x"))
    }

    /**
     * A copy names the exception it was made from as its cause, with every field, the message and what was attached as
     * suppressed kept. Before, a copy had no cause, and since a closed channel throws a copy of its reason and coroutines
     * re-create a failure for the stack of the receiver, the trace of a failed test ("H3_NO_ERROR from Peer", two frames)
     * no longer said where the connection's end was found.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    @Test
    fun aCopyHasTheExceptionItWasMadeFromAsItsCause() {
        val attached = IllegalStateException("attached above")
        val all =
            listOf<Http3Exception>(
                Http3Exception.Protocol(Http3ErrorCode.NO_ERROR, Initiator.Peer, null),
                Http3Exception.Protocol(Http3ErrorCode.FRAME_ERROR, Initiator.Local, 8, "its own text"),
                Http3Exception.Qpack(Http3ErrorCode.QPACK_DECOMPRESSION_FAILED),
                Http3Exception.Qpack(Http3ErrorCode.QPACK_ENCODER_STREAM_ERROR, "its own text"),
                Http3Exception.RequestNotProcessed(),
                Http3Exception.RequestNotProcessed(retrySafe = false),
                Http3Exception.RequestNotProcessed.ownGoAway(),
                Http3Exception.Settings("no extended CONNECT"),
                Http3Exception.MessageError(4, "a bad field name"),
                Http3Exception.FieldSectionTooLarge(4, 65_536),
                Http3Exception.ConnectRejected(501, Http3Headers(listOf("x" to "y"))),
            )
        for (e in all) {
            assertNull(e.cause, "an exception that is no copy has no cause: $e")
            e.addSuppressed(attached)
            val c = assertNotNull(e.createCopy(), "$e")
            assertEquals(e::class, c::class)
            assertTrue(c !== e, "a new instance: $e")
            assertTrue(c.cause === e, "the copy's cause is the exception it was made from: $e")
            assertEquals(e.message, c.message)
            assertTrue(c.suppressedExceptions.single() === attached, "what was attached is kept: $e")
            // a copy of a copy names the copy: the chain ends at the first exception, and never returns to itself
            val cc = assertNotNull(c.createCopy())
            assertEquals(listOf<Throwable>(cc, c, e), generateSequence<Throwable>(cc) { it.cause }.take(8).toList())
            assertEquals(e.message, cc.message)
            when (e) {
                is Http3Exception.Protocol -> {
                    c as Http3Exception.Protocol
                    assertEquals(listOf(e.h3Code, e.initiator, e.streamId), listOf(c.h3Code, c.initiator, c.streamId))
                }

                is Http3Exception.Qpack -> {
                    assertEquals(e.code, (c as Http3Exception.Qpack).code)
                }

                is Http3Exception.RequestNotProcessed -> {
                    c as Http3Exception.RequestNotProcessed
                    assertEquals(e.retrySafe to e.neverSent, c.retrySafe to c.neverSent)
                }

                is Http3Exception.Settings -> {}

                is Http3Exception.MessageError -> {
                    c as Http3Exception.MessageError
                    assertEquals(e.streamId to e.reason, c.streamId to c.reason)
                }

                is Http3Exception.FieldSectionTooLarge -> {
                    c as Http3Exception.FieldSectionTooLarge
                    assertEquals(e.streamId to e.limit, c.streamId to c.limit)
                }

                is Http3Exception.ConnectRejected -> {
                    c as Http3Exception.ConnectRejected
                    assertEquals(e.status, c.status)
                    assertTrue(e.headers === c.headers)
                }
            }
        }
        assertTrue(
            Http3Exception.RequestNotProcessed
                .ownGoAway()
                .createCopy()
                .neverSent,
        )
        assertFalse(Http3Exception.RequestNotProcessed().createCopy().neverSent)
    }

    /**
     * What the raw server of ClientCoalescingTest met: a channel closed with the connection's end throws a copy of it
     * (ktor-io calls createCopy() of a CopyableThrowable reason for each failed write or flush). The copy names the
     * reason, so the trace of whoever it fails still has the place the end was found.
     */
    @Test fun aChannelClosedWithAnHttp3ExceptionThrowsACopyThatNamesIt() =
        kotlinx.coroutines.test.runTest {
            val end = Http3Exception.Protocol(Http3ErrorCode.NO_ERROR, Initiator.Peer, null)
            val channel =
                io.ktor.utils.io
                    .ByteChannel()
            channel.cancel(end)
            val thrown = assertFailsWith<Http3Exception.Protocol> { channel.flush() }
            assertTrue(
                generateSequence<Throwable>(thrown) { it.cause }.take(8).any { it === end },
                "the reason itself, or a copy that names it: $thrown caused by ${thrown.cause}",
            )
            assertEquals(end.message, thrown.message)
        }
}

class Http3SettingsTest {
    @Test
    fun defaults() {
        val s = Http3Settings.Default
        assertEquals(0, s.qpackMaxTableCapacity)
        assertEquals(0, s.qpackBlockedStreams)
        assertEquals(4096, s.encoderMaxTableCapacity)
        assertEquals(65_536, s.maxFieldSectionSize)
        assertEquals(false, s.enableConnectProtocol)
        assertEquals(true, s.h3Datagram)
        assertEquals(true, s.grease)
        assertEquals(32, s.maxEarlyPriorityUpdates)
        assertEquals(true, s.glitchProtection)
    }

    @Test fun dynamicTableFlag() {
        val s = http3Settings { qpack { enableDynamicTable() } }
        assertEquals(4096, s.qpackMaxTableCapacity)
        assertEquals(16, s.qpackBlockedStreams)
    }

    @Test fun validation() {
        assertFailsWith<IllegalArgumentException> { http3Settings { maxFieldSectionSize = 0 } }
        assertFailsWith<IllegalArgumentException> {
            http3Settings {
                qpack { blockedStreams = -1 }
            }
        }
    }
}

class Http3HeadersTest {
    @Test fun lookupIsCaseSensitiveLowercase() {
        val h = Http3Headers.of("a" to "1", "b" to "2", "a" to "3")
        assertEquals("1", h["a"])
        assertEquals(listOf("1", "3"), h.getAll("a"))
        assertEquals(3, h.size)
        assertNull(h["c"])
        assertEquals(0, Http3Headers.Empty.size)
    }
}
