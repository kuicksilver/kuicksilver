// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.message

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

/** RFC 9298 section 2 (the URI Template of a UDP proxy) and section 3 (the target_host and target_port variables). */
class UdpUriTemplateTest {
    private fun target(m: TemplateMatch): TemplateMatch.Target = assertIs<TemplateMatch.Target>(m, "expected a target, got $m")

    // ---- client: parsing and expansion (section 2) ----

    /** The three examples of RFC 9298 section 2, expanded as in its section 3 and RFC 6570 section 3.2. */
    @Test fun rfcExamplesExpand() {
        val a = UdpUriTemplate.parseAbsolute("https://example.org/.well-known/masque/udp/{target_host}/{target_port}/")
        val ea = a.expand("192.0.2.6", 443)
        assertEquals("https", ea.scheme)
        assertEquals("example.org", ea.authority)
        assertEquals("/.well-known/masque/udp/192.0.2.6/443/", ea.pathAndQuery)
        val b = UdpUriTemplate.parseAbsolute("https://proxy.example.org:4443/masque?h={target_host}&p={target_port}")
        assertEquals("/masque?h=example.net&p=443", b.expand("example.net", 443).pathAndQuery)
        assertEquals("proxy.example.org:4443", b.expand("example.net", 443).authority)
        val c = UdpUriTemplate.parseAbsolute("https://proxy.example.org:4443/masque{?target_host,target_port}")
        assertEquals("/masque?target_host=2001%3Adb8%3A%3A42&target_port=443", c.expand("2001:db8::42", 443).pathAndQuery)
    }

    /** Section 3: "if target_host contains an IPv6 literal, the colons (":") MUST be percent-encoded"; brackets are not part of it. */
    @Test fun ipv6TargetIsPercentEncodedWithoutBrackets() {
        val t = UdpUriTemplate.parseAbsolute("https://p.example/.well-known/masque/udp/{target_host}/{target_port}/")
        assertEquals("/.well-known/masque/udp/2001%3Adb8%3A%3A42/443/", t.expand("2001:db8::42", 443).pathAndQuery)
        assertEquals("/.well-known/masque/udp/2001%3Adb8%3A%3A42/443/", t.expand("[2001:db8::42]", 443).pathAndQuery)
        assertEquals("/.well-known/masque/udp/%3A%3Affff%3A192.0.2.1/1/", t.expand("::ffff:192.0.2.1", 1).pathAndQuery)
    }

    @Test fun ampersandExpressionAndExtraVariablesExpand() {
        val t = UdpUriTemplate.parseAbsolute("https://p.example/m?x=1{&target_host,target_port,other}")
        // RFC 6570 section 3.2.1: an undefined variable expands to nothing
        assertEquals("/m?x=1&target_host=h.example&target_port=53", t.expand("h.example", 53).pathAndQuery)
    }

    @Test fun wellKnownDefaultTemplate() {
        val t = UdpUriTemplate.wellKnown("proxy.example:8443")
        assertEquals("https://proxy.example:8443/.well-known/masque/udp/{target_host}/{target_port}/", t.text)
        assertEquals("/.well-known/masque/udp/a.example/1/", t.expand("a.example", 1).pathAndQuery)
    }

    /** Section 2: every listed requirement, each one failing alone. */
    @Test fun negative_templatesBreakingSection2AreRejected() {
        val bad =
            mapOf(
                "level 4 explode" to "https://p.example/m/{target_host*}/{target_port}",
                "level 4 prefix" to "https://p.example/m/{target_host:3}/{target_port}",
                "relative" to "/m/{target_host}/{target_port}",
                "no scheme" to "//p.example/m/{target_host}/{target_port}",
                "empty authority" to "https:///m/{target_host}/{target_port}",
                "empty path" to "https://p.example?h={target_host}&p={target_port}",
                "variable in authority" to "https://{target_host}.example/{target_port}",
                "variable in scheme" to "{s}://p.example/{target_host}/{target_port}",
                "no target_host" to "https://p.example/m/{target_port}",
                "no target_port" to "https://p.example/m/{target_host}",
                "space" to "https://p.example/m /{target_host}/{target_port}",
                "non-ASCII" to "https://p.example/mé/{target_host}/{target_port}",
                "control" to "https://p.example/m\t/{target_host}/{target_port}",
                "reserved expansion" to "https://p.example/m/{+target_host}/{target_port}",
                "fragment expansion" to "https://p.example/m/{#target_host}/{target_port}",
                "label expansion" to "https://p.example/m/{.target_host}/{target_port}",
                "path segment expansion" to "https://p.example/m{/target_host,target_port}",
                "path-style parameters" to "https://p.example/m{;target_host,target_port}",
                "reserved operator" to "https://p.example/m/{=target_host}/{target_port}",
                "unclosed expression" to "https://p.example/m/{target_host/{target_port}",
                "stray brace" to "https://p.example/m/}/{target_host}/{target_port}",
                "empty expression" to "https://p.example/m/{}/{target_host}/{target_port}",
                "empty variable" to "https://p.example/m/{target_host,}/{target_port}",
                "bad variable name" to "https://p.example/m/{target-host}/{target_port}",
                "bad pct in literal" to "https://p.example/m%zz/{target_host}/{target_port}",
                "quote in literal" to "https://p.example/m\"/{target_host}/{target_port}",
                "fragment" to "https://p.example/m/{target_host}/{target_port}#f",
                "userinfo" to "https://u@p.example/m/{target_host}/{target_port}",
                "empty" to "",
            )
        for ((why, t) in bad) {
            assertFailsWith<IllegalArgumentException>("$why: $t") { UdpUriTemplate.parseAbsolute(t) }
        }
    }

    /** Section 3: the variables must be valid; the client refuses before anything is sent. */
    @Test fun negative_invalidTargetsAreRejectedByTheClient() {
        val t = UdpUriTemplate.wellKnown("p.example")
        for (port in listOf(
            0,
            -1,
            65536,
            Int.MAX_VALUE,
        )) {
            assertFailsWith<IllegalArgumentException>("port $port") { t.expand("a.example", port) }
        }
        for (host in listOf("", "fe80::1%en0", "[fe80::1%25en0]", "a b", "a..b", "-a.example", "a/b", "1.2.3", "256.1.1.1", "xé.example")) {
            assertFailsWith<IllegalArgumentException>("host '$host'") { t.expand(host, 443) }
        }
    }

    // ---- server: matching (section 3.1) ----

    @Test fun matchesTheDefaultTemplate() {
        val t = UdpUriTemplate.parsePath(UdpUriTemplate.WELL_KNOWN_PATH)
        val m = target(t.match("/.well-known/masque/udp/192.0.2.6/443/"))
        assertContentEquals(byteArrayOf(192.toByte(), 0, 2, 6), assertIs<UdpHost.Ipv4>(m.host).bytes)
        assertEquals(443, m.port)
        val v6 = target(t.match("/.well-known/masque/udp/2001%3adb8%3A%3A42/443/"))
        assertEquals("2001:db8::42", assertIs<UdpHost.Ipv6>(v6.host).text)
        val name = target(t.match("/.well-known/masque/udp/example.net/53/"))
        assertEquals("example.net", assertIs<UdpHost.Name>(name.host).name)
    }

    @Test fun matchesQueryTemplates() {
        val q = UdpUriTemplate.parsePath("/masque{?target_host,target_port}")
        val m = target(q.match("/masque?target_host=2001%3Adb8%3A%3A42&target_port=443"))
        assertEquals("2001:db8::42", m.host.text)
        val l = UdpUriTemplate.parsePath("/masque?h={target_host}&p={target_port}")
        assertEquals(443, target(l.match("/masque?h=example.net&p=443")).port)
        val mixed = UdpUriTemplate.parsePath("/m{?target_host}&x=1{&target_port}")
        assertEquals(80, target(mixed.match("/m?target_host=a.example&x=1&target_port=80")).port)
    }

    /** Every expansion of the client parses back to its target on the server, for each form of template. */
    @Test fun expandThenMatchRoundTrips() {
        val templates =
            listOf(
                "https://p.example/.well-known/masque/udp/{target_host}/{target_port}/",
                "https://p.example/masque?h={target_host}&p={target_port}",
                "https://p.example/masque{?target_host,target_port}",
                "https://p.example/x/{target_port}/{target_host}",
                "https://p.example/m{?target_port}{&target_host}",
            )
        val hosts =
            listOf(
                "192.0.2.6",
                "2001:db8::42",
                "::",
                "::ffff:192.0.2.1",
                "1:2:3:4:5:6:7:8",
                "example.net",
                "a_b.example.",
                "xn--d1acj3b.example",
            )
        for (text in templates) {
            val client = UdpUriTemplate.parseAbsolute(text)
            val server = UdpUriTemplate.parsePath(text.substring(text.indexOf('/', 8)))
            for (h in hosts) {
                for (port in listOf(1, 443, 65535)) {
                    val m = target(server.match(client.expand(h, port).pathAndQuery))
                    assertEquals(port, m.port, "$text $h")
                    assertEquals(UdpHost.parse(h)!!.text, m.host.text, "$text $h")
                }
            }
        }
    }

    /**
     * A query expression's value ends where the next literal starts even when expressions that expanded to nothing lie
     * between (fuzz target udpTemplate): `{?target_port}{&other}(` read `443(` as the port and missed the `(`.
     */
    @Test fun valueEndsAtTheLiteralAfterEmptyExpressions() {
        val text = "https://p.example/m{?target_port}{&other}(/{unset}?{target_host}/"
        val client = UdpUriTemplate.parseAbsolute(text)
        val server = UdpUriTemplate.parsePath("/m{?target_port}{&other}(/{unset}?{target_host}/")
        val e = client.expand("a.example", 443)
        assertEquals("/m?target_port=443(/?a.example/", e.pathAndQuery)
        val m = target(server.match(e.pathAndQuery))
        assertEquals(443, m.port)
        assertEquals("a.example", m.host.text)
    }

    @Test fun pathThatDoesNotFitTheTemplateIsNoMatch() {
        val t = UdpUriTemplate.parsePath(UdpUriTemplate.WELL_KNOWN_PATH)
        for (p in listOf(
            "/",
            "/.well-known/masque/ip/1.2.3.4/443/",
            "/.well-known/masque/udp/1.2.3.4/443",
            "/.well-known/masque/udp/1.2.3.4/443/x",
        )) {
            assertIs<TemplateMatch.NoMatch>(t.match(p), p)
        }
    }

    /** Section 3: empty variables, a port outside 1..65535, unencoded colons, zone IDs, brackets: invalid, which a proxy answers with 400. */
    @Test fun negative_invalidTargetValuesAreInvalidNotMatched() {
        val t = UdpUriTemplate.parsePath(UdpUriTemplate.WELL_KNOWN_PATH)
        val invalid =
            listOf(
                "/.well-known/masque/udp//443/",
                "/.well-known/masque/udp/192.0.2.6//",
                "/.well-known/masque/udp/192.0.2.6/0/",
                "/.well-known/masque/udp/192.0.2.6/65536/",
                "/.well-known/masque/udp/192.0.2.6/4x3/",
                "/.well-known/masque/udp/192.0.2.6/99999999999999999999/",
                "/.well-known/masque/udp/2001:db8::42/443/",
                "/.well-known/masque/udp/fe80%3A%3A1%25en0/443/",
                "/.well-known/masque/udp/%5B2001%3Adb8%3A%3A42%5D/443/",
                "/.well-known/masque/udp/192.0.2.256/443/",
                "/.well-known/masque/udp/1.2.3/443/",
                "/.well-known/masque/udp/a%2Fb/443/",
                "/.well-known/masque/udp/a%00b/443/",
                "/.well-known/masque/udp/%E2%82%AC.example/443/",
                "/.well-known/masque/udp/a%zzb/443/",
                "/.well-known/masque/udp/a%2/443/",
            )
        for (p in invalid) assertIs<TemplateMatch.Invalid>(t.match(p), p)
        val q = UdpUriTemplate.parsePath("/masque{?target_host,target_port}")
        assertIs<TemplateMatch.Invalid>(q.match("/masque?target_host=a.example"))
        assertIs<TemplateMatch.Invalid>(q.match("/masque?target_host=&target_port=1"))
    }

    /** A server's template must be one a request can be matched against without guessing. */
    @Test fun negative_ambiguousServerTemplatesAreRejected() {
        for (bad in listOf(
            "/m/{target_host}{target_port}",
            "/m/{target_host}-{target_port}",
            "/m/{target_host,target_port}",
            "/m/{target_host}/{target_port}/{target_port}",
            "/m{?target_host}x{&target_port}",
            "m/{target_host}/{target_port}",
        )) {
            assertFailsWith<IllegalArgumentException>(bad) { UdpUriTemplate.parsePath(bad) }
        }
        // the same templates are fine for a client, which only expands them (but for the missing slash)
        UdpUriTemplate.parseAbsolute("https://p.example/m/{target_host}{target_port}")
        assertTrue(UdpUriTemplate.parseAbsolute("https://p.example/m/{target_host,target_port}").text.isNotEmpty())
    }

    /**
     * A literal that reads as a pair of a query expression before it (`&t=1` after `{&t}`, `?t=1` after `{?t}`) is one a
     * request cannot be matched against (fuzz target udpTemplate): the expression took the literal as the value of its
     * undefined variable, and the literal was then missing. A name the expressions do not have, or one no expression can
     * still take there (past a target it holds, or `?` after a `{?...}` that took a pair), is fine and reads back.
     */
    @Test fun negative_literalReadAsAQueryPairIsRejected() {
        for (bad in listOf(
            "/m{?target_port}{&t}&t=1{&target_host}",
            "/m{?target_port}{&t}{&u}&t=1{&target_host}",
            "/m{?target_port,t}&t=1{&target_host}",
            "/m{?target_port,t}{&u}&t=1{&target_host}",
            "/m{?target_port}{&t}&t={&target_host}",
            "/m{?t}?t=1/{target_host}/{target_port}",
            "/m{?target_port}{&t%41}&t%41=1{&target_host}",
            "/m{?target_port}{&a.b}&a.b=1{&target_host}",
        )) {
            assertFailsWith<IllegalArgumentException>(bad) { UdpUriTemplate.parsePath(bad) }
            UdpUriTemplate.parseAbsolute("https://p.example$bad") // a client only expands it
        }
        for (ok in listOf(
            "/m{?target_host}&x=1{&target_port}",
            "/m{?target_port}{&t}&tt=1{&target_host}",
            "/m{?target_port}{&t}&t{&target_host}",
            "/m{?target_port}{&t}?t=1{&target_host}",
            "/m{&t}?t=1/{target_host}/{target_port}",
            "/m{?target_port}{&t}&T=1{&target_host}",
            "/m{?u}&u=/{target_host}/{target_port}",
            "/m{?a}{&b}&a=1/{target_host}/{target_port}",
            "/m{?t,target_port}&t=1{&target_host}",
            "/m{?target_port}{&t}{&target_host}&t=1",
            "/m{?target_port}{&target_host}{&t}&target_port=1",
        )) {
            val server = UdpUriTemplate.parsePath(ok)
            val client = UdpUriTemplate.parseAbsolute("https://p.example$ok")
            for ((h, port) in listOf("192.0.2.1" to 443, "2001:db8::1" to 1)) {
                val m = target(server.match(client.expand(h, port).pathAndQuery))
                assertEquals(port, m.port, ok)
                assertEquals(UdpHost.parse(h)!!.text, m.host.text, ok)
            }
        }
    }

    /**
     * Odd templates (repeated and undefined variables, names with dots and percent-encoded octets, literals that look like
     * query pairs or separators): a server template either is refused or reads every expansion of the same template back
     * to its target.
     */
    @Test fun oddTemplatesAreRefusedOrRoundTrip() {
        val paths =
            listOf(
                "/p{?target_port}{&t}{&tb}&t=v{?s}?q{?target_host,w}?z",
                "/m{?target_port}{&t}&t=1{&target_host}",
                "/m{?target_port,t,t}{&t}{&target_host,t}",
                "/m{?t,target_port}{&t}&u=1{&target_host}",
                "/m{?target_host}&x=1{&target_port}",
                "/m{?target_port}{&t}&t{&target_host}",
                "/m{?target_port}{&t}?t=1{&target_host}",
                "/m{&t}?t=1/{target_host}/{target_port}",
                "/m{?a.b,target_port}{&a.b}&a.b=2{&target_host}",
                "/m{?target_port}{&t%41}&t%41=1{&target_host}",
                "/m{?target_port}{&tA}&t%41=1{&target_host}",
                "/m{?u}?{target_host}/{?target_port}",
                "/m{?u}&u=/{target_host}/{target_port}",
                "/m{?target_port}{&u}&{&target_host}",
                "/m{?target_port}{&u}&=1{&target_host}",
                "/m{?target_port}{&u}&u==1{&target_host}",
                "/{target_host}/{target_port}/{?u}&u=x",
                "/{target_host}/{target_port}/{?u}?u=x",
                "/{target_host}/{target_port}/{?u,v}{&w}&v=x",
            )
        for (path in paths) {
            val client = UdpUriTemplate.parseAbsolute("https://p.example$path")
            val server =
                try {
                    UdpUriTemplate.parsePath(path)
                } catch (_: IllegalArgumentException) {
                    continue
                }
            for ((h, port) in listOf("192.0.2.1" to 443, "2001:db8::1" to 1, "a.example" to 65535)) {
                val e = client.expand(h, port).pathAndQuery
                val m = target(server.match(e))
                assertEquals(port, m.port, "$path: $e")
                assertEquals(UdpHost.parse(h)!!.text, m.host.text, "$path: $e")
            }
        }
    }

    /** Odd variable names and operators: RFC 6570 section 2.3 names only, and only the operators RFC 9298 section 2 allows. */
    @Test fun negative_oddNamesAndOperatorsAreRejected() {
        for (bad in listOf(
            "{&}",
            "{?}",
            "{?target_port,}",
            "{?,target_port}",
            "{&.t}",
            "{&t.}",
            "{&t..u}",
            "{&t%4}",
            "{&t%zz}",
            "{&t-u}",
            "{&t~}",
            "{=t}",
            "{,t}",
            "{!t}",
            "{@t}",
            "{|t}",
            "{+t}",
            "{#t}",
            "{.t}",
            "{/t}",
            "{;t}",
            "{&t*}",
            "{&t:3}",
            "{&{t}",
        )) {
            val text = "https://p.example/m/{target_host}/{target_port}/$bad"
            assertFailsWith<IllegalArgumentException>(text) { UdpUriTemplate.parseAbsolute(text) }
        }
        // names RFC 6570 allows expand to nothing when undefined
        val ok = UdpUriTemplate.parseAbsolute("https://p.example/m/{target_host}/{target_port}/{&t%41,a.b,_,9}{?x}")
        assertEquals("/m/a.example/443/", ok.expand("a.example", 443).pathAndQuery)
    }

    // ---- target_host syntax (RFC 3986 IPv4address / IPv6address / reg-name) ----

    @Test fun hostSyntax() {
        assertEquals("2001:db8::42", UdpHost.parse("2001:0db8:0:0:0:0:0:42")!!.text)
        assertEquals("::", UdpHost.parse("::")!!.text)
        assertEquals("::1", UdpHost.parse("0:0:0:0:0:0:0:1")!!.text)
        assertEquals("1::", UdpHost.parse("1:0:0:0:0:0:0:0")!!.text)
        assertEquals("1:0:0:2::", UdpHost.parse("1:0:0:2:0:0:0:0")!!.text)
        assertEquals("::ffff:192.0.2.1", UdpHost.parse("::ffff:c000:201")!!.text)
        assertEquals(16, (UdpHost.parse("1:2:3:4:5:6:1.2.3.4") as UdpHost.Ipv6).bytes.size)
        for (bad in listOf(
            "1:2:3:4:5:6:7:8:9",
            "1::2::3",
            ":1:2:3:4:5:6:7",
            "1:2:3:4:5:6:7:",
            "12345::",
            "::g",
            "1:2:3:4:5:6:7:1.2.3.4",
            "::1.2.3",
            "01.2.3.4",
            "1.2.3.4.5",
            "",
        )) {
            assertEquals(null, UdpHost.parse(bad), "'$bad' parsed")
        }
        assertEquals(null, UdpHost.parse("a".repeat(64) + ".example"))
        assertEquals(null, UdpHost.parse(("a".repeat(63) + ".").repeat(4) + "example"))
        assertEquals("a-b.example", (UdpHost.parse("A-B.Example") as UdpHost.Name).name.lowercase())
    }
}
