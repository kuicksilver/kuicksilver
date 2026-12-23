// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.http.Url
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class AltSvcTest {
    private var now = 1_000_000L
    private val store = InMemoryAltSvcStore()
    private val cache = AltSvcCache(store) { now }
    private val origin = Url("https://example.com/")

    private fun respond(
        status: Int = 200,
        vararg values: String,
        verified: Boolean = true,
        url: Url = origin,
        age: List<String> = emptyList(),
        delayMillis: Long = 0,
    ) = cache.onResponse(url, status, values.toList(), verified, age, delayMillis)

    @Test fun originOfIsTheCanonicalStoreKey() {
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        fun originOf(url: String) = AltSvcStore.originOf(Url(url))
        assertEquals("https://example.com:443", originOf("https://example.com/path?q=1"), "the port is always written")
        assertEquals("https://example.com:443", originOf("HTTPS://Example.COM/"), "the scheme and host in lowercase")
        assertEquals("https://example.com:8443", originOf("wss://example.com:8443/chat"), "wss is its https origin")
        assertEquals("http://example.com:80", originOf("ws://example.com/"))
        assertEquals("https://192.0.2.1:8443", originOf("https://user:pw@192.0.2.1:8443/"), "no user info")
        // the engine's own key is the same one: what a store is called with
        assertEquals(originOf("https://Example.COM/"), originKeyOf(Url("https://example.com:443/")))
    }

    /** An absolute name is another origin than its relative form (RFC 6454 section 4 lowercases the host and no more). */
    @Test fun aTrailingDotIsAnotherOrigin() {
        assertEquals("https://example.com.:443", originKeyOf(Url("https://Example.COM./")))
        assertTrue(originKeyOf(Url("https://example.com./")) != originKeyOf(Url("https://example.com/")))
    }

    /** `i;ascii-casemap` (RFC 4790): only A-Z is folded; an internationalised name is keyed as given, its A-label apart. */
    @Test fun onlyAsciiLettersAreLowercased() {
        assertEquals("https://xn--bcher-kva.example:443", originKeyOf(Url("https://XN--BCHER-KVA.example/")))
        assertEquals("Ä.example", asciiLowercase("Ä.EXAMPLE"), "a non-ASCII letter keeps its case")
        assertEquals("https://Ä.example:443", canonicalOrigin("https", "Ä.EXAMPLE", 443))
    }

    /** IPv6 hosts are keyed in RFC 5952 text, whatever spelling the URL used, with their brackets. */
    @Test fun ipv6HostsAreKeyedInRfc5952Text() {
        assertEquals("https://[2001:db8::1]:443", originKeyOf(Url("https://[2001:DB8:0:0:0:0:0:1]/")))
        assertEquals("https://[2001:db8::1]:443", originKeyOf(Url("https://[2001:0db8::0001]/")))
        assertEquals("https://[2001:db8:0:1:1:1:1:1]:443", canonicalOrigin("https", "2001:db8:0:1:1:1:1:1", 443), "one zero group stays")
        assertEquals("https://[2001:db8::1:0:0:1]:443", canonicalOrigin("https", "[2001:db8:0:0:1:0:0:1]", 443), "the first of equal runs")
        assertEquals("https://[::ffff:192.0.2.1]:443", canonicalOrigin("https", "[::FFFF:C000:0201]", 443), "IPv4-mapped in mixed notation")
        val bare =
            io.ktor.http
                .URLBuilder("https://placeholder/")
                .apply { host = "2001:DB8::1" }
                .build()
        assertEquals("https://[2001:db8::1]:443", originKeyOf(bare), "an IPv6 host set without brackets")
    }

    @Test fun parsesMaAndPersist() {
        val e = AltSvcParser.parse("h3=\":443\"; ma=3600; persist=1, h3-29=\":443\"", now)!!
        assertEquals(1, e.size)
        assertEquals("h3", e[0].protocol)
        assertNull(e[0].host)
        assertEquals(443, e[0].port)
        assertEquals(now + 3_600_000, e[0].expiresAtEpochMillis)
        assertTrue(e[0].persist)
    }

    /** One header with 100 alternatives keeps the first `MAX_ENTRIES_PER_ORIGIN` (as Chromium): the store is bounded per origin. */
    @Test fun negative_altSvcEntriesPerOriginCapped() {
        respond(200, (1..100).joinToString(", ") { "h3=\":$it\"" })
        assertEquals(AltSvcCache.MAX_ENTRIES_PER_ORIGIN, store.get(cache.originOf(origin)).size)
        assertEquals(1, cache.h3For(origin)?.port)
    }

    /**
     * `ma` is delta-seconds (RFC 7838 section 3.1): a value too large to represent is taken as 2147483648, as RFC 9111
     * section 1.2.2 says a cache MUST, not dropped; before, `ma=99999999999999999999` skipped the alternative. A sign is
     * no delta-seconds.
     */

    /**
     * OWS in Alt-Svc is SP and HTAB only (RFC 9110 section 5.6.3, RFC 7838 section 3): a no-break space (U+00A0) or another
     * Unicode space around the protocol, the authority or a parameter is part of the token, so `<NBSP>h3` is no `h3` entry
     * and `<NBSP>ma=1` is an unknown parameter (the default ma). Before, Kotlin's Unicode `trim()` read them as the real ones.
     */
    @Test fun negative_unicodeSpaceIsNoOws() {
        assertEquals(emptyList(), AltSvcParser.parse("\u00a0h3=\":443\"", now)!!.map { it.protocol })
        assertEquals(emptyList(), AltSvcParser.parse("h3\u2003=\":443\"", now)!!.map { it.protocol })
        assertEquals(emptyList(), AltSvcParser.parse("h3=\u00a0\":443\"", now)!!.map { it.protocol })
        val e = AltSvcParser.parse("h3=\":443\";\u00a0ma=1", now)!!.single()
        assertEquals(now + 86_400_000L, e.expiresAtEpochMillis, "an unknown parameter: the default ma")
        val ows = AltSvcParser.parse(" h3=\":443\" ;\tma=1 ", now)!!.single()
        assertEquals(now + 1_000L, ows.expiresAtEpochMillis, "SP and HTAB are OWS")
    }

    @Test fun overflowingMaIsCapped() {
        for (ma in listOf("99999999999999999999", "\"99999999999999999999\"")) {
            val e = AltSvcParser.parse("h3=\":443\"; ma=$ma", now)!!
            assertEquals(listOf(now + 2_147_483_648_000L), e.map { it.expiresAtEpochMillis }, ma)
        }
        assertEquals(now + 2_147_483_649_000L, AltSvcParser.parse("h3=\":443\"; ma=2147483649", now)!!.single().expiresAtEpochMillis)
        assertEquals(emptyList(), AltSvcParser.parse("h3=\":443\"; ma=+5", now))
    }

    @Test fun defaultMa86400() {
        assertEquals(now + 86_400_000, AltSvcParser.parse("h3=\"alt.example.com:8443\"", now)!!.single().expiresAtEpochMillis)
    }

    @Test fun clearReturnsNull() {
        assertNull(AltSvcParser.parse("clear", now))
    }

    /**
     * RFC 7838 section 3: "A field value containing the special value "clear" indicates that the origin requests all
     * alternatives for that origin to be invalidated (including those specified in the same response, in case of an invalid
     * reply containing both "clear" and alternative services)." Before, only a value that was `clear` as a whole cleared, and
     * `clear, h3=":443"` (two field lines an intermediary folded, or a stale value appended) stored the alternative.
     */
    @Test fun negative_clearAmongAlternativesInvalidatesThemAll() {
        for (value in listOf("clear, h3=\":443\"", "h3=\":443\", clear", "h3=\":443\" ,  clear  , h3=\":8443\"")) {
            assertNull(AltSvcParser.parse(value, now), value)
            respond(200, "h3=\":443\"")
            respond(200, value)
            assertNull(cache.h3For(origin), value)
            assertTrue(store.get(cache.originOf(origin)).isEmpty(), value)
        }
        // "clear" is case-sensitive and a whole list element: neither of these is the keyword
        assertEquals(listOf(443), AltSvcParser.parse("CLEAR, h3=\":443\"", now)!!.map { it.port })
        assertEquals(listOf(443), AltSvcParser.parse("clear=\":1\", h3=\":443\"", now)!!.map { it.port })
    }

    /**
     * RFC 7838 section 3: alt-authority is `[ uri-host ] ":" port`, and RFC 3986's `port = *DIGIT`; a sign is no digit, so
     * `h3=":+443"` is malformed (before, `toIntOrNull` read it as 443).
     */

    /** A host longer than any DNS name (253 characters) is no connection target: skipped, as a stored one would be. */
    @Test fun negative_altSvcHostLongerThanADnsNameIsSkipped() {
        assertEquals(emptyList(), AltSvcParser.parse("h3=\"${"a".repeat(256)}:443\"", now))
        assertEquals(1, AltSvcParser.parse("h3=\"${"a".repeat(253)}:443\"", now)!!.size)
    }

    @Test fun negative_altSvcPortWithSignIsSkipped() {
        for (port in listOf("+443", "-443", " 443", "443 ", "0x1bb", "")) {
            assertEquals(emptyList(), AltSvcParser.parse("h3=\":$port\"", now), port)
        }
        assertEquals(listOf(443), AltSvcParser.parse("h3=\":0443\"", now)!!.map { it.port })
    }

    /**
     * RFC 7838 section 3.1: an alternative "is considered fresh for 24 hours from generation of the message", `ma` counts "the
     * number of seconds since the response was generated", and the response age is determined as RFC 7234 section 4.2.3
     * (now RFC 9111 section 4.2.3) says: `corrected_age_value = age_value + response_delay`. The RFC's own example, `Age: 30`
     * with `ma=60`, is fresh for 30 seconds from receipt (minus the transit time). Before, `Age` was ignored and freshness
     * counted from receipt.
     */
    @Test fun negative_altSvcFreshnessAccountsForAge() {
        respond(200, "h3=\":443\"; ma=60", age = listOf("30"))
        assertEquals(now + 30_000, cache.h3For(origin)!!.expiresAtEpochMillis)
        // the response delay counts too
        respond(200, "h3=\":443\"; ma=60", age = listOf("30"), delayMillis = 2_000)
        assertEquals(now + 28_000, cache.h3For(origin)!!.expiresAtEpochMillis)
        // and without Age (age_value 0)
        respond(200, "h3=\":443\"; ma=60", delayMillis = 2_000)
        assertEquals(now + 58_000, cache.h3For(origin)!!.expiresAtEpochMillis)
        // the default 24 hours from generation, a CDN copy 86000 s old: 400 s left, not 24 hours
        respond(200, "h3=\":443\"", age = listOf("86000"))
        assertEquals(now + 400_000, cache.h3For(origin)!!.expiresAtEpochMillis)
        // older than ma: replaces the cached alternatives (section 3.1) and is not fresh
        respond(200, "h3=\":443\"; ma=60", age = listOf("61"))
        assertNull(cache.h3For(origin))
    }

    /**
     * RFC 9111 section 5.1: a list-based Age uses its first member, an invalid one is ignored; a value too large to represent
     * is 2147483648 (section 1.2.2), which makes every alternative stale, not fresh by an overflow.
     */
    @Test fun negative_invalidOrListAgeHandledAsRfc9111Says() {
        respond(200, "h3=\":443\"; ma=60", age = listOf("10, 50"))
        assertEquals(now + 50_000, cache.h3For(origin)!!.expiresAtEpochMillis)
        respond(200, "h3=\":443\"; ma=60", age = listOf("10", "50"))
        assertEquals(now + 50_000, cache.h3For(origin)!!.expiresAtEpochMillis)
        for (bad in listOf("-5", "+5", "abc", "1.5", "")) {
            respond(200, "h3=\":443\"; ma=60", age = listOf(bad))
            assertEquals(now + 60_000, cache.h3For(origin)!!.expiresAtEpochMillis, bad)
        }
        respond(200, "h3=\":443\"; ma=99999999999999999999", age = listOf("99999999999999999999"))
        assertNull(cache.h3For(origin))
    }

    @Test fun malformedEntriesSkipped() {
        assertEquals(
            listOf(443),
            AltSvcParser.parse("h3=:443, h3=\"x:notaport\", h3=\":444\"; ma=abc, h3=\":443\"; ma=60", now)!!.map { it.port },
        )
    }

    @Test fun replacesAllEntriesOfOrigin() {
        respond(200, "h3=\":443\"")
        respond(200, "h3=\"alt.example.com:443\"; ma=60")
        assertEquals("alt.example.com", cache.h3For(origin)!!.host)
        assertEquals(1, store.get("https://example.com:443").size)
        respond(200, "clear")
        assertNull(cache.h3For(origin))
    }

    /** A 421 is not authoritative for the origin (RFC 9110 section 15.5.20): neither its `Alt-Svc` nor its status changes the cache. */
    @Test fun status421LeavesEntries() {
        respond(200, "h3=\":443\"")
        respond(421, "h3=\":9443\"")
        assertEquals(443, cache.h3For(origin)?.port)
        respond(421, "clear")
        assertEquals(443, cache.h3For(origin)?.port)
    }

    /** RFC 7838 section 6: a 421 from an alternative removes that entry of the origin's cache, not the others. */
    @Test fun removeAlternativeKeepsTheOthers() {
        respond(200, "h3=\":443\", h3=\"alt.example.com:443\"")
        cache.removeAlternative(origin, cache.h3For(origin)!!)
        assertEquals("alt.example.com", cache.h3For(origin)?.host)
        cache.removeAlternative(origin, cache.h3For(origin)!!)
        assertNull(cache.h3For(origin))
        assertTrue(store.get(cache.originOf(origin)).isEmpty())
    }

    /**
     * The entry a 421 removes (RFC 7838 section 6) is the alternative that answered, however often and however the header
     * named it: with another `ma` or `persist`, with the origin's host written out, or its letters in another case. Another
     * port or host is another alternative.
     */
    @Test fun negative_removeAlternativeRemovesEveryEntryOfIt() {
        val same =
            listOf(
                "h3=\":443\"",
                "h3=\":443\"; ma=60",
                "h3=\":443\"; persist=1",
                "h3=\"example.com:443\"",
                "h3=\"EXAMPLE.com:443\"; ma=60; persist=1",
            )
        val others = "h3=\":444\", h3=\"alt.example.com:443\""
        for (used in same.indices) {
            respond(200, (same + others).joinToString())
            val entry = AltSvcParser.parse(same[used], now)!!.single()
            cache.removeAlternative(origin, entry)
            assertEquals(
                listOf(":444", "alt.example.com:443"),
                store.get(cache.originOf(origin)).map { "${it.host.orEmpty()}:${it.port}" },
                same[used],
            )
        }
        // an IPv6 host in two spellings
        val v6 = Url("https://[2001:db8::1]/")
        respond(200, "h3=\":443\", h3=\"[2001:DB8:0:0:0:0:0:1]:443\"", url = v6)
        cache.removeAlternative(v6, cache.h3For(v6)!!)
        assertTrue(store.get(cache.originOf(v6)).isEmpty())
    }

    @Test fun lowPortOriginRejectsHighAltPort() {
        respond(200, "h3=\":8443\"")
        assertNull(cache.h3For(origin)) // origin 443 (privileged) -> alt 8443 refused
        val high = Url("https://example.com:8443/")
        respond(200, "h3=\":9443\"", url = high)
        assertEquals(9443, cache.h3For(high)!!.port) // origin 8443 -> alt 9443 accepted
    }

    @Test fun expiredEntryIgnored() {
        respond(200, "h3=\":443\"; ma=10")
        now += 11_000
        assertNull(cache.h3For(origin))
    }

    @Test fun negative_altSvcFromUnverifiedTls() {
        respond(200, "h3=\":443\"", verified = false)
        assertNull(cache.h3For(origin))
        assertTrue(store.get("https://example.com:443").isEmpty())
    }

    @Test fun networkChangeClearsNonPersistent() {
        respond(200, "h3=\":443\"")
        respond(200, "h3=\":443\"; persist=1", url = Url("https://other.example/"))
        cache.onNetworkChanged(clearNonPersistent = true)
        assertNull(cache.h3For(origin))
        assertNotNull(cache.h3For(Url("https://other.example/")))
    }

    /**
     * Quoted strings are processed as RFC 9110 section 5.6.4 says (RFC 7838 section 3): a quoted-pair stands for its
     * character, so an escaped quote neither ends the string nor lets a comma inside it split the list.
     */
    @Test fun quotedPairsAreProcessed() {
        assertEquals(listOf(443, 8443), AltSvcParser.parse("h3=\":443\"; foo=\"a\\\",b\", h3=\":8443\"", now)!!.map { it.port })
        assertEquals("alt.example.com", AltSvcParser.parse("h3=\"alt.exam\\ple.com:8443\"", now)!!.single().host)
        assertEquals(listOf(8443), AltSvcParser.parse("h3=\":443\\\"\", h3=\":8443\"", now)!!.map { it.port })
    }

    /**
     * The alt-authority host must be an RFC 3986 host (RFC 7838 section 3): one with a space, a control character, a line
     * break or a bare IPv6 address is a malformed alternative and is skipped. The host reaches the engine's diagnostics log
     * line (threat-model 3.18), where such text could forge lines; so is a valid one that cannot be a connection target.
     */
    @Test fun negative_altSvcHostThatIsNoUriHostIsSkipped() {
        for (bad in listOf(
            "a b.example",
            "evil\nkuicksilver: GET",
            "x\u0007y",
            "::1",
            "[::1",
            "[zz::1]",
            "[]",
            "a%2",
            "a%zz",
            "a/b",
            "a@b",
        )) {
            val header = "h3=\"$bad:443\""
            assertEquals(emptyList(), AltSvcParser.parse(header, now), header)
        }
        val ok = listOf("alt.example.com", "[2001:db8::1]", "192.0.2.1", "a-b.example")
        for (good in ok) {
            assertEquals(1, AltSvcParser.parse("h3=\"$good:443\"", now)!!.size, good)
        }
        // valid RFC 3986 hosts that no DNS name or address has: no connection target, skipped too (and so never logged)
        for (unusable in listOf("a_b", "a~b", "x%41y", "x),fallback=Other", "sub!delims\$&'()*+;=")) {
            assertTrue(AltSvcParser.isUriHost(unusable), unusable)
            assertEquals(emptyList(), AltSvcParser.parse("h3=\"$unusable:443\"", now), unusable)
        }
        assertEquals("2001:db8::1", AltSvcParser.parse("h3=\"[2001:db8::1]:443\"", now)!!.single().host)
        assertEquals(null, AltSvcParser.parse("h3=\":443\"", now)!!.single().host)
    }

    /**
     * Entries a store hands back are checked as the header was (threat-model 3.14, 3.18): a store file written by an older
     * version or by another program, or an application's own store, cannot aim the client at a local address, an
     * unprivileged port of a privileged origin, a host the parser refuses or a port out of range.
     */
    @Test fun negative_storedAlternativeFailingTheParserRulesIsNotUsed() {
        val o = cache.originOf(origin)
        val exp = now + 60_000
        for (bad in listOf(
            AltSvcEntry("h3", null, 8443, exp, false),
            AltSvcEntry("h3", "127.0.0.1", 443, exp, false),
            AltSvcEntry("h3", "a b", 443, exp, false),
            AltSvcEntry("h3", "x),fallback=Other", 443, exp, false),
            AltSvcEntry("h3", "", 443, exp, false),
            AltSvcEntry("h3", null, 0, exp, false),
            AltSvcEntry("h3", null, 70_000, exp, false),
            AltSvcEntry("h2", null, 443, exp, false),
        )) {
            store.put(o, listOf(bad))
            assertNull(cache.h3For(origin), "$bad")
            store.put(o, listOf(bad, AltSvcEntry("h3", "alt.example.com", 443, exp, false)))
            assertEquals("alt.example.com", cache.h3For(origin)?.host, "$bad")
        }
    }

    /** `clear()` forgets every origin, persistent alternatives included (RFC 7838 section 9.4). */
    @Test fun negative_inMemoryStoreClearForgetsEverything() {
        respond(200, "h3=\":443\"; persist=1")
        respond(200, "h3=\":443\"", url = Url("https://other.example/"))
        store.clear()
        assertNull(cache.h3For(origin))
        assertNull(cache.h3For(Url("https://other.example/")))
    }

    /**
     * RFC 7838 section 4: an ALTSVC frame on stream 0 is for the origin in its Origin field (RFC 6454 section 6.2
     * serialization), and "An association with an origin that the client does not consider authoritative for the current
     * connection MUST be ignored": only the connection's own origin matches.
     */
    @Test fun negative_altSvcFrameOriginMustBeTheConnectionsOrigin() {
        assertTrue(isAltSvcFrameOrigin("https://example.com", origin))
        assertTrue(isAltSvcFrameOrigin("HTTPS://Example.COM", origin))
        assertTrue(isAltSvcFrameOrigin("https://example.com:443", origin))
        assertTrue(isAltSvcFrameOrigin("https://example.com:8443", Url("https://example.com:8443/")))
        for (other in listOf(
            "https://other.example",
            "http://example.com",
            "https://example.com:8443",
            "https://example.com/",
            "example.com",
            "",
        )) {
            assertFalse(isAltSvcFrameOrigin(other, origin), other)
        }
        assertFalse(isAltSvcFrameOrigin("https://example.com", Url("https://example.com:8443/")))
        assertTrue(isAltSvcFrameOrigin("https://[2001:db8::1]", Url("https://[2001:db8::1]/")))
        // compared as canonical keys: another spelling of the IPv6 address, an explicit default port
        assertTrue(isAltSvcFrameOrigin("https://[2001:DB8:0::1]:443", Url("https://[2001:db8::1]/")))
        for (bad in listOf("https://[2001:db8::1]:", "https://example.com:x", "https://user@example.com", "ftp://example.com")) {
            assertFalse(isAltSvcFrameOrigin(bad, origin), bad)
        }
    }

    /** An IPv6 zone is an interface name: kept as given, its case included, while the address is lowercased. */
    @Test fun anIpv6ZoneKeepsItsCase() {
        assertEquals("https://[fe80::1%Eth0]:443", canonicalOrigin("https", "[FE80:0::1%Eth0]", 443))
    }

    /**
     * A store written before `clear()` existed (it keeps the default, which throws) still works: a full clear removes the
     * origins seen during this run one by one and reports that it could do no more; the store's other entries remain.
     */
    @Test fun negative_storeWithoutClearFallsBackToTheOriginsSeen() {
        val inner = InMemoryAltSvcStore()
        val legacy =
            object : AltSvcStore {
                override fun get(origin: String) = inner.get(origin)

                override fun put(
                    origin: String,
                    entries: List<AltSvcEntry>,
                ) = inner.put(origin, entries)

                override fun remove(origin: String) = inner.remove(origin)

                override fun clearNonPersistent() = inner.clearNonPersistent()
            }
        val c = AltSvcCache(legacy) { now }
        inner.put("https://earlier.example:443", listOf(AltSvcEntry("h3", null, 443, now + 60_000, true)))
        c.onResponse(origin, 200, listOf("h3=\":443\"; persist=1"), true)
        assertFalse(c.clear(null), "not complete")
        assertNull(c.h3For(origin))
        assertEquals(1, inner.get("https://earlier.example:443").size, "an origin not seen this run remains")
        assertTrue(c.clear(c.originOf(origin)))
    }
}
