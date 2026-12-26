// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.Url
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.aSocket
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.KuicksilverLogger
import io.kuicksilver.quic.LogLevel
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** The built-in proxy resolvers' parsing (environment, Windows strings, CFNetwork answers) and the engine's use of them. */
@OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
class ProxyResolverTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun env(vararg kv: Pair<String, String>) = environmentResolver(mapOf(*kv))

    private fun ProxyResolver.at(url: String): ResolvedProxy? = runBlocking { proxyFor(Url(url)) }

    @Test fun noProxyMatchesOnDomainBoundary() {
        val no = NoProxy.parse("example.com, .other.test")
        assertTrue(no.matches("example.com", 443))
        assertTrue(no.matches("a.example.com", 443))
        assertFalse(no.matches("badexample.com", 443))
        assertTrue(no.matches("x.other.test", 443))
        assertTrue(no.matches("other.test", 443))
        assertTrue(no.matches("A.EXAMPLE.COM.", 443), "case and a trailing dot")
        val r = env("https_proxy" to "http://p.test:3128", "no_proxy" to "example.com")
        assertNull(r.at("https://a.example.com/"))
        assertEquals(ResolvedProxy.http("p.test", 3128), r.at("https://badexample.com/"))
    }

    @Test fun noProxyStarAndCidr() {
        assertTrue(NoProxy.parse("*").matches("anything.test", 443))
        val no = NoProxy.parse("10.0.0.0/8 192.168.1.7 [2001:db8::]/32")
        assertTrue(no.matches("10.1.2.3", 443))
        assertFalse(no.matches("11.1.2.3", 443))
        assertTrue(no.matches("192.168.1.7", 443))
        assertFalse(no.matches("192.168.1.8", 443))
        assertTrue(no.matches("[2001:db8::5]", 443))
        assertFalse(no.matches("2001:db9::5", 443))
        assertNull(env("http_proxy" to "p.test:1", "NO_PROXY" to "*").at("http://x.test/"))
    }

    /** An entry with a port exempts that port only (as Go); `[v6]:port` keeps the address whole. */
    @Test fun noProxyPortRestricted() {
        val no = NoProxy.parse("example.com:8080, 10.0.0.1:443, [2001:db8::1]:443, [2001:db8::2], 2001:db8::3")
        assertTrue(no.matches("a.example.com", 8080))
        assertFalse(no.matches("a.example.com", 443))
        assertTrue(no.matches("10.0.0.1", 443))
        assertFalse(no.matches("10.0.0.1", 80))
        assertTrue(no.matches("[2001:db8::1]", 443))
        assertFalse(no.matches("[2001:db8::1]", 80))
        assertTrue(no.matches("2001:db8::2", 80), "brackets without a port: every port")
        assertTrue(no.matches("2001:db8::3", 80), "a bare IPv6 address has no port")
        val r = env("https_proxy" to "http://p.test:1", "no_proxy" to "example.com:8443")
        assertNull(r.at("https://example.com:8443/"))
        assertEquals(ResolvedProxy.http("p.test", 1), r.at("https://example.com/"))
    }

    /** `HTTP_PROXY` can come from a request's `Proxy:` header in CGI ("httpoxy"): only the lower-case name counts. */
    @Test fun uppercaseHttpProxyIgnored() {
        assertNull(env("HTTP_PROXY" to "http://evil.test:80").at("http://x.test/"))
        assertEquals(ResolvedProxy.http("p.test", 8080), env("http_proxy" to "http://p.test:8080").at("http://x.test/"))
        assertEquals(ResolvedProxy.http("s.test", 3128), env("HTTPS_PROXY" to "s.test:3128").at("https://x.test/"))
    }

    @Test fun httpsProxyUsedForWss() {
        val r = env("https_proxy" to "http://s.test:1", "http_proxy" to "http://h.test:2", "ALL_PROXY" to "socks5h://a.test:3")
        assertEquals(ResolvedProxy.http("s.test", 1), r.at("wss://x.test/ws"))
        assertEquals(ResolvedProxy.http("h.test", 2), r.at("ws://x.test/ws"))
        assertEquals(ResolvedProxy.socks5("a.test", 3), env("ALL_PROXY" to "socks5h://a.test:3").at("https://x.test/"))
    }

    @Test fun socks5hKeepsRemoteDns() {
        assertTrue(env("all_proxy" to "socks5h://p.test:1080").at("https://x.test/")!!.remoteDns)
        val local = env("all_proxy" to "socks5://p.test").at("https://x.test/")!!
        assertFalse(local.remoteDns)
        assertEquals(1080, local.port, "curl's default proxy port")
    }

    @Test fun userinfoDecodedToCredentials() {
        val p = env("https_proxy" to "http://al%40ice:p%3As@p.test:3128/").at("https://x.test/")!!
        assertEquals(ProxyCredentials("al@ice", "p:s"), p.credentials)
        assertEquals("http://p.test:3128", p.toString(), "the credentials stay out of its text")
    }

    /**
     * User info with a broken percent-encoding fails with IllegalArgumentException whose message does not repeat the user
     * name or password. Before, Ktor's URLDecodeException escaped with the password in its message ("Wrong HEX escape ...
     * in <password>").
     */
    @Test fun negative_brokenPercentEncodingInUserInfoKeepsTheSecretOutOfTheMessage() {
        for (url in listOf("http://user:pa%zzss@p.test:3128", "http://us%4@p.test:3128", "socks5h://u:secret%@p.test")) {
            val e = assertFailsWith<IllegalArgumentException>(url) { env("all_proxy" to url).at("https://x.test/") }
            for (secret in listOf("pa%zzss", "zz", "secret", "us%4")) {
                assertFalse(e.message.orEmpty().contains(secret), "the message repeats the user info: ${e.message}")
            }
        }
    }

    /**
     * A `://` is a scheme's end only when the text before it is a URI scheme (RFC 3986 section 3.1) and no `/` comes
     * first: user info that holds `://` fails without being repeated (before, the "unsupported scheme" message quoted all
     * of it), and a `://` in the path leaves a URL without a scheme, read as HTTP with its credentials.
     */
    @Test fun negative_textBeforeColonSlashSlashThatIsNoSchemeIsNotRepeated() {
        for (url in listOf(
            "u:S3cRtQ://x@proxy:8080",
            "u:%@S3cRtQ@p://%",
            "S3cRtQ@p://h",
            "1S3cRtQ://h",
            "://S3cRtQ@h",
            // user info that lost its "@" is not a host: refused, not shown as one
            "u:S3cRtQ:/x@proxy:8080",
            "http://u:S3cRtQ[::1",
            "http://u:S3cRtQ[zz]:1",
            "%S3cRtQh",
            "http://S3cRtQ%/@h",
            "?S3cRtQ/x@h:1",
            "http://u:S3cRtQh:1:]2",
            "http://[::1]S3cRtQ",
        )) {
            val e = assertFails(url) { env("all_proxy" to url).at("https://x.test/") }
            assertFalse(e.message.orEmpty().contains("S3cRtQ"), "the message repeats the user info: ${e.message}")
        }
        assertEquals(
            ProxyResolved("proxy", 3128, ProxyCredentials("user", "S3cRtQ")),
            env("all_proxy" to "user:S3cRtQ@proxy:3128/a://b").at("https://x.test/")!!.let {
                ProxyResolved(it.host, it.port, it.credentials)
            },
        )
        // the authority ends at "?" and "#" too, and IP literals stay hosts
        assertEquals("p.test", env("all_proxy" to "http://u:S3cRtQ@p.test?x").at("https://x.test/")!!.host)
        assertEquals("::1", env("all_proxy" to "http://[::1]:3128").at("https://x.test/")!!.host)
        assertEquals("2001:db8::1", env("all_proxy" to "2001:db8::1").at("https://x.test/")!!.host)
        // an unsupported scheme is not named either: a user name without a password reads as one
        for (url in listOf("ftp://u:S3cRtQ@h", "S3cRtQ://x@proxy:8080", "uS3cRtQ://x@proxy")) {
            val e = assertFailsWith<UnsupportedOperationException>(url) { env("all_proxy" to url).at("https://x.test/") }
            assertTrue("socks5://" in e.message!!, e.message)
            assertFalse("S3cRtQ".lowercase() in e.message!!.lowercase() || "ftp" in e.message!!, e.message)
        }
    }

    private data class ProxyResolved(
        val host: String,
        val port: Int,
        val credentials: ProxyCredentials?,
    )

    /**
     * A `socks5://` URL whose user info has no password (or an empty one) cannot authenticate: RFC 1929 section 2 gives
     * PASSWD 1 to 255 octets. The lookup fails, so the request fails rather than going direct; an HTTP proxy URL keeps
     * its empty password (Basic).
     */
    @Test fun negative_socks5UrlWithAnEmptyPasswordFails() {
        for (url in listOf("socks5://u@p.test:1080", "socks5h://u:@p.test:1080")) {
            val e = assertFailsWith<IllegalArgumentException>(url) { env("all_proxy" to url).at("https://x.test/") }
            assertFalse(e.message!!.contains("p.test"), "the message stays free of the URL: ${e.message}")
        }
        assertEquals(ProxyCredentials("u", ""), env("https_proxy" to "http://u@p.test:3128").at("https://x.test/")!!.credentials)
    }

    @Test fun loopbackAlwaysDirect() {
        val r = env("https_proxy" to "http://p.test:1", "http_proxy" to "http://p.test:1")
        for (u in listOf(
            "https://localhost/",
            "https://a.localhost/",
            "https://127.0.0.1/",
            "https://127.9.9.9/",
            "https://[::1]/",
            "http://[::ffff:127.0.0.1]/",
        )) {
            assertNull(r.at(u), u)
        }
        assertEquals(ResolvedProxy.http("p.test", 1), r.at("https://128.0.0.1/"))
    }

    @Test fun ipLiterals() {
        assertContentEquals(byteArrayOf(10, 0, 0, 1), parseIpLiteral("10.0.0.1"))
        assertContentEquals(ByteArray(16).also { it[15] = 1 }, parseIpLiteral("[::1]"))
        assertContentEquals(
            byteArrayOf(0x20, 0x01, 0x0d, 0xb8.toByte(), 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4),
            parseIpLiteral("2001:db8::102:304"),
        )
        assertContentEquals(parseIpLiteral("::ffff:1.2.3.4"), parseIpLiteral("::ffff:102:304"))
        for (bad in listOf(
            "1.2.3",
            "256.0.0.1",
            "1::2::3",
            "12345::",
            "a.b.c.d",
            "1:2:3:4:5:6:7:8:9",
            "x.test",
        )) {
            assertNull(parseIpLiteral(bad), bad)
        }
    }

    /**
     * The proxy decision is made on the address the connect path reaches. That path takes an IPv4 octet with a leading
     * zero for no literal (ktor-network's parseIpv4Literal) and leaves the name to the platform resolver, which reads it
     * as octal (`0127` is 87, `010` is 8). Before, the proxy rules read such an octet as decimal: `0127.0.0.1` counted as
     * loopback and went direct, `010.0.0.1` matched a `NO_PROXY` of `10.0.0.0/8`. Now neither is a literal to them, so
     * they are names: proxied unless a name entry covers them.
     */
    @Test fun negative_aLeadingZeroOctetIsNoLiteralToTheProxyRules() {
        assertEquals(
            "0127.0.0.1",
            io.ktor.http
                .Url("http://0127.0.0.1/")
                .host,
            "the URL keeps the host's text",
        )
        val r = env("http_proxy" to "http://p.test:1", "no_proxy" to "10.0.0.0/8")
        assertEquals(ResolvedProxy.http("p.test", 1), r.at("http://0127.0.0.1/"))
        assertEquals(ResolvedProxy.http("p.test", 1), r.at("http://010.0.0.1/"))
        assertNull(r.at("http://10.0.0.1/"))
        assertNull(r.at("http://127.0.0.1/"))
        assertFalse(isLoopback("0127.0.0.1"))
        assertFalse(NoProxy.parse("10.0.0.0/8").matches("010.0.0.1", 80))
        // a numeric host every platform reads alike is the address the request's resolution answers for it
        assertTrue(isLoopback("127.1"))
        assertNull(r.at("http://127.1/"))
        assertTrue(NoProxy.parse("10.0.0.0/8").matches("167772161", 80))
        assertNull(r.at("http://167772161/"))
        assertEquals(
            ResolvedProxy.http("p.test", 1),
            parseWinInetProxy("p.test:1", null, io.ktor.http.Url("http://0127.0.0.1/")),
            "the Windows proxy settings take it for no loopback either",
        )
    }

    /**
     * One parser with the connect path's rules ([io.kuicksilver.ktor.client.h1.WebSocketConnecting]'s): digits are ASCII,
     * an IPv6 group takes no sign. Before, `+1` passed as a group and an octet of other Unicode digits as a number.
     */
    @Test fun negative_theProxyRulesTakeTheConnectPathsLiterals() {
        for (bad in listOf("0127.0.0.1", "010.0.0.1", "1.2.3.04", "::+1", "+1::", "\u0661\u0662\u0667.0.0.1", "::ffff:0127.0.0.1")) {
            assertNull(parseIpLiteral(bad), bad)
        }
        for (t in listOf("10.0.0.1", "0.0.0.0", "::1", "[::1]", "fe80::1%eth0", "::ffff:1.2.3.4", "2001:db8::102:304")) {
            assertContentEquals(
                io.kuicksilver.ktor.client.h1.WebSocketConnecting
                    .parseIpLiteral(t),
                parseIpLiteral(t),
                t,
            )
        }
    }

    /**
     * An IPv4-mapped IPv6 host is the IPv4 address to the `no_proxy` ranges and addresses, as to the loopback check and the
     * connect path: `[::ffff:10.0.0.1]` is in `10.0.0.0/8`, and `10.0.0.1` in `::ffff:10.0.0.0/104`. Before, an entry
     * matched only a host of its own family.
     */
    @Test fun negative_aMappedHostMeetsItsIpv4Entries() {
        assertTrue(NoProxy.parse("10.0.0.0/8").matches("[::ffff:10.0.0.1]", 80))
        assertTrue(NoProxy.parse("10.0.0.1").matches("::ffff:a00:1", 80))
        assertTrue(NoProxy.parse("[::ffff:10.0.0.0]/104").matches("10.0.0.1", 80))
        assertFalse(NoProxy.parse("10.0.0.0/8").matches("[::ffff:11.0.0.1]", 80))
        assertFalse(NoProxy.parse("10.0.0.0/8").matches("[2001:db8::a00:1]", 80))
    }

    /**
     * WinINet's `<local>` covers dot-less host names only: `167772161`, which the engine reads as the address 10.0.0.1, is
     * no name and goes to the proxy. Before, it counted as a local name and went direct.
     */
    @Test fun negative_aDotlessNumericHostIsNotLocalToWinInet() {
        assertTrue(winInetBypasses("<local>", "intranet"))
        assertFalse(winInetBypasses("<local>", "167772161"))
        assertEquals(ResolvedProxy.http("p.test", 1), parseWinInetProxy("p.test:1", "<local>", io.ktor.http.Url("http://167772161/")))
    }

    /** A Windows bypass entry covers a host however the URL spells it, as the `no_proxy` entry beside it does. */
    @Test fun negative_aBypassEntryCoversEverySpellingOfItsHost() {
        for ((bypass, noProxy, url) in listOf(
            Triple("*.corp.test", ".corp.test", "https://git.corp.test./"),
            Triple("git.corp.test.", "git.corp.test.", "https://GIT.corp.test/"),
            Triple("<local>", "intranet", "https://intranet./"),
            Triple("10.0.0.1", "10.0.0.1", "http://10.0.0.1./"),
            Triple("10.*", "10.0.0.0/8", "http://167772161/"),
            Triple("10.0.0.1", "10.0.0.1", "http://10.1/"),
            Triple("10.*", "10.0.0.0/8", "http://[::ffff:10.0.0.1]/"),
            Triple("::ffff:10.0.0.1", "::ffff:10.0.0.1", "http://10.0.0.1/"),
            Triple("2001:db8::1", "2001:db8::1", "http://[2001:DB8:0::1]/"),
            Triple("2001:DB8:0:0::1", "2001:DB8:0:0::1", "http://[2001:db8::1]/"),
            Triple("[2001:db8::1]", "[2001:db8::1]", "http://[2001:db8::1]/"),
            Triple("http://[2001:db8::1]", "[2001:db8::1]", "http://[2001:db8::1]/"),
            Triple("2001:db8:*", "2001:db8::/32", "http://[2001:0DB8::1]/"),
            Triple("[2001:db8:*]", "2001:db8::/32", "http://[2001:0DB8::1]/"),
            Triple("fe80::1", "fe80::1", "http://[fe80::1%25en0]/"),
        )) {
            val u = Url(url)
            assertTrue(NoProxy.parse(noProxy).matches(u.host, u.port), "no_proxy $noProxy, $url")
            assertNull(parseWinInetProxy("p.test:1", bypass, u), "$bypass, $url")
        }
        for ((bypass, url) in listOf(
            "10.*" to "http://[::ffff:11.0.0.1]/",
            "10.*" to "http://[2001:db8::10.0.0.1]/",
            "2001:db8::1" to "http://[2001:db8::10]/",
            "*.corp.test" to "http://corp.test./",
            "<local>" to "http://[2001:db8::1]/",
            "<local>" to "http://[::ffff:10.0.0.1]/",
            "<local>" to "http://10.1/",
            "" to "http://intranet/",
            "[]" to "http://intranet/",
        )) {
            assertEquals(ResolvedProxy.http("p.test", 1), parseWinInetProxy("p.test:1", bypass, Url(url)), "$bypass, $url")
        }
    }

    /**
     * The proxy rules take a name for loopback exactly when the resolution answers it with loopback (ktor-network's
     * isLocalhostName, RFC 6761 section 6.3): a name with an empty label (`.localhost`, `..localhost`, `a..localhost`) is
     * no localhost name, nor is one whose letters only a Unicode case mapping makes `localhost`.
     */
    @Test fun negative_theLoopbackRuleTakesTheResolutionsLocalhostNames() {
        @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
        for (name in listOf(
            "localhost",
            "LOCALHOST.",
            "a.localhost",
            "a.b.localhost.",
            ".localhost",
            "..localhost",
            "a..localhost",
            "xlocalhost",
            "localhost.test",
            "localho\u017ft",
            "a.localho\u017ft",
        )) {
            assertEquals(
                io.kuicksilver.ktor.network
                    .isLocalhostName(name),
                isLoopback(name),
                name,
            )
        }
    }

    /** Whether a URL host is an IP address (no HTTPS records): the client's one parser, plus the numeric forms; ASCII only. */
    @Test fun negative_isIpLiteralTakesTheOneParser() {
        for (t in listOf("10.0.0.1", "[::1]", "::1", "127.1", "2130706433", "0x7f.1")) assertTrue(isIpLiteral(t), t)
        for (t in listOf("x.test", "\u0661\u0662\u0667.0.0.1", "1.2.3.x", "a:b")) assertFalse(isIpLiteral(t), t)
    }

    /** A network change forgets the proxy answers kept and a WPAD detection that found nothing. */
    @Test fun aNetworkChangeForgetsTheProxyAnswersAndTheWpadFailure() =
        runBlocking {
            var calls = 0
            val resolver =
                ProxyResolver {
                    calls++
                    null
                }
            val routing = ProxyRouting(KuicksilverEngineConfig().apply { proxies { this.resolver = resolver } }, NoLog)
            repeat(2) { routing.lookup(Url("https://x.test/")) }
            assertEquals(1, calls)
            routing.onNetworkChanged()
            routing.lookup(Url("https://x.test/"))
            assertEquals(2, calls, "asked again on the new network")
            val wpad = WpadFailures(ExpiryClock { 0 })
            wpad.failed(wpad.network())
            assertTrue(wpad.recentlyFailed())
            wpad.onNetworkChanged()
            assertFalse(wpad.recentlyFailed())
        }

    /**
     * A lookup started on the old network and answering after a change is neither joined by the new network's requests nor
     * kept for them: they ask the resolver again and keep its new answer.
     */
    @Test fun negative_aLookupFromTheOldNetworkIsNotJoinedNorKeptAfterAChange() =
        runBlocking {
            val entered = kotlinx.coroutines.CompletableDeferred<Unit>()
            val gate = kotlinx.coroutines.CompletableDeferred<Unit>()
            val calls = kotlin.concurrent.atomics.AtomicInt(0)
            val resolver =
                ProxyResolver {
                    if (calls.addAndFetch(1) == 1) {
                        entered.complete(Unit)
                        gate.await()
                        ResolvedProxy.http("old.test", 1)
                    } else {
                        ResolvedProxy.http("new.test", 1)
                    }
                }
            val routing = ProxyRouting(KuicksilverEngineConfig().apply { proxies { this.resolver = resolver } }, NoLog)
            val url = Url("https://x.test/")
            val old = async { routing.lookup(url) }
            entered.await()
            routing.onNetworkChanged()
            assertEquals(ResolvedProxy.http("new.test", 1), routing.lookup(url), "not joined: asked again")
            assertEquals(2, calls.load())
            gate.complete(Unit)
            assertEquals(ResolvedProxy.http("old.test", 1), old.await(), "the old request keeps its own answer")
            assertEquals(ResolvedProxy.http("new.test", 1), routing.lookup(url), "the old answer is not kept")
            assertEquals(2, calls.load())
        }

    /** A WPAD detection that ran across a network change marks nothing: the new network is detected again. */
    @Test fun negative_aWpadDetectionFromTheOldNetworkMarksNoFailure() {
        val wpad = WpadFailures(ExpiryClock { 0 })
        val detectOnly = IeProxySettings(autoDetect = true, autoConfigUrl = null, proxy = null, bypass = null)
        runWinPac(detectOnly, wpad) { _, _, _ ->
            wpad.onNetworkChanged() // the change comes while detection runs
            WinPacCall.NoWpad
        }
        assertFalse(wpad.recentlyFailed(), "the old network's result")
        runWinPac(detectOnly, wpad) { _, _, _ -> WinPacCall.NoWpad }
        assertTrue(wpad.recentlyFailed())
    }

    @Test fun wininetProxyStringParsed() {
        val list = "http=a:1;https=b:2;socks=c:3"
        assertEquals(ResolvedProxy.http("b", 2), parseWinInetProxy(list, null, Url("https://x.test/")))
        assertEquals(ResolvedProxy.http("a", 1), parseWinInetProxy(list, null, Url("http://x.test/")))
        assertEquals(ResolvedProxy.socks5("c", 3), parseWinInetProxy("socks=c:3", null, Url("https://x.test/")))
        assertEquals(ResolvedProxy.http("p", 8080), parseWinInetProxy("p:8080", null, Url("https://x.test/")))
        assertNull(parseWinInetProxy("p:8080", "<local>", Url("https://intranet/")))
        assertEquals(ResolvedProxy.http("p", 8080), parseWinInetProxy("p:8080", "<local>", Url("https://a.b/")))
        assertNull(parseWinInetProxy("p:8080", "*.corp.test;10.*", Url("https://x.corp.test/")))
        assertNull(parseWinInetProxy("p:8080", "*.corp.test;10.*", Url("https://10.1.2.3/")))
        assertNull(parseWinInetProxy(null, null, Url("https://x.test/")))
    }

    /** A proxy URI's scheme is case-insensitive (RFC 3986 section 3.1): `Http://p:8080` is the proxy p, port 8080, not host `Http`. */
    @Test fun wininetProxySchemeAnyCase() {
        for (v in listOf("http://p:8080", "HTTP://p:8080", "Http://p:8080", "hTtP://p:8080/")) {
            assertEquals(ResolvedProxy.http("p", 8080), parseWinInetProxy(v, null, Url("https://x.test/")), v)
            assertEquals(ResolvedProxy.http("p", 8080), parseWinInetProxy("https=$v", null, Url("https://x.test/")), v)
        }
        assertEquals(ResolvedProxy.https("p", 8443), parseWinInetProxy("HtTpS://p:8443", null, Url("https://x.test/")))
        assertNull(parseWinInetProxy("p:8080", "HTTP://*.corp.test", Url("https://x.corp.test/")))
    }

    /**
     * An `https://` proxy URI is TLS to the proxy, port 443 unless given (as curl, despite its manual's 1080, Chrome and Go): in the
     * environment, with its credentials, and in Windows' settings, where `https=` alone only names the proxy of `https`
     * URLs (a plain one). Before 0.3.0 such a proxy failed the request.
     */
    @Test fun httpsProxyUriIsTlsToTheProxy() {
        val credentials = ProxyCredentials("u", "p w")
        assertEquals(ResolvedProxy.https("p", 443), parseWinInetProxy("https=https://p", null, Url("https://x.test/")))
        assertEquals(ResolvedProxy.https("p", 8443), parseWinInetProxy("https://p:8443", null, Url("http://x.test/")))
        assertEquals(ResolvedProxy.http("p", 443), parseWinInetProxy("https=p:443", null, Url("https://x.test/")))
        val r = env("https_proxy" to "https://u:p%20w@p.test", "http_proxy" to "HTTPS://q.test:8443/")
        val secure = r.at("https://x.test/")!!
        assertEquals(ResolvedProxy.https("p.test", 443, credentials), secure)
        assertTrue(secure.tls)
        assertEquals("https://p.test:443", secure.toString(), "the credentials stay out of its text")
        assertEquals(ResolvedProxy.https("q.test", 8443), r.at("http://x.test/"))
        assertEquals(ResolvedProxy.http("p.test", 1080), env("all_proxy" to "http://p.test").at("https://x.test/"), "http:// keeps 1080")
    }

    /** The pool key carries an opaque id per credentials instance, nothing derived from the password. */
    @Test fun routeKeyHoldsNoPasswordHash() {
        val a = ResolvedProxy.http("p.test", 1, ProxyCredentials("u", "secret-1"))
        val b = ResolvedProxy.http("p.test", 1, ProxyCredentials("u", "secret-2"))
        assertEquals(a.hashCode(), b.hashCode(), "the hash does not depend on the password")
        assertTrue(a != b)
        assertFalse("secret".hashCode().toString() in a.routeKey || "secret-1".hashCode().toString() in a.routeKey)
        val same = ProxyCredentials("u", "secret-1")
        assertEquals(ResolvedProxy.http("p.test", 1, same).routeKey, ResolvedProxy.http("p.test", 1, same).routeKey)
        assertTrue(
            a.routeKey != ResolvedProxy.http("p.test", 1, ProxyCredentials("u", "secret-1")).routeKey,
            "another instance, another route",
        )
        val r = env("https_proxy" to "http://u:pw@p.test:3128")
        assertEquals(r.at("https://x.test/")!!.routeKey, r.at("https://y.test/")!!.routeKey, "the same variable, the same route")
        val two = env("https_proxy" to "http://u:a@s.test:1", "http_proxy" to "http://u:b@h.test:2")
        val secure = two.at("https://x.test/")!!.routeKey
        val plain = two.at("http://x.test/")!!.routeKey
        assertEquals(secure, two.at("https://y.test/")!!.routeKey, "alternating variables keep their routes")
        assertEquals(plain, two.at("http://y.test/")!!.routeKey)
    }

    /** A resolver that does not answer fails the request at the connect timeout instead of holding it. */
    @Test fun negative_hungResolverFailsAtConnectTimeout() =
        clientTest {
            val release = kotlinx.coroutines.CompletableDeferred<Unit>()
            try {
                testClient(engine = {
                    connectTimeout = kotlin.time.Duration.parse("300ms")
                    proxies {
                        resolver =
                            ProxyResolver {
                                kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) { release.await() }
                                null
                            }
                    }
                }).use { c ->
                    val e = assertFailsWith<ProxyException> { c.get("https://hung.test/") }
                    assertTrue("connect timeout" in e.message!!, e.message)
                    assertFailsWith<ProxyException> { c.get("https://hung.test/") } // joins the same lookup, fails again
                }
            } finally {
                release.complete(Unit)
            }
        }

    /**
     * A cancellation the resolver throws while the request goes on (its own `withTimeout`, or work of a scope that ended)
     * is a failed lookup: the request fails with [ProxyException], as for a `Dns` that does so. A cancellation would end
     * the caller's coroutine without a word.
     */
    @Test fun negative_aCancellationTheResolverThrowsFailsTheCall() =
        clientTest {
            val resolvers =
                listOf(
                    ProxyResolver { throw kotlinx.coroutines.CancellationException("its own") },
                    ProxyResolver { withTimeout(1) { kotlinx.coroutines.awaitCancellation() } },
                    ProxyResolver {
                        kotlinx.coroutines.currentCoroutineContext()[kotlinx.coroutines.Job]!!.cancel()
                        yield()
                        null
                    },
                )
            for ((i, r) in resolvers.withIndex()) {
                testClient(engine = { proxies { resolver = r } }).use { c ->
                    val e = assertFailsWith<ProxyException>("resolver $i") { c.get("https://x.test/") }
                    assertTrue("cancelled by the resolver itself" in e.message!!, "resolver $i: ${e.message}")
                    // and a coroutine that made the request sees a failure, not its own cancellation
                    val failure = CompletableDeferred<Throwable?>()
                    val job =
                        kotlinx.coroutines.CoroutineScope(Dispatchers.Default).launch(
                            kotlinx.coroutines.CoroutineExceptionHandler { _, t -> failure.complete(t) },
                        ) { c.get("https://x.test/") }
                    job.invokeOnCompletion { failure.complete(null) }
                    assertTrue(failure.await() is ProxyException, "resolver $i: the launched request failed without a word")
                }
            }
        }

    /** The request's own cancellation while the resolver runs stays one. */
    @Test fun negative_aCallCancelledDuringTheProxyLookupStaysCancelled() =
        clientTest {
            val entered = CompletableDeferred<Unit>()
            val release = CompletableDeferred<Unit>()
            try {
                testClient(engine = {
                    proxies {
                        resolver =
                            ProxyResolver {
                                entered.complete(Unit)
                                release.await()
                                null
                            }
                    }
                }).use { c ->
                    val call = kotlinx.coroutines.CoroutineScope(Dispatchers.Default).async { c.get("https://x.test/") }
                    entered.await()
                    call.cancel()
                    assertFailsWith<kotlinx.coroutines.CancellationException> { call.await() }
                }
            } finally {
                release.complete(Unit)
            }
        }

    @Test fun cfAnswerPicked() {
        var warnings = 0
        val pac = listOf(CfProxy(CfProxy.Type.AutoConfiguration, null, null), CfProxy(CfProxy.Type.Http, "p", 1))
        assertNull(pickCfProxy(pac) { warnings++ }, "a PAC entry first: direct")
        assertEquals(1, warnings)
        assertEquals(ResolvedProxy.http("p", 3128), pickCfProxy(listOf(CfProxy(CfProxy.Type.Https, "p", 3128))) {})
        assertEquals(ResolvedProxy.socks5("s", 1080), pickCfProxy(listOf(CfProxy(CfProxy.Type.Socks, "s", null))) {})
        assertNull(pickCfProxy(listOf(CfProxy(CfProxy.Type.None, null, null), CfProxy(CfProxy.Type.Http, "p", 1))) {})
    }

    /**
     * RFC 6455 section 4.1 step 3: "If the client is configured to use a proxy ... the client SHOULD connect to that
     * proxy". A PAC entry is run and its answer picked like the fixed entries; a script that fails is skipped with a
     * warning, so the next entry counts (before, every PAC entry meant a direct connection).
     */
    @Test fun pacEntryIsRunAndItsAnswerPicked() {
        val pac = CfProxy(CfProxy.Type.AutoConfiguration, null, null, pacUrl = "http://wpad/wpad.dat")
        val ran = ArrayList<String?>()
        val warnings = ArrayList<String>()
        val viaPac =
            pickCfProxyWithPac(listOf(pac), {
                ran += it.pacUrl
                PacOutcome.Answer(listOf(CfProxy(CfProxy.Type.Http, "pac.test", 3128)))
            }) { warnings += it }
        assertEquals(ResolvedProxy.http("pac.test", 3128), viaPac)
        assertEquals(listOf<String?>("http://wpad/wpad.dat"), ran)
        assertEquals(emptyList(), warnings)
        // "DIRECT"
        assertNull(
            pickCfProxyWithPac(
                listOf(pac, CfProxy(CfProxy.Type.Http, "p", 1)),
                { PacOutcome.Answer(listOf(CfProxy(CfProxy.Type.None, null, null))) },
            ) {},
        )
        // SOCKS from the script
        assertEquals(
            ResolvedProxy.socks5("s.test", 1080),
            pickCfProxyWithPac(listOf(pac), { PacOutcome.Answer(listOf(CfProxy(CfProxy.Type.Socks, "s.test", 1080))) }) {},
        )
    }

    @Test fun negative_failedPacFallsToTheNextEntryWithAWarning() {
        val pac = CfProxy(CfProxy.Type.AutoConfiguration, null, null, pacScript = "x")
        val warnings = ArrayList<String>()
        assertEquals(
            ResolvedProxy.http("next", 8080),
            pickCfProxyWithPac(listOf(pac, CfProxy(CfProxy.Type.Http, "next", 8080)), { PacOutcome.Failed }) { warnings += it },
        )
        assertEquals(listOf(PAC_FAILED), warnings)
        assertNull(pickCfProxyWithPac(listOf(pac), { PacOutcome.Failed }) {}, "nothing after the failed script: direct")
        val noted = ArrayList<String>()
        assertNull(pickCfProxyWithPac(listOf(pac), { PacOutcome.NoWpad }) { noted += it })
        assertEquals(listOf(WPAD_NOT_FOUND), noted)
    }

    /**
     * A PAC answer's `HTTPS host:port` (Chromium's extension of the grammar) is TLS to the proxy, port 443 unless given,
     * and wins in its place in the list; before 0.3.0 it was a proxy the engine could not use.
     */
    @Test fun pacHttpsEntryIsTlsToTheProxy() {
        val pac = CfProxy(CfProxy.Type.AutoConfiguration, null, null, pacScript = "x")
        val answer = PacOutcome.Answer(listOf(CfProxy(CfProxy.Type.TlsHttp, "tls.test", 8443), CfProxy(CfProxy.Type.Http, "p", 1)))
        val warnings = ArrayList<String>()
        assertEquals(ResolvedProxy.https("tls.test", 8443), pickCfProxyWithPac(listOf(pac), { answer }) { warnings += it })
        assertEquals(emptyList(), warnings)
        assertEquals(ResolvedProxy.https("tls.test", 443), pickCfProxy(listOf(CfProxy(CfProxy.Type.TlsHttp, "tls.test", null))) {})
    }

    /**
     * A script that answers only with proxies the engine cannot use (SOCKS4) asked for a proxy: the
     * next setting is used with a warning, and with none the lookup fails, never a direct connection. Before, such an
     * answer meant a direct connection.
     */
    @Test fun negative_unsupportedOnlyPacAnswerFailsClosed() {
        val pac = CfProxy(CfProxy.Type.AutoConfiguration, null, null, pacScript = "x")
        val only = PacOutcome.Answer(listOf(CfProxy(CfProxy.Type.Unsupported, "tls.test", 443)))
        val warnings = ArrayList<String>()
        assertEquals(
            ResolvedProxy.http("next", 8080),
            pickCfProxyWithPac(listOf(pac, CfProxy(CfProxy.Type.Http, "next", 8080)), { only }) { warnings += it },
        )
        assertEquals(listOf(PAC_UNSUPPORTED), warnings)
        assertFailsWith<ProxyException> { pickCfProxyWithPac(listOf(pac), { only }) {} }
        // a DIRECT the script itself gives as a fallback stays its choice
        assertNull(
            pickCfProxyWithPac(
                listOf(pac),
                { PacOutcome.Answer(listOf(CfProxy(CfProxy.Type.Unsupported, "tls.test", 443), CfProxy(CfProxy.Type.None, null, null))) },
            ) {},
        )
    }

    /** Windows: WPAD and the PAC URL first (WinHTTP's order), the fixed proxy when neither is set or the script failed. */
    @Test fun windowsRunsPacBeforeTheFixedProxy() {
        val url = Url("https://x.test/")
        val both = IeProxySettings(autoDetect = true, autoConfigUrl = "http://cfg/proxy.pac", proxy = "fixed:1", bypass = null)
        val warnings = ArrayList<String>()
        assertEquals(
            ResolvedProxy.http("pac", 3128),
            windowsProxyFor(both, url, { WinPacAnswer.Proxies("pac:3128;other:1", null) }) { warnings += it },
        )
        assertNull(windowsProxyFor(both, url, { WinPacAnswer.Direct }) { warnings += it })
        assertEquals(emptyList(), warnings)
        assertEquals(ResolvedProxy.http("fixed", 1), windowsProxyFor(both, url, { WinPacAnswer.Failed }) { warnings += it })
        assertEquals(listOf(PAC_FAILED), warnings)
        // no WPAD script found is not a script that failed: its own warning
        assertEquals(ResolvedProxy.http("fixed", 1), windowsProxyFor(both, url, { WinPacAnswer.NoWpad }) { warnings += it })
        assertEquals(listOf(PAC_FAILED, WPAD_NOT_FOUND), warnings)
        var ran = false
        val fixedOnly = IeProxySettings(autoDetect = false, autoConfigUrl = null, proxy = "fixed:1", bypass = null)
        assertEquals(
            ResolvedProxy.http("fixed", 1),
            windowsProxyFor(fixedOnly, url, {
                ran = true
                WinPacAnswer.Direct
            }) {},
        )
        assertFalse(ran)
    }

    /**
     * Windows: detection, then the script URL, each call first without the user's credentials and again with them only
     * when the script's server asked (ERROR_WINHTTP_LOGIN_FAILURE). Before, every call sent them to any script server.
     */
    @Test fun windowsPacSendsCredentialsOnlyWhenAsked() {
        val both = IeProxySettings(autoDetect = true, autoConfigUrl = "http://cfg/proxy.pac", proxy = null, bypass = null)
        val calls = ArrayList<String>()
        val answer =
            runWinPac(both, WpadFailures(ExpiryClock { 0 })) { detect, configUrl, autoLogon ->
                calls += "${if (detect) "wpad" else configUrl} logon=$autoLogon"
                when {
                    detect -> WinPacCall.NoWpad
                    !autoLogon -> WinPacCall.LoginFailure
                    else -> WinPacCall.Answer(WinPacAnswer.Direct)
                }
            }
        assertEquals(WinPacAnswer.Direct, answer)
        assertEquals(listOf("wpad logon=false", "http://cfg/proxy.pac logon=false", "http://cfg/proxy.pac logon=true"), calls)
    }

    /**
     * Windows: a WPAD detection that found no script is remembered for [WPAD_RETRY_MILLIS], so the lookups in that time
     * do not run DHCP and DNS detection again; it is told apart from a script that failed. Before, every lookup the
     * engine's cache missed ran detection again.
     */
    @Test fun windowsRemembersThatWpadFoundNothing() {
        var now = 0L
        val wpad = WpadFailures(ExpiryClock { now })
        val detectOnly = IeProxySettings(autoDetect = true, autoConfigUrl = null, proxy = "fixed:1", bypass = null)
        var detections = 0
        val run = {
            runWinPac(detectOnly, wpad) { detect, _, _ ->
                if (detect) detections++
                WinPacCall.NoWpad
            }
        }
        assertEquals(WinPacAnswer.NoWpad, run())
        now += WPAD_RETRY_MILLIS - 1
        assertEquals(WinPacAnswer.NoWpad, run())
        assertEquals(1, detections)
        now += 1
        assertEquals(WinPacAnswer.NoWpad, run())
        assertEquals(2, detections)
        // a script detection found that could not be fetched or run is a failure, not "no WPAD", and is not remembered
        val failing = runWinPac(detectOnly, WpadFailures(ExpiryClock { 0 })) { _, _, _ -> WinPacCall.Failed }
        assertEquals(WinPacAnswer.Failed, failing)
        // with a script URL as well, the URL runs after a detection that found nothing
        val both = IeProxySettings(autoDetect = true, autoConfigUrl = "http://cfg/proxy.pac", proxy = null, bypass = null)
        assertEquals(
            WinPacAnswer.Direct,
            runWinPac(both, wpad) { detect, _, _ -> if (detect) WinPacCall.NoWpad else WinPacCall.Answer(WinPacAnswer.Direct) },
        )
    }

    /**
     * Windows: a lookup waits for WinHTTP's PAC call at most its bound, also when detection or the script's run hang
     * (WinHTTP's own timeouts bound only the download), and while that call still runs no other starts, also when many
     * lookups race: the counts are taken before a call starts. Before, two lookups could both pass the check and each
     * leave a hanging call behind.
     */
    @Test fun negative_windowsPacCallThatHangsIsBounded() =
        runBlocking {
            val bounded = BoundedPac(timeoutMillis = 200)
            val release = CompletableDeferred<Unit>()
            val started = AtomicInt(0)
            val hanging = {
                started.incrementAndFetch()
                runBlocking { release.await() }
                WinPacAnswer.Direct
            }
            withTimeout(10.seconds) {
                val answers = (1..16).map { async(Dispatchers.Default) { bounded.run(hanging) } }.awaitAll()
                assertTrue(answers.all { it == WinPacAnswer.Failed }, "$answers")
                assertTrue(started.load() in 1..BoundedPac.MAX_IN_FLIGHT, "${started.load()} calls started")
                val before = started.load()
                assertEquals(WinPacAnswer.Failed, bounded.run(hanging), "no call while one that overran still runs")
                assertEquals(before, started.load())
                release.complete(Unit)
                // the late calls end on their own, their answers dropped; then calls run again
                bounded.unfinished.first { it == 0 }
                assertEquals(WinPacAnswer.Direct, bounded.run { WinPacAnswer.Direct })
            }
        }

    /**
     * Windows: a lookup that finds every call slot taken by calls still inside their bound waits for one: a healthy
     * script answers every lookup of a burst, however many hosts it has.
     */
    @Test fun windowsPacLookupsOverTheLimitWaitForASlot() =
        runBlocking<Unit> {
            withTimeout(30.seconds) {
                val bounded = BoundedPac(timeoutMillis = 20_000)
                val gate = CompletableDeferred<Unit>()
                val running = AtomicInt(0)
                val most = AtomicInt(0)
                val script = {
                    val n = running.incrementAndFetch()
                    while (true) {
                        val m = most.load()
                        if (n <= m || most.compareAndSet(m, n)) break
                    }
                    runBlocking { gate.await() }
                    running.addAndFetch(-1)
                    WinPacAnswer.Direct
                }
                val held = (1..BoundedPac.MAX_IN_FLIGHT).map { async(Dispatchers.Default) { bounded.run(script) } }
                bounded.unfinished.first { it == BoundedPac.MAX_IN_FLIGHT }
                // unconfined: each has asked for a slot when launch returns
                val waiting = (1..12).map { async(Dispatchers.Unconfined) { bounded.run(script) } }
                assertTrue(waiting.none { it.isCompleted }, "a lookup did not wait: ${waiting.map { it.isCompleted }}")
                gate.complete(Unit)
                assertTrue((held + waiting).awaitAll().all { it == WinPacAnswer.Direct })
                assertTrue(most.load() <= BoundedPac.MAX_IN_FLIGHT, "${most.load()} calls at once")
                bounded.unfinished.first { it == 0 }
            }
        }

    /**
     * Windows: a wait for a slot counts against the lookup's bound, and a call that so got only the rest of it is not one
     * that overran when its lookup gives up: other lookups still run theirs.
     */
    @Test fun negative_windowsPacCallAfterAWaitIsNoOverrunWhenItsLookupGivesUp() =
        runBlocking<Unit> {
            withTimeout(30.seconds) {
                val time = kotlin.time.TestTimeSource()
                val bounded = BoundedPac(timeoutMillis = 25_000, time)
                val gate = CompletableDeferred<Unit>()
                val late = CompletableDeferred<Unit>()

                fun held(until: CompletableDeferred<Unit>) =
                    {
                        runBlocking { until.await() }
                        WinPacAnswer.Direct
                    }
                val first = (1..BoundedPac.MAX_IN_FLIGHT).map { async(Dispatchers.Default) { bounded.run(held(gate)) } }
                bounded.unfinished.first { it == BoundedPac.MAX_IN_FLIGHT }
                val waiter = async(Dispatchers.Unconfined) { bounded.run(held(late)) }
                time += 24_900.milliseconds // the wait took nearly the whole bound
                gate.complete(Unit)
                assertTrue(first.awaitAll().all { it == WinPacAnswer.Direct })
                assertEquals(WinPacAnswer.Failed, waiter.await(), "what is left of the bound is all it gets")
                bounded.unfinished.first { it == 1 }
                assertEquals(WinPacAnswer.Direct, bounded.run { WinPacAnswer.Direct }, "its call has not overrun")
                late.complete(Unit)
                bounded.unfinished.first { it == 0 }
            }
        }

    /** Windows: a lookup that waits for a slot is told at once of a call that overran, and one cancelled takes no slot. */
    @Test fun negative_windowsPacWaitForASlotEndsWithAnOverrunAndACancellation() =
        runBlocking {
            withTimeout(30.seconds) {
                val bounded = BoundedPac(timeoutMillis = 20_000)
                val gate = CompletableDeferred<Unit>()
                val held =
                    (1..BoundedPac.MAX_IN_FLIGHT).map {
                        async(Dispatchers.Default) {
                            bounded.run {
                                runBlocking { gate.await() }
                                WinPacAnswer.Direct
                            }
                        }
                    }
                bounded.unfinished.first { it == BoundedPac.MAX_IN_FLIGHT }
                var ran = false
                val gone =
                    async(Dispatchers.Unconfined) {
                        bounded.run {
                            ran = true
                            WinPacAnswer.Direct
                        }
                    }
                gone.cancel()
                gone.join()
                // one lookup's call overruns: whoever waits for a slot is told at once, not at its own bound
                val waiter = async(Dispatchers.Unconfined) { bounded.run { WinPacAnswer.Direct } }
                held.first().cancel() // its call goes on past the lookup: counted as one that overran
                assertEquals(WinPacAnswer.Failed, waiter.await())
                gate.complete(Unit)
                held.drop(1).forEach { assertEquals(WinPacAnswer.Direct, it.await()) }
                bounded.unfinished.first { it == 0 }
                assertFalse(ran, "the cancelled lookup's call ran")
                // no slot was lost
                repeat(2 * BoundedPac.MAX_IN_FLIGHT) { assertEquals(WinPacAnswer.Direct, bounded.run { WinPacAnswer.Direct }) }
            }
        }

    /**
     * Windows: a call that overran stops counting as such before it leaves the calls not ended, so a lookup that sees
     * none unfinished starts its call. Before, the two counts went down in two completion handlers, the unfinished one
     * first: a lookup in between gave [WinPacAnswer.Failed] (CI android 35, the test above). The collector runs
     * unconfined, inside the handler, the moment the count reaches 0.
     */
    @Test fun negative_windowsPacOverrunIsUncountedBeforeTheCallEnds() =
        runBlocking {
            val bounded = BoundedPac(timeoutMillis = 100)
            val release = CompletableDeferred<Unit>()
            val hanging = {
                runBlocking { release.await() }
                WinPacAnswer.Direct
            }
            assertEquals(WinPacAnswer.Failed, bounded.run(hanging))
            val seen = CompletableDeferred<WinPacAnswer>()
            val ready = CompletableDeferred<Unit>()
            val collector =
                launch(Dispatchers.Unconfined) {
                    bounded.unfinished.collect {
                        if (it == 0) seen.complete(bounded.run { WinPacAnswer.Direct }) else ready.complete(Unit)
                    }
                }
            ready.await()
            release.complete(Unit)
            assertEquals(WinPacAnswer.Direct, withTimeout(5.seconds) { seen.await() })
            collector.cancel()
        }

    /**
     * The URI a PAC script gets for a secure URL (`https`, `wss`) is its origin only, `scheme://host[:port]/`, as Chromium
     * sends it (net/docs/proxy.md: "the path, query, fragment, and identity portions of the URL are stripped"; a default
     * port is left out): a script from WPAD or a plain-http PAC URL could otherwise read the path and query (tokens) and
     * send them out through `dnsResolve` (CVE-2016-3763, CVE-2016-5134). Before, `wss` gave the whole URI.
     */
    @Test fun negative_pacTargetOfASecureUrlIsItsOriginOnly() {
        assertEquals("wss://h.test:8443/", pacTarget(Url("wss://h.test:8443/chat?room=1")))
        assertEquals("wss://h.test/", pacTarget(Url("wss://user:secret@h.test:443/chat?token=1#f")))
        assertEquals("wss://[2001:db8::1]:8443/", pacTarget(Url("wss://[2001:db8::1]:8443/a?b")))
        assertEquals("https://h.test/", pacTarget(Url("https://h.test/a/b?q")))
        assertEquals("https://h.test:8443/", pacTarget(Url("https://h.test:8443/a/b?q")))
        // the opt-in gives the whole URI for wss only; https stays the origin (the answers are kept per scheme, host, port)
        assertEquals("https://h.test/", pacTarget(Url("https://h.test/a/b?q"), fullWebSocketUrl = true))
    }

    /**
     * RFC 6455 section 4.1: "For the purpose of proxy autoconfiguration scripts, the URI to pass the function MUST be
     * constructed from /host/, /port/, /resource name/, and the /secure/ flag using the definition of a WebSocket URI":
     * met for `ws` (not secure, as Chromium and Android keep the path of plain URLs), and for `wss` only on opt-in.
     */
    @Test fun pacTargetOfAWebSocketCarriesItsResourceName() {
        assertEquals("ws://h.test/", pacTarget(Url("ws://h.test")))
        assertEquals("ws://h.test/chat?room=1", pacTarget(Url("ws://u:p@h.test:80/chat?room=1#frag")))
        assertEquals("ws://h.test/chat?room=a%7Cb%20c", pacTarget(Url("ws://h.test/chat?room=a|b c"))) // as the handshake's target
        assertEquals("ws://[::1]:8080/a", pacTarget(Url("ws://[::1]:8080/a")))
        assertEquals("wss://h.test:8443/chat?room=1", pacTarget(Url("wss://h.test:8443/chat?room=1"), fullWebSocketUrl = true))
        assertEquals("wss://h.test/", pacTarget(Url("wss://h.test"), fullWebSocketUrl = true))
        assertEquals("http://h.test:8080/", pacTarget(Url("http://h.test:8080/a")))
        assertEquals("http://h.test/", pacTarget(Url("http://h.test/a?b")))
    }

    /** Windows: a script WinHTTP's automatic detection (WPAD) found never gets the whole `wss` URI, opt-in or not. */
    @Test fun negative_wpadScriptOnWindowsGetsTheOriginOnly() {
        val url = Url("wss://h.test/chat?token=1")
        val https = "https://cfg.test/proxy.pac"
        assertEquals("wss://h.test/", winPacTarget(url, detect = true, configUrl = https, fullWebSocketUrl = true))
        assertEquals("wss://h.test/", winPacTarget(url, detect = false, configUrl = https, fullWebSocketUrl = false))
        assertEquals("wss://h.test/chat?token=1", winPacTarget(url, detect = false, configUrl = https, fullWebSocketUrl = true))
        assertEquals(
            "wss://h.test/chat?token=1",
            winPacTarget(url, detect = false, configUrl = "file:///c:/p.pac", fullWebSocketUrl = true),
        )
    }

    /**
     * Windows: a PAC URL of the settings fetched over plain `http` is as open to the local network as WPAD (whoever
     * answers for its host writes the script), so it never gets the whole `wss` URI, opt-in or not.
     */
    @Test fun negative_plainHttpPacUrlOnWindowsGetsTheOriginOnly() {
        val url = Url("wss://h.test/chat?token=1")
        for (configUrl in listOf("http://cfg.test/proxy.pac", "HTTP://cfg.test/p.pac", "ftp://cfg.test/p.pac", null)) {
            assertEquals("wss://h.test/", winPacTarget(url, detect = false, configUrl = configUrl, fullWebSocketUrl = true), "$configUrl")
        }
    }

    /**
     * A `file:` PAC URL with a host (`file://srv/share/p.pac`, or the UNC form `file:////srv/share/p.pac`) is fetched over
     * SMB from that host, which a LAN attacker can spoof as easily as an `http` server: no whole `wss` URI for it. Only a
     * local file (`file:///…`, `file://localhost/…`) and `https` (any case) count.
     */
    @Test fun negative_remoteFilePacUrlGetsTheOriginOnly() {
        val url = Url("wss://h/c?t=1")
        for (configUrl in listOf(
            "file://srv/share/p.pac",
            "file:////srv/share/p.pac",
            "FILE://srv/p.pac",
            "file:\\\\srv\\p.pac",
            "file:///%5C%5Csrv/share/p.pac",
        )) {
            assertEquals("wss://h/", winPacTarget(url, detect = false, configUrl = configUrl, fullWebSocketUrl = true), configUrl)
        }
        for (configUrl in listOf("file:///c:/p.pac", "file://localhost/c:/p.pac", "FILE://LOCALHOST/p.pac", "HTTPS://cfg.test/p.pac")) {
            assertEquals("wss://h/c?t=1", winPacTarget(url, detect = false, configUrl = configUrl, fullWebSocketUrl = true), configUrl)
        }
    }

    /** The URI and the host a PAC script gets carry the host in lower case, as Chromium's canonical URL does. */
    @Test fun pacHostIsLowerCase() {
        assertEquals("wss://h.test/", pacTarget(Url("wss://H.Test/x")))
        assertEquals("ws://h.test/X?Y", pacTarget(Url("ws://H.TEST/X?Y")))
        assertEquals("h.test", pacHost(Url("wss://H.Test/x")))
        assertEquals("2001:db8::a", pacHost(Url("wss://[2001:DB8::A]/x")))
    }

    /** An address reaches a script in one spelling, as from a browser, and a name without its final dot, so a rule for it holds. */
    @Test fun negative_aPacScriptGetsOneSpellingOfAHost() {
        for ((url, host) in listOf(
            "http://[2001:DB8:0:0::1]/" to "2001:db8::1",
            "http://[fe80::1%25en0]/" to "fe80::1",
            "http://[::ffff:a00:1]/" to "10.0.0.1",
            "http://167772161/" to "10.0.0.1",
            "http://10.1/" to "10.0.0.1",
            "http://Git.corp.test./" to "git.corp.test",
            "http://my_service/" to "my_service",
        )) {
            assertEquals(host, pacHost(Url(url)), url)
            assertEquals("http://${uriHost(host)}/", pacTarget(Url(url)), url)
        }
    }

    /** The engine's `proxies { pacFullWebSocketUrl }` reaches the system resolver; off by default. */
    @Test fun pacFullWebSocketUrlReachesTheSystemResolver() =
        runBlocking {
            val seen = ArrayList<Boolean>()
            val resolver =
                object : WarningProxyResolver {
                    override suspend fun proxyFor(
                        url: Url,
                        warn: (String) -> Unit,
                    ): ResolvedProxy? = error("the routing asks with the PAC options")

                    override suspend fun proxyFor(
                        url: Url,
                        warn: (String) -> Unit,
                        pacFullWebSocketUrl: Boolean,
                    ): ResolvedProxy? {
                        seen += pacFullWebSocketUrl
                        return null
                    }
                }
            assertFalse(KuicksilverEngineConfig().proxies.pacFullWebSocketUrl)
            ProxyRouting(KuicksilverEngineConfig().apply { proxies { this.resolver = resolver } }, NoLog).lookup(Url("wss://a.test/x"))
            ProxyRouting(
                KuicksilverEngineConfig().apply {
                    proxies { this.resolver = resolver }
                    proxies { pacFullWebSocketUrl = true }
                },
                NoLog,
            ).lookup(Url("wss://a.test/x"))
            assertEquals(listOf(false, true), seen)
        }

    /** A WebSocket's resource name is part of the PAC input, so the answer is kept per resource for ws and wss only. */
    @Test fun webSocketAnswersAreKeptPerResource() =
        runBlocking {
            val seen = ArrayList<String>()
            val routing =
                ProxyRouting(
                    KuicksilverEngineConfig().apply {
                        proxies {
                            resolver =
                                ProxyResolver {
                                    seen += it.toString()
                                    null
                                }
                        }
                    },
                    NoLog,
                )
            routing.lookup(Url("wss://x.test/a"))
            routing.lookup(Url("wss://x.test/b"))
            routing.lookup(Url("wss://x.test/a"))
            routing.lookup(Url("https://x.test/a"))
            routing.lookup(Url("https://x.test/b"))
            assertEquals(listOf("wss://x.test/a", "wss://x.test/b", "https://x.test/a"), seen)
        }

    private object NoLog : KuicksilverLogger {
        override fun isEnabled(level: LogLevel) = false

        override fun log(
            level: LogLevel,
            message: String,
            cause: Throwable?,
        ) {}
    }

    /** One resolver call per route for 30 s, a new one after; at most 256 routes kept; the PAC warning once per engine. */

    /**
     * Windows' "no WPAD script found" is the common case where automatic detection is on by default: logged once at Info,
     * and it does not use up the one warning a failing script gets.
     */
    @Test fun negative_wpadNotFoundIsInfoNotWarn() =
        runBlocking {
            val lines = ArrayList<Pair<LogLevel, String>>()
            val resolver =
                object : WarningProxyResolver {
                    override suspend fun proxyFor(
                        url: Url,
                        warn: (String) -> Unit,
                    ): ResolvedProxy? {
                        warn(WPAD_NOT_FOUND)
                        if (url.host == "fail.test") warn(PAC_FAILED)
                        return null
                    }
                }
            val logger =
                object : KuicksilverLogger {
                    override fun isEnabled(level: LogLevel) = true

                    override fun log(
                        level: LogLevel,
                        message: String,
                        cause: Throwable?,
                    ) {
                        lines += level to message
                    }
                }
            val routing = ProxyRouting(KuicksilverEngineConfig().apply { proxies { this.resolver = resolver } }, logger)
            routing.lookup(Url("https://a.test/"))
            routing.lookup(Url("https://b.test/"))
            routing.lookup(Url("https://fail.test/"))
            assertEquals(listOf(LogLevel.Info to WPAD_NOT_FOUND, LogLevel.Warn to PAC_FAILED), lines)
        }

    /**
     * What stands in for a PAC script that may not run now is asked for again by the next request, and its warning logged
     * once; the script's own answer is kept, and so is what stands in for one that failed.
     */
    @Test fun negative_aStandInForAScriptNotRunNowIsNotKept() =
        runBlocking {
            var calls = 0
            val outcomes =
                ArrayDeque(
                    listOf(PacOutcome.NotNow, PacOutcome.NotNow, PacOutcome.Answer(listOf(CfProxy(CfProxy.Type.Http, "pac.test", 3128)))),
                )
            val resolver =
                object : WarningProxyResolver {
                    override suspend fun proxyFor(
                        url: Url,
                        warn: (String) -> Unit,
                    ): ResolvedProxy? {
                        calls++
                        val pac = CfProxy(CfProxy.Type.AutoConfiguration, null, null)
                        return pickCfProxyWithPac(listOf(pac), { outcomes.removeFirstOrNull() ?: PacOutcome.Failed }, warn)
                    }
                }
            val lines = ArrayList<String>()
            val logger =
                object : KuicksilverLogger {
                    override fun isEnabled(level: LogLevel) = true

                    override fun log(
                        level: LogLevel,
                        message: String,
                        cause: Throwable?,
                    ) {
                        lines += message
                    }
                }
            val routing = ProxyRouting(KuicksilverEngineConfig().apply { proxies { this.resolver = resolver } }, logger)
            repeat(2) { assertNull(routing.lookup(Url("https://x.test/"))) }
            repeat(3) { assertEquals(ResolvedProxy.http("pac.test", 3128), routing.lookup(Url("https://x.test/"))) }
            assertEquals(3, calls)
            repeat(3) { assertNull(routing.lookup(Url("https://failed.test/"))) }
            assertEquals(4, calls)
            assertEquals(listOf(PAC_NOT_NOW), lines)
        }

    /** A logger that throws at a resolver's warning costs the line, not the lookup. */
    @Test fun negative_aThrowingLoggerDoesNotFailTheLookup() =
        runBlocking {
            val proxy = ResolvedProxy.http("proxy.test", 3128)
            val resolver =
                object : WarningProxyResolver {
                    override suspend fun proxyFor(
                        url: Url,
                        warn: (String) -> Unit,
                    ): ResolvedProxy? {
                        warn(WPAD_NOT_FOUND)
                        warn(PAC_FAILED)
                        return proxy
                    }
                }
            var calls = 0
            val logger =
                object : KuicksilverLogger {
                    override fun isEnabled(level: LogLevel) = true

                    override fun log(
                        level: LogLevel,
                        message: String,
                        cause: Throwable?,
                    ) {
                        calls++
                        throw IllegalStateException("log fails")
                    }
                }
            val routing = ProxyRouting(KuicksilverEngineConfig().apply { proxies { this.resolver = resolver } }, logger)
            assertEquals(proxy, routing.lookup(Url("https://a.test/")))
            assertEquals(2, calls)
        }

    @Test fun routingCachesAndWarnsOnce() =
        runBlocking {
            var now = 0L
            var calls = 0
            val lines = ArrayList<String>()
            val resolver =
                object : WarningProxyResolver {
                    override suspend fun proxyFor(
                        url: Url,
                        warn: (String) -> Unit,
                    ): ResolvedProxy? {
                        calls++
                        warn(PAC_WARNING)
                        return null
                    }
                }
            val logger =
                object : KuicksilverLogger {
                    override fun isEnabled(level: LogLevel) = true

                    override fun log(
                        level: LogLevel,
                        message: String,
                        cause: Throwable?,
                    ) {
                        lines += message
                    }
                }
            val routing =
                ProxyRouting(KuicksilverEngineConfig().apply { proxies { this.resolver = resolver } }, logger, clock = ExpiryClock { now })
            repeat(3) { routing.lookup(Url("https://x.test/")) }
            assertEquals(1, calls)
            now += ProxyRouting.TTL_MILLIS
            routing.lookup(Url("https://x.test/"))
            assertEquals(2, calls)
            repeat(300) { routing.lookup(Url("https://h$it.test/")) }
            assertEquals(302, calls)
            routing.lookup(Url("https://h0.test/")) // pushed out by the bound
            assertEquals(303, calls)
            assertEquals(listOf(PAC_WARNING), lines)
        }

    /**
     * The race 96b7f862 fixed, made deterministic (review 2026-10-28 ci-fixes.md P1): a completed call's entry stays in the
     * in-flight map until its cleanup gets the lock, which the test holds back. A lookup whose cached answer expired in that
     * window must ask the resolver again, not take the completed call's old answer; once the cleanups run, nothing is left.
     */
    @Test fun anExpiredAnswerIsAskedAgainWhileTheOldCallIsStillListed() =
        runBlocking {
            var now = 0L
            var calls = 0
            val resolver = ProxyResolver { _ -> null.also { calls++ } }
            val held = HeldDispatcher()
            val routing =
                ProxyRouting(
                    KuicksilverEngineConfig().apply { proxies { this.resolver = resolver } },
                    noLog,
                    cleanup = held,
                    clock = ExpiryClock { now },
                )
            routing.lookup(Url("https://x.test/"))
            assertEquals(1, routing.inFlightSize(), "the completed call is still listed: its cleanup is held")
            now += ProxyRouting.TTL_MILLIS
            routing.lookup(Url("https://x.test/"))
            assertEquals(2, calls, "the expired answer was not asked for again")
            // the second call's cleanup is queued from its completion handler on the resolver's thread, which can run after
            // the lookup returned here, and a cleanup that finds the lock taken is queued again: run the queue until empty
            withTimeout(5.seconds) {
                while (routing.inFlightSize() != 0) {
                    held.runAll()
                    yield()
                }
            }
        }

    /** Two lookups of one route at once make one resolver call and get the same answer (review 2026-10-28 ci-fixes.md P2). */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    @Test
    fun concurrentLookupsShareOneCall() =
        runBlocking {
            val calls = kotlin.concurrent.atomics.AtomicInt(0)
            val started = CompletableDeferred<Unit>()
            val gate = CompletableDeferred<Unit>()
            val answer = ResolvedProxy.http("proxy.test", 3128)
            val resolver =
                ProxyResolver { _ ->
                    calls.addAndFetch(1)
                    started.complete(Unit)
                    gate.await()
                    answer
                }
            val routing = ProxyRouting(KuicksilverEngineConfig().apply { proxies { this.resolver = resolver } }, noLog)
            val a = async { routing.lookup(Url("https://x.test/")) }
            withTimeout(5.seconds) { started.await() }
            val b = async { routing.lookup(Url("https://x.test/")) }
            yield()
            gate.complete(Unit)
            assertEquals(answer, a.await())
            assertEquals(answer, b.await())
            assertEquals(1, calls.load(), "the second lookup asked the resolver too")
        }

    private val noLog =
        object : KuicksilverLogger {
            override fun isEnabled(level: LogLevel) = false

            override fun log(
                level: LogLevel,
                message: String,
                cause: Throwable?,
            ) {}
        }

    /** Runs nothing until [runAll]: a dispatcher that holds back what is dispatched to it. */
    private class HeldDispatcher : kotlinx.coroutines.CoroutineDispatcher() {
        private val queue = ArrayList<Runnable>()

        override fun dispatch(
            context: kotlin.coroutines.CoroutineContext,
            block: Runnable,
        ) {
            synchronizedAdd(block)
        }

        private fun synchronizedAdd(block: Runnable) = lock.withLock { queue += block }

        fun runAll() {
            val blocks = lock.withLock { queue.toList().also { queue.clear() } }
            blocks.forEach { it.run() }
        }

        private val lock =
            io.kuicksilver.ktor.client.h1
                .SpinLock()
    }

    /** A proxy from the environment carries a request (CONNECT to the origin's name). */
    @Test fun environmentResolverDrivesRequests() =
        clientTest {
            val (server, port) = testServer { routing { get("/") { call.respondText("via env") } } }
            try {
                ClientProxyTest().tunnelProxy(port) { proxyPort, head ->
                    testClient(Http3Discovery.Auto, engine = {
                        proxies { resolver = env("https_proxy" to "http://127.0.0.1:$proxyPort", "no_proxy" to "other.test") }
                    }).use { c ->
                        assertEquals("via env", c.get("https://server.test:$port/").bodyAsText())
                        assertEquals("CONNECT server.test:$port HTTP/1.1", head().first())
                    }
                }
            } finally {
                server.stop(100, 500)
            }
        }

    /** A proxy the engine cannot speak fails the request; nothing goes to the origin around it. */
    @Test fun negative_unsupportedProxySchemeFailsClosed() =
        clientTest {
            kotlinx.coroutines.coroutineScope {
                unsupportedSchemeBody(
                    this,
                )
            }
        }

    private suspend fun unsupportedSchemeBody(scope: kotlinx.coroutines.CoroutineScope) {
        val selector = SelectorManager(Dispatchers.IO)
        val origin = aSocket(selector).tcp().bind("127.0.0.1", 0)
        var accepted = 0
        val acceptor = scope.launch { while (true) origin.accept().also { accepted++ }.close() }
        try {
            val port = (origin.localAddress as InetSocketAddress).port
            testClient(
                engine = {
                    proxies { resolver = env("https_proxy" to "socks4://127.0.0.1:1", "http_proxy" to "ftp://127.0.0.1:1") }
                    // origin.test resolves to the listener: a request that went around the proxy would reach it, so the
                    // count below can fail (without this the name did not resolve, and a bypass could never connect)
                    resolverForTest = { _, p ->
                        listOf(
                            io.kuicksilver.ktor.network
                                .TcpAddress(byteArrayOf(127, 0, 0, 1), p),
                        )
                    }
                },
            ).use { c ->
                val e = assertFailsWith<UnsupportedOperationException> { c.get("https://origin.test:$port/") }
                assertTrue("not supported" in e.message!! && "socks4" !in e.message!!, e.message)
                assertFailsWith<UnsupportedOperationException> { c.get("http://origin.test:$port/") }
            }
            assertEquals(0, accepted, "the origin was contacted around the proxy")
        } finally {
            acceptor.cancel()
            origin.close()
            selector.close()
        }
    }

    /** WebTransport refuses a URL the resolver proxies, as a request would go through the proxy. */
    @Test fun negative_webTransportRefusedThroughResolvedProxy() =
        clientTest {
            testClient(Http3Discovery.Auto, engine = { proxies { resolver = env("https_proxy" to "http://p.test:3128") } }).use { c ->
                val e = assertFailsWith<UnsupportedOperationException> { c.webTransport("https://wt.test:4433/") }
                assertTrue("proxy" in e.message!!, e.message)
            }
        }
}
