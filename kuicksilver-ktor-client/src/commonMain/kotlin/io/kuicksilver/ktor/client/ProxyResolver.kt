// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, kotlin.concurrent.atomics.ExperimentalAtomicApi::class, DelicateKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.engine.ProxyType
import io.ktor.client.engine.type
import io.ktor.http.URLDecodeException
import io.ktor.http.Url
import io.ktor.http.decodeURLPart
import io.ktor.http.isSecure
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.ktor.network.isLocalhostName
import io.kuicksilver.ktor.network.parseIpv4Literal
import io.kuicksilver.quic.KuicksilverLogger
import io.kuicksilver.quic.LogLevel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.concurrent.atomics.AtomicInt

/**
 * Chooses the proxy for each request the engine's explicit `proxy` does not cover: `engine { proxies { resolver = ... } }`.
 * [proxyFor] returns null for a direct connection. It may throw (UnsupportedOperationException for a proxy the engine
 * cannot use): the request then fails rather than going around the proxy. A request through a proxy uses HTTP/1.1 only
 * (HTTP/3 is UDP, which no supported proxy carries). A `CancellationException` it throws while the request goes on (a
 * `withTimeout` of its own) is a failed lookup, not a cancellation: the request fails with [ProxyException]. The engine
 * keeps an answer for 30 seconds per scheme, host and port.
 * [ResolvedProxy.https] is a proxy spoken to in TLS (an `https://` proxy).
 */
@ExperimentalKuicksilverApi
public fun interface ProxyResolver {
    /** The proxy for [url], or null to connect directly. */
    public suspend fun proxyFor(url: Url): ResolvedProxy?
}

/**
 * The built-in resolvers. [System] is the engine's default. Both [Environment] and [System] connect directly to
 * `localhost`, `*.localhost` and loopback addresses (127.0.0.0/8, ::1) whatever the settings say, as Go and Chrome do.
 */
@ExperimentalKuicksilverApi
public object ProxyResolvers {
    /** No proxy: every request connects directly (0.2's behaviour without `proxy`). */
    public val None: ProxyResolver = ProxyResolver { null }

    /**
     * The environment variables, with curl's meaning: `https_proxy` / `HTTPS_PROXY` for `https` and `wss`, `http_proxy`
     * (lower case only: an `HTTP_PROXY` header of a CGI request lands in `HTTP_PROXY`, "httpoxy") for `http` and `ws`,
     * then `all_proxy` / `ALL_PROXY`; `no_proxy` / `NO_PROXY` lists what goes direct: `*`, names (`example.com` also
     * covers its subdomains, on a label boundary), IP addresses and CIDR ranges. A value is `http://`, `https://` (TLS to
     * the proxy, [ResolvedProxy.https]; port 443 when none is given), `socks5://` (names resolved here), `socks5h://`
     * (names resolved by the proxy) or a bare `host:port` (HTTP); its user info, if any, becomes the credentials. Any
     * other scheme (`socks4://`) fails the request.
     */
    public val Environment: ProxyResolver = EnvironmentProxyResolver { platformGetenv(it) }

    /**
     * The platform's proxy settings: on the JVM and Android `java.net.ProxySelector.getDefault()` (system properties,
     * `java.net.useSystemProxies`, Android's per-network proxy and PAC); on Apple platforms the system's proxy settings
     * (`CFNetworkCopyProxiesForURL`, with its exceptions list); on Windows the user's Internet settings
     * (`WinHttpGetIEProxyConfigForCurrentUser`, with its bypass list); on Linux, which has no system API, [Environment].
     * A proxy auto-configuration is run on Apple platforms by the engine itself (a PAC URL or script of the settings, or
     * WPAD when they say "auto discover"; the script downloaded by the engine and run on JavaScriptCore, sandboxed and
     * time-limited) and on Windows by WinHTTP (automatic detection, WPAD, or a PAC URL, `WinHttpGetProxyForUrl`); a
     * lookup waits for it at most 5 seconds (on Windows a WinHTTP call still running then is left to end on its own, and
     * its answer is dropped). The script gets a `ws://` URI whole, with its resource name (RFC 6455 section 4.1); `wss`
     * and `https` as their origin only (`wss://host[:port]/`), as browsers give them, since a script from WPAD could
     * send a path's tokens out; `http` as its origin too, because the engine keeps answers per scheme, host and port
     * (browsers keep an `http` path). `proxies { pacFullWebSocketUrl }` gives the settings' own script
     * (inline, or from an `https` or local `file` URL; never WPAD's) a `wss://` URI whole. A script that cannot be fetched or run
     * in that time means the next setting (on Windows the fixed proxy, if any) or a direct connection, and the engine
     * logs one warning. On Windows a WPAD detection that found no script is remembered for 5 minutes (detection is not
     * run again in that time). On Apple platforms a script is kept for 30 minutes, one WPAD found for 5 and a failed
     * download for one, all of them only for the network they were fetched on (told by the host's own addresses) and until
     * the engine sees a network change (`network { networkId }`, or `http3 { migration }`).
     */
    public val System: ProxyResolver get() = platformSystemProxyResolver
}

/** A built-in resolver that may warn (a PAC script that failed): the engine logs the first warning. */
internal interface WarningProxyResolver : ProxyResolver {
    suspend fun proxyFor(
        url: Url,
        warn: (String) -> Unit,
    ): ResolvedProxy?

    override suspend fun proxyFor(url: Url): ResolvedProxy? = proxyFor(url) {}

    /**
     * The engine saw a network change: what the resolver remembers of the last network goes (a failed WPAD detection, the
     * PAC scripts downloaded there and what they computed).
     */
    suspend fun onNetworkChanged() {}

    /**
     * [proxyFor] where a PAC script the settings name (a PAC URL or the script, never one WPAD found) gets a `wss` URL
     * whole when [pacFullWebSocketUrl] (`proxies { pacFullWebSocketUrl }`); see [pacTarget].
     */
    suspend fun proxyFor(
        url: Url,
        warn: (String) -> Unit,
        pacFullWebSocketUrl: Boolean,
    ): ResolvedProxy? = proxyFor(url, warn)
}

/** The platform's `System` resolver. */
internal expect val platformSystemProxyResolver: ProxyResolver

/** An environment variable, or null. */
internal expect fun platformGetenv(name: String): String?

/** [ProxyResolvers.Environment] over [env] (tests). */
internal fun environmentResolver(env: Map<String, String>): ProxyResolver = EnvironmentProxyResolver { env[it] }

internal class EnvironmentProxyResolver(
    private val getenv: (String) -> String?,
) : ProxyResolver {
    private fun env(name: String): String? = getenv(name)?.trim()?.takeIf { it.isNotEmpty() }

    /**
     * The values parsed lately and their proxies (at most [PARSED_VALUES]): the same value, whichever variable holds it,
     * gives the same credentials instance, so the same pool route.
     */
    private val parsedLock = Mutex()
    private val parsed = LinkedHashMap<String, ResolvedProxy>()

    override suspend fun proxyFor(url: Url): ResolvedProxy? {
        val host = socketHost(url.host)
        if (isLoopback(host)) return null
        val value =
            (if (url.protocol.isSecure()) env("https_proxy") ?: env("HTTPS_PROXY") else env("http_proxy"))
                ?: env("all_proxy") ?: env("ALL_PROXY") ?: return null
        val noProxy = env("no_proxy") ?: env("NO_PROXY")
        if (noProxy != null && NoProxy.parse(noProxy).matches(host, url.port)) return null
        return parsedLock.withLock {
            parsed[value] ?: parseProxyUrl(value).also {
                if (parsed.size >= PARSED_VALUES) parsed.remove(parsed.keys.first())
                parsed[value] = it
            }
        }
    }

    private companion object {
        const val PARSED_VALUES = 8
    }
}

/**
 * A percent-decoded part of a proxy URL's user info; a broken escape fails with IllegalArgumentException that does not
 * repeat [part]: Ktor's URLDecodeException quotes the whole text, a password included.
 */
internal fun decodeUserInfo(part: String): String =
    try {
        part.decodeURLPart()
    } catch (_: URLDecodeException) {
        throw IllegalArgumentException("The proxy URL's user info has an invalid percent-encoding")
    }

/** `scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )` (RFC 3986 section 3.1). */
private val URI_SCHEME = Regex("[A-Za-z][A-Za-z0-9+.-]*")

/**
 * A proxy URL as curl takes it: `http://`, `https://` (TLS to the proxy), `socks5://`, `socks5h://` or no scheme (HTTP),
 * user info as credentials (percent-decoded), port 1080 when none is given (443 for `https://`, as curl (despite its
 * manual's 1080), Chrome and Go), a path ignored. A `://` after the first `/` is in the path, not a
 * scheme's end. Another scheme fails with UnsupportedOperationException, a text before `://` that is not a scheme (RFC
 * 3986 section 3.1; it may be user info) with IllegalArgumentException, a bad port or a broken percent-escape in the user
 * info with IllegalArgumentException. No message repeats any part of the value, not even an unsupported scheme (a user
 * name without a password, `user://x@proxy`, reads as one): the value may hold a password.
 */
internal fun parseProxyUrl(value: String): ResolvedProxy {
    val schemeEnd = value.indexOf("://").takeIf { it >= 0 && value.indexOf('/') > it } ?: -1
    if (schemeEnd >= 0 && !URI_SCHEME.matches(value.substring(0, schemeEnd))) {
        throw IllegalArgumentException("The proxy URL's text before :// is not a URI scheme")
    }
    val scheme = if (schemeEnd < 0) "http" else value.substring(0, schemeEnd).lowercase()
    // the authority ends at the first "/", "?" or "#" (RFC 3986 section 3.2)
    val rest =
        (
            if (schemeEnd <
                0
            ) {
                value
            } else {
                value.substring(schemeEnd + 3)
            }
        ).let { a -> a.substring(0, a.indexOfAny(AUTHORITY_END).takeIf { it >= 0 } ?: a.length) }
    val at = rest.lastIndexOf('@')
    val credentials =
        if (at < 0) {
            null
        } else {
            val info = rest.substring(0, at)
            ProxyCredentials(decodeUserInfo(info.substringBefore(':')), if (':' in info) decodeUserInfo(info.substringAfter(':')) else "")
        }
    if (scheme !in PROXY_SCHEMES) {
        throw UnsupportedOperationException(
            "the proxy URL's scheme is not supported (http://, https://, socks5:// and socks5h:// are); refusing to connect around it",
        )
    }
    val (host, port) = splitHostPort(rest.substring(at + 1), defaultPort = if (scheme == "https") 443 else 1080)
    return when (scheme) {
        "http" -> ResolvedProxy.http(host, port, credentials)
        "https" -> ResolvedProxy.https(host, port, credentials)
        "socks5" -> ResolvedProxy.socks5(host, port, credentials, remoteDns = false)
        else -> ResolvedProxy.socks5(host, port, credentials, remoteDns = true)
    }
}

private val AUTHORITY_END = charArrayOf('/', '?', '#')

private val PROXY_SCHEMES = setOf("http", "https", "socks5", "socks5h")

/**
 * `host`, `host:port`, `[v6]`, `[v6]:port` or a bare IPv6 address. The host must be an IP literal or a name of RFC 3986
 * `unreserved` and `sub-delims` characters (section 3.2.2, no percent-escapes): anything else, such as user info that
 * lost its `@`, fails with IllegalArgumentException whose message does not repeat it, rather than becoming a host that
 * the proxy's text and errors would show.
 */
private fun splitHostPort(
    s: String,
    defaultPort: Int,
): Pair<String, Int> {
    fun port(p: String): Int = p.toIntOrNull()?.takeIf { it in 1..0xffff } ?: throw IllegalArgumentException("invalid proxy port")
    if (s.startsWith('[')) {
        val end = s.indexOf(']')
        require(end > 0) { "invalid proxy address" }
        val host = s.substring(1, end)
        require(parseIpLiteral(host)?.size == 16) { "invalid proxy address" }
        val after = s.substring(end + 1)
        require(after.isEmpty() || after.startsWith(':')) { "invalid proxy address" }
        return host to if (after.startsWith(':')) port(after.substring(1)) else defaultPort
    }
    val colon = s.lastIndexOf(':')
    require(s.isNotEmpty()) { "a proxy needs a host" }
    if (s.count { it == ':' } > 1) {
        require(parseIpLiteral(s)?.size == 16) { "invalid proxy address" }
        return s to defaultPort
    }
    val (host, port) = if (colon < 0) s to defaultPort else s.substring(0, colon) to port(s.substring(colon + 1))
    require(host.isNotEmpty() && host.all { it in HOST_CHARS }) { "invalid proxy host" }
    return host to port
}

/** RFC 3986 `unreserved` and `sub-delims` (section 3.2.2 `reg-name`, without `pct-encoded`; also IPv4 addresses). */
internal val HOST_CHARS: Set<Char> = (('a'..'z') + ('A'..'Z') + ('0'..'9') + "-._~!$&'()*+,;=".toList()).toSet()

/**
 * `localhost` or a name under it (RFC 6761 section 6.3, the names the resolution answers with loopback: ktor-network's
 * isLocalhostName), 127.0.0.0/8, ::1 or an IPv4-mapped loopback.
 */
@OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
internal fun isLoopback(host: String): Boolean {
    if (isLocalhostName(host)) return true
    val h = host.lowercase().removeSuffix(".")
    val ip = literalAddressOf(h) ?: return false
    return when (ip.size) {
        4 -> {
            ip[0] == 127.toByte()
        }

        else -> {
            (ip.copyOf(15).all { it == 0.toByte() } && ip[15] == 1.toByte()) ||
                (ip.copyOf(10).all { it == 0.toByte() } && ip[10] == 0xff.toByte() && ip[11] == 0xff.toByte() && ip[12] == 127.toByte())
        }
    }
}

/**
 * `no_proxy` / `NO_PROXY` as curl reads it: entries separated by commas or whitespace; `*` alone matches every host; a
 * name matches itself and its subdomains on a label boundary (`example.com` and `.example.com` both cover
 * `a.example.com` and `example.com`, not `badexample.com`); an IP address matches itself and `addr/bits` a CIDR range.
 * An entry with a port (`example.com:8080`, `10.0.0.1:443`, `[2001:db8::1]:443`) covers that port only, as Go's
 * `NO_PROXY` does; without one it covers every port.
 */
internal class NoProxy private constructor(
    private val all: Boolean,
    private val names: List<Pair<String, Int?>>,
    private val nets: List<Triple<ByteArray, Int, Int?>>,
) {
    fun matches(
        host: String,
        port: Int,
    ): Boolean {
        if (all) return true
        val h = socketHost(host).lowercase().removeSuffix(".")

        fun portOk(p: Int?) = p == null || p == port
        // an IPv4-mapped host is its IPv4 address, as to the loopback check and the connect path
        val ip = literalAddressOf(h)?.let(::unmapped)
        if (ip != null) {
            return nets.any { (net, bits, p) -> portOk(p) && net.size == ip.size && prefixMatches(net, ip, bits) } ||
                names.any { (n, p) -> portOk(p) && n == h }
        }
        return names.any { (n, p) -> portOk(p) && (h == n || h.endsWith(".$n")) }
    }

    companion object {
        fun parse(list: String): NoProxy {
            var all = false
            val names = ArrayList<Pair<String, Int?>>()
            val nets = ArrayList<Triple<ByteArray, Int, Int?>>()
            for (raw in list.split(',', ' ', '\t', '\n').map { it.trim() }.filter { it.isNotEmpty() }) {
                if (raw == "*") {
                    all = true
                    continue
                }
                // the entry's address part and its port, if any: `[v6]:port`, `[v6]`, `v4:port`, `name:port`; a bare
                // IPv6 address (more than one colon) has no port
                val (body, port) =
                    when {
                        raw.startsWith('[') -> {
                            val end = raw.indexOf(']')
                            if (end < 0) continue
                            val after = raw.substring(end + 1)
                            val p = if (after.startsWith(':')) after.substring(1).toIntOrNull() ?: continue else null
                            (raw.substring(1, end) + after.substringAfter('/', "").let { if (it.isEmpty()) "" else "/$it" }) to p
                        }

                        raw.count { it == ':' } == 1 -> {
                            raw.substringBefore(':') to (raw.substringAfter(':').toIntOrNull() ?: continue)
                        }

                        else -> {
                            raw to null
                        }
                    }
                val slash = body.indexOf('/')
                if (slash > 0) {
                    val net = parseIpLiteral(body.substring(0, slash)) ?: continue
                    val bits = body.substring(slash + 1).toIntOrNull()?.takeIf { it in 0..net.size * 8 } ?: continue
                    // a range inside ::ffff:0:0/96 is the IPv4 range it maps, as the hosts it covers are compared
                    if (net.size == 16 && bits >= 96 && isMapped(net)) {
                        nets += Triple(net.copyOfRange(12, 16), bits - 96, port)
                    } else {
                        nets += Triple(net, bits, port)
                    }
                    continue
                }
                val ip = parseIpLiteral(body)?.let(::unmapped)
                if (ip != null) {
                    nets += Triple(ip, ip.size * 8, port)
                    continue
                }
                val name =
                    body
                        .removePrefix("*")
                        .removePrefix(".")
                        .lowercase()
                        .removeSuffix(".")
                if (name.isNotEmpty()) names += name to port
            }
            return NoProxy(all, names, nets)
        }
    }
}

internal fun isMapped(ip: ByteArray): Boolean =
    ip.size == 16 && (0 until 10).all { ip[it] == 0.toByte() } && ip[10] == 0xff.toByte() && ip[11] == 0xff.toByte()

/** [ip], or the IPv4 address it maps (`::ffff:a.b.c.d`). */
internal fun unmapped(ip: ByteArray): ByteArray = if (isMapped(ip)) ip.copyOfRange(12, 16) else ip

private fun prefixMatches(
    net: ByteArray,
    ip: ByteArray,
    bits: Int,
): Boolean {
    for (i in 0 until bits / 8) if (net[i] != ip[i]) return false
    val rest = bits % 8
    if (rest == 0) return true
    val mask = (0xff shl (8 - rest)) and 0xff
    return (net[bits / 8].toInt() and mask) == (ip[bits / 8].toInt() and mask)
}

/**
 * The address the connect path reaches for the URL host [host] without a lookup, which the proxy rules judge (loopback,
 * `NO_PROXY` ranges): an IP literal ([parseIpLiteral]), or a numeric IPv4 host in a form every platform reads alike, as
 * the request's resolution answers it itself (`127.1`, `2130706433`: [numericAnswer]). Null for a host name, and for a
 * numeric host platforms read differently (`010.0.0.1`, `0x7f.1`), which the connect path refuses to look up: to the
 * proxy rules that is a name, and a proxy reads it its own way.
 */
internal fun literalAddressOf(host: String): ByteArray? {
    parseIpLiteral(host)?.let { return it }
    val h = host.lowercase().removeSuffix(".")
    if (!AltSvcDestination.numericV4(h)) return null
    return AltSvcDestination.inetAton(h)?.let { v -> ByteArray(4) { v[it].toByte() } }
}

/**
 * The 4 or 16 bytes of the IP address literal [text], or null when it is no literal: the client's one parser, with the
 * connect path's rules, so that what judges an address (loopback, `NO_PROXY` ranges, pins, the cleartext policy) judges
 * the one connected to. IPv4 is ktor-network's `parseIpv4Literal`: dotted decimal, ASCII digits, no leading zero (an octet
 * such as `010` is octal to the platform resolver, which the connect path leaves such a name to, so it is no literal
 * here either). IPv6 is any RFC 4291 section 2.2 form of ASCII hex groups (no sign), a trailing IPv4 part by the same
 * rules; brackets and a `%zone` are allowed and dropped.
 */
@OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
internal fun parseIpLiteral(text: String): ByteArray? {
    val t = socketHost(text).substringBefore('%')
    parseIpv4Literal(t)?.let { return it }
    if (':' !in t) return null
    var s = t
    var tail4: ByteArray? = null
    val last = s.lastIndexOf(':')
    if ('.' in s.substring(last + 1)) {
        tail4 = parseIpv4Literal(s.substring(last + 1)) ?: return null
        s = s.substring(0, last + 1) + "0:0"
    }
    val halves = s.split("::")
    if (halves.size > 2) return null

    fun groups(x: String) = if (x.isEmpty()) emptyList() else x.split(':')
    val head = groups(halves[0])
    val tail = if (halves.size == 2) groups(halves[1]) else emptyList()
    val n = head.size + tail.size
    if ((halves.size == 1 && n != 8) || (halves.size == 2 && n > 7)) return null
    val out = ByteArray(16)
    for ((i, g) in (head + List(8 - n) { "0" } + tail).withIndex()) {
        if (g.isEmpty() || g.length > 4 || !g.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
        val v = g.toInt(16)
        out[2 * i] = (v shr 8).toByte()
        out[2 * i + 1] = v.toByte()
    }
    tail4?.copyInto(out, 12)
    return out
}

/**
 * The proxy Windows' Internet settings give for [url]: [proxy] is `host:port` for every scheme or a list such as
 * `http=a:80;https=b:443;socks=c:1080` (HTTP for `https` and `wss` takes the `https=` entry, `http` and `ws` the `http=`
 * one, else a bare entry, else `socks=`); [bypass] is `;`-separated patterns with `*` wildcards, `<local>` meaning any
 * host name without a dot. An entry is a plain HTTP proxy, whatever its key says (`https=` names the proxy for `https`
 * URLs, not TLS to it), unless its value itself starts with `https://`, which is TLS to the proxy (port 443 when none is
 * given), as Chromium reads a proxy URI there. Null for a direct connection.
 */
internal fun parseWinInetProxy(
    proxy: String?,
    bypass: String?,
    url: Url,
): ResolvedProxy? {
    val host = socketHost(url.host)
    if (isLoopback(host)) return null
    if (bypass != null && winInetBypasses(bypass, url.host)) return null
    val entries = proxy?.split(';', ' ', '\t', '\n')?.map { it.trim() }?.filter { it.isNotEmpty() } ?: return null
    var plain: String? = null
    val byScheme = HashMap<String, String>()
    for (e in entries) {
        val eq = e.indexOf('=')
        if (eq > 0) {
            byScheme.getOrPut(e.substring(0, eq).lowercase()) { e.substring(eq + 1) }
        } else if (plain == null) {
            plain = e
        }
    }

    fun http(v: String): ResolvedProxy {
        if (v.startsWith("https://", ignoreCase = true)) {
            val (h, p) = splitHostPort(v.substring("https://".length).substringBefore('/'), defaultPort = 443)
            return ResolvedProxy.https(h, p)
        }
        // a scheme in any case (RFC 3986 section 3.1): `Http://p` is the proxy p
        val bare = if (v.startsWith("http://", ignoreCase = true)) v.substring("http://".length) else v
        val (h, p) = splitHostPort(bare.substringBefore('/'), defaultPort = 80)
        return ResolvedProxy.http(h, p)
    }
    val own = if (url.protocol.isSecure()) byScheme["https"] else byScheme["http"]
    return when {
        own != null -> http(own)
        plain != null -> http(plain)
        byScheme["socks"] != null -> splitHostPort(byScheme["socks"]!!, defaultPort = 1080).let { (h, p) -> ResolvedProxy.socks5(h, p) }
        else -> null
    }
}

/**
 * Whether a WinINet bypass list covers [host], as [policyHost] reads it and the entries: an entry for an address or a name
 * covers it in every spelling, and one with a `*` is matched with that text.
 */
internal fun winInetBypasses(
    bypass: String,
    host: String,
): Boolean {
    val h = policyHost(host)
    for (raw in bypass.split(';', ' ', '\t', '\n').map { it.trim().lowercase() }.filter { it.isNotEmpty() }) {
        if (raw == "<local>") {
            // a dot-less name; a dot-less number is an address to the engine (`167772161`), no name
            if ('.' !in h && literalAddressOf(h) == null) return true
            continue
        }
        if (glob(policyHost(raw.removePrefix("http://").removePrefix("https://")), h)) return true
    }
    return false
}

/** `*` matches any run of characters; everything else itself. */
private fun glob(
    pattern: String,
    s: String,
): Boolean {
    var p = 0
    var i = 0
    var star = -1
    var mark = 0
    while (i < s.length) {
        when {
            p < pattern.length && pattern[p] == s[i] -> {
                p++
                i++
            }

            p < pattern.length && pattern[p] == '*' -> {
                star = p++
                mark = i
            }

            star >= 0 -> {
                p = star + 1
                i = ++mark
            }

            else -> {
                return false
            }
        }
    }
    while (p < pattern.length && pattern[p] == '*') p++
    return p == pattern.length
}

/** One proxy of an Apple `CFNetworkCopyProxiesForURL` answer, in order of preference. */
internal class CfProxy(
    val type: Type,
    val host: String?,
    val port: Int?,
    /** For [Type.AutoConfiguration]: the PAC script's URL, or the script itself. */
    val pacUrl: String? = null,
    val pacScript: String? = null,
    /** For [Type.AutoConfiguration]: the script is found by WPAD's discovery (the system's "auto discover" setting). */
    val wpad: Boolean = false,
) {
    /**
     * [Https] is CFNetwork's `kCFProxyTypeHTTPS`: a plain HTTP proxy for `https` URLs. [TlsHttp] is TLS to the proxy, a PAC
     * script's `HTTPS host:port` (Chromium's extension of the PAC grammar). [Unsupported]: a proxy a PAC script named that
     * the engine cannot use (`SOCKS4`).
     */
    enum class Type { None, Http, Https, TlsHttp, Socks, AutoConfiguration, Unsupported, Other }
}

/** What running a PAC entry gave. */
internal sealed interface PacOutcome {
    /** The script's answer, in its order. */
    class Answer(
        val proxies: List<CfProxy>,
    ) : PacOutcome

    /** The script could not be fetched or run, or gave no answer in time. */
    data object Failed : PacOutcome

    /** The script was not run, and nothing was waited for: a run of it that overran, or too many others, still go on. */
    data object NotNow : PacOutcome

    /** WPAD's discovery found no script. */
    data object NoWpad : PacOutcome
}

/**
 * [pickCfProxy] where a PAC entry is run by [runPac] and its answer picked the same way, in the order of CFNetwork's
 * list. A script that could not be fetched or run is skipped with a [warn]ing ([PAC_FAILED]), and WPAD that found no
 * script with [WPAD_NOT_FOUND]; the next entry then counts. An answer that names only proxies the engine cannot use
 * (`SOCKS4`) is skipped with [PAC_UNSUPPORTED] too, and fails closed: when no later entry decides, the lookup
 * fails with [ProxyException] instead of connecting directly, as the script asked for a proxy.
 */
internal inline fun pickCfProxyWithPac(
    proxies: List<CfProxy>,
    runPac: (CfProxy) -> PacOutcome,
    noinline warn: (String) -> Unit,
): ResolvedProxy? {
    var unsupported: CfProxy? = null
    for ((i, p) in proxies.withIndex()) {
        if (p.type != CfProxy.Type.AutoConfiguration) {
            val fixed = proxies.subList(i, proxies.size).takeWhile { it.type != CfProxy.Type.AutoConfiguration }
            // the fixed entries up to the next PAC entry: the first usable one, or "none", decides
            pickFixed(fixed)?.let { return it.proxy }
            continue
        }
        when (val outcome = runPac(p)) {
            is PacOutcome.Answer -> {
                pickFixed(outcome.proxies)?.let { return it.proxy }
                outcome.proxies.firstOrNull { it.type == CfProxy.Type.Unsupported }?.let {
                    unsupported = it
                    warn(PAC_UNSUPPORTED)
                }
            }

            PacOutcome.Failed -> {
                warn(PAC_FAILED)
            }

            PacOutcome.NotNow -> {
                warn(PAC_NOT_NOW)
            }

            PacOutcome.NoWpad -> {
                warn(WPAD_NOT_FOUND)
            }
        }
    }
    unsupported?.let { throw ProxyException("$PAC_UNSUPPORTED (${it.host}:${it.port})", null) }
    return null
}

internal const val PAC_UNSUPPORTED: String =
    "the proxy auto-configuration script answered only with proxies the engine cannot use (SOCKS4): requests " +
        "use the next proxy setting, and fail when there is none rather than connect directly"

/** What a run of fixed entries decides: a proxy, or a direct connection ("none"); null when no entry decides. */
internal class FixedPick(
    val proxy: ResolvedProxy?,
)

internal fun pickFixed(proxies: List<CfProxy>): FixedPick? {
    for (p in proxies) {
        when (p.type) {
            CfProxy.Type.None -> {
                return FixedPick(null)
            }

            CfProxy.Type.Http, CfProxy.Type.Https -> {
                if (p.host != null) return FixedPick(ResolvedProxy.http(p.host, p.port ?: 8080))
            }

            CfProxy.Type.TlsHttp -> {
                if (p.host != null) return FixedPick(ResolvedProxy.https(p.host, p.port ?: 443))
            }

            CfProxy.Type.Socks -> {
                if (p.host != null) return FixedPick(ResolvedProxy.socks5(p.host, p.port ?: 1080))
            }

            else -> {}
        }
    }
    return null
}

/**
 * The proxy to use from [proxies]: the first HTTP (plain or TLS) or SOCKS entry, null for "none" first. A PAC entry (a script not
 * run here) means a direct connection and a [warn]ing; [pickCfProxyWithPac] runs it.
 */
internal fun pickCfProxy(
    proxies: List<CfProxy>,
    warn: (String) -> Unit,
): ResolvedProxy? {
    for (p in proxies) {
        when (p.type) {
            CfProxy.Type.None -> {
                return null
            }

            CfProxy.Type.Http, CfProxy.Type.Https -> {
                if (p.host != null) return ResolvedProxy.http(p.host, p.port ?: 8080)
            }

            CfProxy.Type.TlsHttp -> {
                if (p.host != null) return ResolvedProxy.https(p.host, p.port ?: 443)
            }

            CfProxy.Type.Socks -> {
                if (p.host != null) return ResolvedProxy.socks5(p.host, p.port ?: 1080)
            }

            CfProxy.Type.AutoConfiguration -> {
                warn(PAC_WARNING)
                return null
            }

            CfProxy.Type.Unsupported, CfProxy.Type.Other -> {}
        }
    }
    return null
}

/**
 * Where the engines' resolver calls run: [ProxyResolver]s may block (a `ProxySelector`, a system API, a user's own),
 * so they get threads of `Dispatchers.IO` of their own, never `Dispatchers.Default`'s.
 */
@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
private val resolverDispatcher = Dispatchers.IO.limitedParallelism(ProxyRouting.MAX_ROUTES)

internal const val PAC_FAILED: String =
    "the system proxy settings use a proxy auto-configuration (PAC or WPAD) script that could not be fetched or run in " +
        "time: requests use the next setting, else connect directly; set engine { proxy = ... } or proxies { resolver } to choose"

/** The warning of [PacOutcome.NotNow]: an answer given with it is not kept ([ProxyRouting]), as the script may run soon. */
internal const val PAC_NOT_NOW: String =
    "the system proxy settings use a proxy auto-configuration (PAC or WPAD) script that is not run while an earlier run over " +
        "its time limit goes on: requests use the next setting, else connect directly"

/**
 * How long a lookup waits for a PAC script (WPAD's discovery, the script's download and its run): half the default
 * connect timeout, so a script that hangs falls back to the next setting before the request's own timeout. On Windows
 * it bounds the wait for WinHTTP's call ([BoundedPac]), which cannot be cancelled and ends on its own thread.
 */
internal const val PAC_TIMEOUT_MILLIS: Long = 5_000

/**
 * The `host` a PAC script's `FindProxyForURL` gets for [url]: [policyHost], so an address without brackets and in one
 * spelling, as browsers pass it (their URL parser writes it so), and a name in lower case; a browser would keep a name's
 * final dot and an IPv4-mapped address's IPv6 form, which a script's rule for the host misses.
 */
internal fun pacHost(url: Url): String = policyHost(url.host)

/**
 * Whether a PAC script fetched from [pacUrl] reaches the device out of the local network's reach: `https` (the server's
 * certificate checked; the scheme in any case) or a local `file` (`file:///…`, `file:/…`, `file://localhost/…`). A
 * plain `http` one, like WPAD's, is written by whoever answers for its host or sits on the path, and a `file` URL with a
 * host (`file://srv/share/p.pac`, the UNC form `file:////srv/…`) is fetched over SMB from that host, as spoofable on a
 * LAN: neither gets a `wss` URL whole ([pacTarget]).
 */
internal fun pacUrlIsPrivate(pacUrl: String?): Boolean {
    val colon = pacUrl?.indexOf(':') ?: return false
    if (colon < 0) return false
    val rest = pacUrl.substring(colon + 1)
    return when (pacUrl.substring(0, colon).lowercase()) {
        "https" -> {
            true
        }

        "file" -> {
            '\\' !in rest &&
                !rest.contains("%5c", ignoreCase = true) && // an encoded backslash can spell a UNC path too
                when {
                    rest.startsWith("////") -> false
                    rest.startsWith("///") -> true
                    rest.startsWith("//") -> rest.startsWith("//localhost/", ignoreCase = true)
                    else -> rest.startsWith("/")
                }
        }

        else -> {
            false
        }
    }
}

/**
 * The URI a PAC script's `FindProxyForURL` gets for [url], as Chromium builds it (net/docs/proxy.md; its URL
 * sanitizer): no user info or fragment, the host in lower case, a default port left out.
 * - `https` and `wss` (secure): the origin only, `scheme://host[:port]/`. A script can send what it is given out through
 *   `dnsResolve("<data>.attacker.example")`, and a script found by WPAD, or fetched from a plain-http PAC URL, is code
 *   from whoever controls the local network: a path or query with a token would leak (CVE-2016-3763 in Android,
 *   CVE-2016-5134 in Chrome; both have sent the origin only since 2016, and Firefox strips the path by default).
 * - `ws`: the whole WebSocket URI with its resource name (RFC 6455 section 4.1: "the URI to pass the function MUST be
 *   constructed from /host/, /port/, /resource name/, and the /secure/ flag using the definition of a WebSocket URI").
 *   Chromium and Android keep the path of plain URLs too; whoever can serve the script can read them on the wire anyway.
 * - `wss` with [fullWebSocketUrl]: the whole URI too. Callers pass it only for a script the settings name (the script
 *   itself, or a PAC URL that is `https` or local `file`, [pacUrlIsPrivate]), never for one WPAD found or one fetched over
 *   plain `http` (`proxies { pacFullWebSocketUrl }`).
 * - `http`: the origin only, `http://host[:port]/`. Chromium and Android keep an `http` URL's path (Firefox strips it);
 *   the engine gives the origin because it keeps answers per scheme, host and port, so a path could not change them.
 */
internal fun pacTarget(
    url: Url,
    fullWebSocketUrl: Boolean = false,
): String {
    val webSocket = url.protocol.name == "ws" || url.protocol.name == "wss"
    val secure = url.protocol.isSecure()
    val scheme =
        when {
            webSocket -> url.protocol.name
            secure -> "https"
            else -> "http"
        }
    val port = if (url.port == (if (secure) 443 else 80)) "" else ":${url.port}"
    val authority = uriHost(pacHost(url)) + port
    val resource =
        if (webSocket && (!secure || fullWebSocketUrl)) {
            url.requestTarget()
        } else {
            "/"
        }
    return "$scheme://$authority$resource"
}

/** What Windows' PAC evaluation gave: a proxy list as WinINet writes it, a direct connection, or no answer. */
internal sealed interface WinPacAnswer {
    class Proxies(
        val proxy: String?,
        val bypass: String?,
    ) : WinPacAnswer

    object Direct : WinPacAnswer

    /** Automatic detection (WPAD) found no script, and no script URL is set. */
    object NoWpad : WinPacAnswer

    /** A script could not be fetched or run in time. */
    object Failed : WinPacAnswer
}

/** The user's Internet settings, as WinHTTP reads them. */
internal class IeProxySettings(
    val autoDetect: Boolean,
    val autoConfigUrl: String?,
    val proxy: String?,
    val bypass: String?,
)

/**
 * The proxy Windows' settings [s] give for [url], as WinHTTP and Internet Explorer apply them: automatic detection (WPAD)
 * and a configuration script (PAC) first, run by [runPac]; when neither is set, detection found no script, or the
 * script failed (a [warn]ing for each of the last two), the fixed proxy and its bypass list.
 */
internal fun windowsProxyFor(
    s: IeProxySettings,
    url: Url,
    runPac: () -> WinPacAnswer,
    warn: (String) -> Unit,
): ResolvedProxy? {
    if (s.autoDetect || s.autoConfigUrl != null) {
        when (val a = runPac()) {
            is WinPacAnswer.Proxies -> return parseWinInetProxy(a.proxy, a.bypass, url)
            WinPacAnswer.Direct -> return null
            WinPacAnswer.NoWpad -> warn(WPAD_NOT_FOUND)
            WinPacAnswer.Failed -> warn(PAC_FAILED)
        }
    }
    return parseWinInetProxy(s.proxy, s.bypass, url)
}

internal const val WPAD_NOT_FOUND: String =
    "the system proxy settings detect the proxy automatically (WPAD), and no proxy auto-configuration script was found: " +
        "requests use the fixed proxy setting, if any, else connect directly; detection runs again after 5 minutes"

internal const val PAC_WARNING: String =
    "the system proxy settings use a proxy auto-configuration (PAC or WPAD) script, which the Kuicksilver engine does not " +
        "run: requests it does not cover with a fixed proxy connect directly; set engine { proxy = ... } or " +
        "proxies { resolver } to choose"

/**
 * The engine's [ProxyResolver] answers, kept [TTL_MILLIS] per scheme, host and port (at most [MAX_ROUTES]). An answer
 * that stands in for a PAC script not run at that moment ([PAC_NOT_NOW]) is not kept: it was had without waiting, and the
 * next request may get the script's. One that stands in for a script that overran is: were it not, each request would
 * wait for a script that is always slow.
 */
internal class ProxyRouting(
    private val config: KuicksilverEngineConfig,
    private val logger: KuicksilverLogger,
    /** Where a completed call's entry is removed from [inFlight] (tests hold it back to reach the race in [callFor]). */
    private val cleanup: kotlinx.coroutines.CoroutineDispatcher = kotlinx.coroutines.Dispatchers.Default,
    /** Test hook: runs once a lookup answered, still inside the connect timeout. */
    private val answeredForTest: (suspend () -> Unit)? = null,
    private val clock: ExpiryClock = ExpiryClock(),
) {
    private val lock = Mutex()
    private val cache = LinkedHashMap<String, Pair<ResolvedProxy?, ExpiryClock.Mark>>()
    private val inFlight = HashMap<String, kotlinx.coroutines.Deferred<Answer>>()

    /** A resolver's answer (null: direct), and whether it may be [kept][keep]. */
    private class Answer(
        val proxy: ResolvedProxy?,
        val keep: Boolean,
    )

    /** Counts the network changes (under [lock]): an answer asked for on an earlier network is not kept. */
    private var generation = 0L
    private val slots = kotlinx.coroutines.sync.Semaphore(MAX_ROUTES)
    private val warned = AtomicInt(0)
    private val noted = AtomicInt(0)

    init {
        // a `proxy` whose credentials RFC 1929 (SOCKS5) or RFC 7617 (HTTP Basic) cannot carry fails the engine's
        // creation, not each request
        val proxy = config.proxy
        if (proxy != null && proxy.type == ProxyType.SOCKS) {
            (proxy.platformProxyCredentials() ?: config.proxies.credentials)?.let { requireSocks5Password(it) }
        } else if (proxy != null && proxy.type == ProxyType.HTTP) {
            (proxy.platformProxyCredentials() ?: config.proxies.credentials)?.let { requireBasicCredentials(it) }
        }
    }

    /** The engine's `proxy` with `proxies { credentials }`, converted once (one credentials instance, so one pool route). */
    private val explicitProxy: Result<ResolvedProxy?> by lazy {
        runCatching { config.proxy?.toResolvedProxy(config.proxies.credentials) }
    }

    /** See [explicitProxy]; a proxy the engine cannot use fails every request with the same exception. */
    fun explicit(): ResolvedProxy? = explicitProxy.getOrThrow()

    /**
     * A network change: the answers kept go, the calls in flight are no longer joined (their answers, which may come
     * later, are the old network's and are not kept), and the resolver's own memory of the last network
     * ([WarningProxyResolver]) goes too.
     */
    suspend fun onNetworkChanged() {
        lock.withLock {
            cache.clear()
            inFlight.clear()
            generation++
        }
        (config.proxies.resolver as? WarningProxyResolver)?.onNetworkChanged()
    }

    suspend fun lookup(url: Url): ResolvedProxy? {
        val resolver = config.proxies.resolver
        if (resolver === ProxyResolvers.None) return null
        // a WebSocket's resource name is part of what a PAC script gets (RFC 6455 section 4.1), so of the key too
        val resource = if (url.protocol.name == "ws" || url.protocol.name == "wss") url.encodedPathAndQuery else ""
        val key = "${url.protocol.name}://${url.host}:${url.port}$resource"
        val now = clock.mark()
        val asked =
            lock.withLock {
                cache[key]?.takeIf { clock.elapsedMillis(it.second) < TTL_MILLIS }?.let { return it.first }
                generation
            }
        val answer = resolve(resolver, key, url)
        val proxy = answer.proxy
        lock.withLock {
            if (generation != asked) return proxy // the network changed meanwhile: this answer is the old one's
            if (!answer.keep) return proxy
            cache.remove(key)
            if (cache.size >= MAX_ROUTES) cache.remove(cache.keys.first()) // the oldest answer goes
            cache[key] = proxy to now
        }
        return proxy
    }

    /**
     * [resolver]'s answer for [url], bounded by the connect timeout: a platform call that hangs (a `ProxySelector` or a
     * system API waiting on the network) fails the request with [ProxyException] instead of holding it. The call runs
     * outside the request, shared by every request to the same route while it is in flight, so a hung one holds one
     * thread per route; at most [MAX_ROUTES] run at once and further routes queue for a slot within the same timeout.
     */
    @OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)
    private suspend fun resolve(
        resolver: ProxyResolver,
        key: String,
        url: Url,
    ): Answer {
        val timeout = config.connectTimeout
        // null is the timeout; waiting for a free slot counts against it too. completedWithin: an answer that came as the timeout fires is the answer, not a ProxyException
        return io.kuicksilver.tls.completedWithin(timeout) {
            answerOf(callFor(resolver, key, url), url).also { answeredForTest?.invoke() }
        }
            ?: throw ProxyException("the proxy lookup for ${url.host} took longer than the connect timeout ($timeout)", null)
    }

    /**
     * [call]'s answer. Nothing here cancels a call, so one that ends cancelled while the caller is still active was
     * cancelled by the resolver itself (its own `withTimeout`, say): a failed lookup, which must not pass for the request's
     * cancellation (as `Dns`, whose lookups are treated so too).
     */
    private suspend fun answerOf(
        call: kotlinx.coroutines.Deferred<Answer>,
        url: Url,
    ): Answer =
        try {
            call.await()
        } catch (e: CancellationException) {
            currentCoroutineContext().ensureActive()
            throw ProxyException("the proxy lookup for ${url.host} was cancelled by the resolver itself", null, e)
        }

    /**
     * The call in flight for [key], or a new one once one of the [MAX_ROUTES] slots is free (a caller queues for it). It
     * runs detached on [resolverDispatcher] and frees its slot when it completes, however long that takes. A completed call
     * is never shared: its entry leaves [inFlight] only once a coroutine of its own gets the lock, and until then a caller
     * whose cached answer had expired would get that old answer again instead of asking the resolver. The cost is at most one
     * extra resolver call per key per completion, never overlapping the one before: a caller that missed the cache while the
     * previous call completed and its answer was not cached yet asks again (and gets a newer answer); a caller that took
     * the call just before it completed still awaits it.
     */
    @OptIn(kotlinx.coroutines.DelicateCoroutinesApi::class)
    private suspend fun callFor(
        resolver: ProxyResolver,
        key: String,
        url: Url,
    ): kotlinx.coroutines.Deferred<Answer> {
        fun joinable() = inFlight[key]?.takeUnless { it.isCompleted } // a network change removed the older calls
        lock.withLock { joinable() }?.let { return it }
        slots.acquire()
        var started = false
        try {
            return lock.withLock {
                joinable() ?: kotlinx.coroutines.GlobalScope
                    .async(resolverDispatcher) {
                        if (resolver is WarningProxyResolver) {
                            var keep = true
                            val warn = { message: String ->
                                if (message == PAC_NOT_NOW) keep = false
                                warnOnce(message)
                            }
                            Answer(resolver.proxyFor(url, warn, config.proxies.pacFullWebSocketUrl), keep)
                        } else {
                            Answer(resolver.proxyFor(url), true)
                        }
                    }.also { d ->
                        started = true
                        inFlight[key] = d
                        d.invokeOnCompletion {
                            slots.release()
                            kotlinx.coroutines.GlobalScope.launch(cleanup) {
                                lock.withLock {
                                    if (inFlight[key] ===
                                        d
                                    ) {
                                        inFlight.remove(key)
                                    }
                                }
                            }
                        }
                    }
            }
        } finally {
            if (!started) slots.release() // another caller started it meanwhile, or this one was cancelled first
        }
    }

    /** Calls in flight or completed and not cleaned up yet (tests). */
    internal suspend fun inFlightSize(): Int = lock.withLock { inFlight.size }

    /**
     * Logs the first warning a built-in resolver gives, once per engine; [WPAD_NOT_FOUND] at Info instead, once too (on
     * Windows automatic detection is on by default, so a network without WPAD is the common case, not a fault). A logger
     * that throws does not fail the lookup, and with it the request.
     */
    private fun warnOnce(message: String) {
        val notFound = message == WPAD_NOT_FOUND
        if (!(if (notFound) noted else warned).compareAndSet(0, 1)) return
        val level = if (notFound) LogLevel.Info else LogLevel.Warn
        runCatching { if (logger.isEnabled(level)) logger.log(level, message, null) }
    }

    internal companion object {
        const val TTL_MILLIS: Long = 30_000
        const val MAX_ROUTES: Int = 256
    }
}
