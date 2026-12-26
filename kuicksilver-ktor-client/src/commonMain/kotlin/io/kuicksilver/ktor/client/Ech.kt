// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.KuicksilverDsl
import io.kuicksilver.ktor.client.dns.HttpsEndpoint
import io.kuicksilver.ktor.client.dns.HttpsResolution
import io.kuicksilver.tls.EchConfigList
import io.kuicksilver.tls.HostName
import io.kuicksilver.tls.TlsException
import kotlinx.coroutines.CancellationException
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi

/**
 * Encrypted Client Hello of the client engine (RFC 9849; docs/guide/engine-tls.md, "Encrypted Client Hello"); change it with
 * `tls { ech { } }` ([ClientTlsConfig.ech]). The configuration a connection offers comes from, in this order: the [configLists]
 * entry of the request's host, the `ech` parameter of the HTTPS record whose endpoint it goes to ([fromHttpsRecords], RFC
 * 9848) when it holds an ECHConfig this client can use, else none, and then GREASE ECH ([grease]). The entry goes first
 * because an unprotected DNS answer can be forged: the forger's key in it would open the server name. Over TCP and QUIC alike; a
 * connection that offers a configuration is TLS 1.3 only, whatever `tls { versions }` says (RFC 9849 section 6.1), so a
 * server with TLS 1.2 alone fails it.
 */
@KuicksilverDsl
@ExperimentalKuicksilverApi
public class EchClientConfig {
    /**
     * ECHConfigLists given out of band, by the request's host, compared as host names (without case or
     * a trailing dot; two keys for one host fail the engine's creation): every connection for that origin
     * offers it (directly, to an `Alt-Svc` alternative, and inside a proxy's CONNECT, SOCKS5 or CONNECT-UDP tunnel), also
     * when the host's HTTPS records have an `ech` of their own; those connections are TLS 1.3 only (ECH is TLS 1.3,
     * RFC 9849 section 6.1), also under the default `tls { versions = Tls12And13 }`, so a server of the host that has TLS 1.2 alone fails
     * the request instead of getting the name in the clear. Keep an entry up to date: when its key is outdated, a server that
     * still authenticates for its `public_name` answers with retry configurations, or that it has no ECH any more, and the
     * request takes one more connection (RFC 9849 section 6.1.6); without that authentication the connection fails, and the
     * record's `ech` is not tried instead. Empty by default. The engine refuses an entry when the list
     * holds no usable ECHConfig, in a build without ECH, when its key is an IP address (a ClientHello names no address, RFC
     * 6066 section 3, so there is nothing for ECH to hide), and when no request's host can equal its key (a port, a scheme, a
     * wildcard, a space, a name that is not in its A-label form `xn--...`: the engine takes no such host), with
     * IllegalArgumentException when it is created (each with its own message): a list given here never turns into GREASE
     * with the host's name in the clear. An HTTPS record's `ech` without a usable ECHConfig is different: without an
     * entry here the connection sends GREASE, as RFC 9849 section 6.1 allows. The same rules hold
     * for the entries of `proxies { tls { ech { configLists } } }` and the proxies' hosts.
     *
     * The engine builds each entry's client configuration when it is created, for the check: a `TlsException.Config` from
     * that build becomes the entry's IllegalArgumentException (its message names the host).
     */
    // read on request threads ([listFor]); safe on Kotlin/Native only because the engine's init reads its keys and entries,
    // making those views, before the engine is shared (KuicksilverEngine init)
    public var configLists: Map<String, EchConfigList> = emptyMap()

    /**
     * The [configLists] entry of [host], the keys compared as host names ([echHostKey]).
     */
    internal fun listFor(host: String): EchConfigList? {
        val key = echHostKey(host)
        // the entries view was made by the engine's init (see configLists), so several threads may read it at once
        return configLists.entries.firstOrNull { echHostKey(it.key) == key }?.value
    }

    /**
     * Send a GREASE `encrypted_client_hello` extension on every TLS connection that offers no configuration (RFC 9849
     * section 6.2.1, SHOULD), so that connections with ECH do not stand out; default true. The server's answer to it is
     * checked and ignored.
     */
    public var grease: Boolean = true

    /**
     * Use the `ech` parameter of the origin's HTTPS records (RFC 9848; [ClientNetworkConfig.httpsRecords] must look them
     * up, which happens in every discovery mode and for WebTransport sessions); default true. A host with a [configLists]
     * entry is offered the entry instead, and the rest holds for it too. Then, as RFC 9848 requires of a client that supports ECH:
     * no ClientHello goes out before the origin's SVCB resolution completed (section 5.3, MUST; within the connect timeout,
     * a resolution that fails counting as no records), and when every endpoint of the records has an `ech` parameter the
     * request never falls back to a connection without them (section 5.1, SVCB-reliant), so a failure is reported instead.
     * An endpoint whose `ech` this client cannot use is not connected to when another record of the set has one it can use,
     * unless [configLists] has an entry for the host; that other record counts also when it is for a protocol the request
     * does not use (`h2` for a WebTransport session). Records of which none fits the request's protocols are as none,
     * whatever `ech` they have (RFC 9460 section 8). In a build without ECH (a system OpenSSL) this option does nothing: the
     * records' `ech` is ignored, as by any client that is not ECH-capable.
     * A connection that offers a record's configuration is TLS 1.3 only, whatever `tls { versions }` says.
     */
    public var fromHttpsRecords: Boolean = true
}

/**
 * What one connection of a request offers for ECH, and the one retry RFC 9849 section 6.1.6 asks for after a rejection,
 * shared by every connection the request makes to the same endpoint (the QUIC and TCP sides of a race, a fallback), and by
 * none to another one, which is another server: a rejection with retry configurations makes them the offer of the next connection ("SHOULD retry the handshake with a
 * new transport connection using the retry configurations"), a rejection without usable ones disables ECH for it
 * ("securely disabled ... SHOULD retry the handshake with a new transport connection and ECH disabled"), and a connection
 * that already was such a retry is not retried again ("Clients SHOULD NOT accept "retry_config" in response to a
 * connection initiated in response to a "retry_config""). Nothing outlives the request (section 6.1.8 is a MAY).
 */
@OptIn(ExperimentalAtomicApi::class, ExperimentalKuicksilverApi::class)
internal class EchRoute(
    initial: EchConfigList?,
) {
    /**
     * One offer: [list] (null: none, GREASE as configured), [retry] whether it answers a rejection, [disabled] the retry
     * configurations a server securely disabled ECH under, when that set this offer.
     */
    class Offer(
        val list: EchConfigList?,
        val retry: Boolean,
        val disabled: EchConfigList? = null,
    )

    private val state = AtomicReference(Offer(initial?.takeIf { it.isUsable }, retry = false))

    /** What the next connection offers. */
    val offer: Offer get() = state.load()

    /**
     * A connection that offered [used] ended with [rejected]: the offer of the retry, or null when no retry follows. A
     * connection that was a retry already does not take the retry configurations it is given (section 6.1.6, "SHOULD NOT
     * accept"), but when it gets none ECH is securely disabled for it, and that answer still gets its retry with ECH off
     * (the same section's SHOULD; rv-plat13 m-2). A connection that offered no configuration, ECH off already, gets no
     * retry. A sibling connection rejected first has set the retry's offer: it is taken as is, but for ECH off, which
     * stands for a connection of the first offer only when its own rejection brought no usable retry configurations, or
     * those ECH was already disabled under. A retry that was securely disabled goes on with ECH off whatever a sibling
     * set. So every connection of the first offer has at most one retry with retry
     * configurations and one with ECH off, never a chain.
     */
    fun rejected(
        used: Offer,
        rejected: TlsException.EchRejected,
    ): Offer? {
        if (used.list == null) return null
        val offered = rejected.retryConfigs?.takeIf { it.isUsable }
        if (used.retry && offered != null) return null
        if (used.retry) {
            val off = Offer(null, retry = true, disabled = used.list)
            state.compareAndSet(used, off) // else a sibling's offer stays for the others: this answer is for this one alone
            return off
        }
        return afterFirstOffer(offered)
    }

    /** The offer after the rejection of a connection of the first offer that brought [offered] (null: nothing usable). */
    private fun afterFirstOffer(offered: EchConfigList?): Offer {
        while (true) {
            val now = state.load()
            val ownFirst = now.list == null && offered != null && offered != now.disabled
            if (now.retry && !ownFirst) return now
            val next = Offer(offered, retry = true)
            if (state.compareAndSet(now, next)) return next
        }
    }

    /**
     * A 0-RTT connection's rejection reached the request on it (the server ignored the early data, RFC 9849 section 6.1,
     * rule 7): the offer the request goes once more with, or null for none. A connection of the first offer goes on as
     * [rejected] says (its own retry configurations, or what a sibling already set). One that offered a retry's
     * configuration ([offeredRetry]) goes on only with ECH off, when its rejection securely disabled ECH (section 6.1.6, as
     * [rejected]; the connection's end may have moved the route there first), never with a third offer of a configuration.
     * The request's next connection reads [offer] again: a sibling of the first offer rejected in between, with retry
     * configurations ECH was not disabled under, has then set those, and the request takes them before it ends with ECH
     * off (one connection more; the name is not sent in the clear by it).
     */
    fun earlyRejected(
        offeredRetry: Boolean,
        rejected: TlsException.EchRejected,
    ): Offer? {
        val current = offer
        if (!offeredRetry) {
            if (current.list == null && !current.retry) return current // this request has no configuration to retry for
            return afterFirstOffer(rejected.retryConfigs?.takeIf { it.isUsable })
        }
        if (!current.retry) return null
        if (current.list == null) return current
        // the request's next connection takes the route's offer, so ECH off has to be that
        rejected(current, rejected) ?: return null
        return offer.takeIf { it.list == null }
    }
}

/**
 * The ECH routes of one request's HTTPS record endpoints ([of]), for a host without a configured list: one per target and `ech` value, so the QUIC and TCP sides
 * of one record share a route (one retry for both), while two records for the same host and port with different `ech`
 * values each offer their own configuration. [configured] is the [EchClientConfig.configLists] entry of the request's
 * host. Used by one request's coroutine only.
 */
internal class EchRoutesOfEndpoints(
    private val configured: EchConfigList? = null,
) {
    private val routes = HashMap<String, EchRoute>()

    /**
     * The route of [e], made on first use; null when its connections take the request's own route for that target
     * (`RequestDns.echRoute`), which offers [configured], else nothing: for every endpoint when there is a configured list,
     * and else for one without an `ech` this client can use. This is the one place that orders the two sources: [configured]
     * goes before a record's list, whose source, a DNS answer, may be forged (RFC 9849 section 10.2). The record's list is
     * not a second try either: a rejection of [configured] is answered as [EchRoute.rejected] says.
     */
    fun of(e: HttpsEndpoint?): EchRoute? {
        if (configured != null) return null
        val list = usable(e) ?: return null
        val key = "${e?.host}:${e?.port}|${kotlin.io.encoding.Base64.encode(list.bytes)}"
        return routes.getOrPut(key) { EchRoute(list) }
    }

    /**
     * The endpoints of [set] that connections may go to: all of them, except that when a record of the set has a usable
     * `ech` ([HttpsResolution.Endpoints.echUsable]: any record this client can read, also one for a protocol this call does not
     * use), or one
     * of [beside], a set it has to be consistent with, an endpoint whose own `ech` cannot be used is left out while
     * nothing [configured] would be offered to it. RFC 9849 section 6.1 has such a connection send GREASE; the set's
     * publisher offers ECH this client can use, so it is not reached without it. Without a usable `ech` in either set
     * nothing is left out.
     */
    fun permitted(
        set: HttpsResolution.Endpoints,
        beside: HttpsResolution.Endpoints? = null,
    ): List<HttpsEndpoint> {
        val candidates = set.candidates
        if (configured != null || (!set.echUsable && beside?.echUsable != true)) return candidates
        return candidates.filterNot { it.ech != null && usable(it) == null }
    }

    private fun usable(e: HttpsEndpoint?): EchConfigList? = e?.ech?.let { parsedEch(it) }
}

/**
 * The ECH rejection in [e]'s causes (a QUIC connection closes with it as the cause, `CRYPTO_ERROR` 0x179), or null. One
 * under a [ProxyTlsException] is the proxy hop's, never the origin's: it is not looked for there.
 */
@OptIn(ExperimentalKuicksilverApi::class)
internal fun echRejectionIn(e: Throwable?): TlsException.EchRejected? {
    var c = e
    var depth = 0
    while (c != null && depth++ < 16) {
        if (c is TlsException.EchRejected) return c
        if (c is ProxyTlsException) return null
        c = c.cause
    }
    return null
}

/**
 * [connect] with [route]'s offer, and once more with the retry's offer when the server rejected ECH (RFC 9849 section
 * 6.1.6), to the addresses of the request's resolution, which the section allows ("clients can reuse the same server IP
 * address"), never to one a new lookup returned: over HTTP/3 [connect] goes to the address the rejected connection went
 * to, over TCP it races those addresses again. A rejection [EchRoute.rejected] gives no retry for is the failure: at most
 * a retry with the retry configurations and, when that one is securely disabled, one with ECH off (three connections).
 */
@OptIn(ExperimentalKuicksilverApi::class)
internal suspend fun <T> withEchRetry(
    route: EchRoute,
    connect: suspend (EchRoute.Offer) -> T,
): T {
    var offer = route.offer
    while (true) {
        try {
            return connect(offer)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            val rejected = echRejectionIn(e) ?: throw e
            // bounded by rejected: an offer of retry configurations comes from a first offer only, and ECH off ends it
            offer = route.rejected(offer, rejected) ?: throw e
        }
    }
}

/**
 * The refusals of [EchClientConfig.configLists] when the engine is created, IllegalArgumentException each: a key no host
 * equals or that is an IP address ([hostOfEchKey]), two keys for one host, and an entry [build] does not take (a list without a usable ECHConfig, a
 * build without ECH), which makes the TLS configuration that would offer it to the host. [outer]: the block around `tls`.
 */
@OptIn(ExperimentalKuicksilverApi::class)
internal fun EchClientConfig.checkConfigLists(
    outer: String? = null,
    build: (host: String, list: EchConfigList) -> Unit,
) {
    val path = "tls { ech { configLists } }".let { if (outer == null) it else "$outer { $it }" }
    val hosts =
        configLists.entries.map { (key, list) ->
            try {
                Triple(key, hostOfEchKey(key), list)
            } catch (e: Exception) {
                throw IllegalArgumentException("$path[\"$key\"]: this key cannot be used: ${e.message}", e)
            }
        }
    hosts.groupBy { it.second }.values.firstOrNull { it.size > 1 }?.let { same ->
        throw IllegalArgumentException("$path: ${same.joinToString { it.first }} name one host (${same.first().second})")
    }
    for ((key, host, list) in hosts) {
        try {
            build(host, list)
        } catch (e: TlsException.Config) {
            throw IllegalArgumentException("$path[\"$key\"]: ${e.message}", e)
        }
    }
}

/**
 * The host [key] stands for, as [echHostKey] compares it, when a connection can go to such a host: one the engine takes in
 * a URL ([requireOneReading]) and the TLS layer as a server name that ECH can hide, so no IP address (RFC 6066 section 3:
 * "Literal IPv4 and IPv6 addresses are not permitted in "HostName""). Fails, saying why, for any other.
 */
@OptIn(ExperimentalKuicksilverApi::class)
private fun hostOfEchKey(key: String): String {
    require("://" !in key && '/' !in key) { "it is a URL; give the host alone" }
    require('*' !in key) { "an entry is for one host, not for a wildcard" }
    val host = echHostKey(key)
    require(host.isNotEmpty()) { "it is empty" }
    // one colon is no IPv6 literal; a bracketed one is followed by its port
    require(host.count { it == ':' } != 1 && "]:" !in host) { "it names a port; an entry is for the host on every port" }
    require(parseIpLiteral(host) == null) { "it is an IP address; ECH hides a host name, and a ClientHello names no address" }
    require(echHostKey(host) == host) { "it is not a host name" }
    requireOneReading(host)
    HostName.normalize(host)
    return host
}

/** [host] as [EchClientConfig.configLists] compares it. */
internal fun echHostKey(host: String): String =
    host
        .lowercase()
        .removeSuffix(".")
        .removePrefix("[")
        .removeSuffix("]")

/**
 * Whether the TLS library of this build has ECH (a system OpenSSL has none), asked with a list every build with ECH can use:
 * the example of RFC 9848 section 3, figure 1. RFC 9848 section 5.1 binds "ECH-capable" clients only.
 */
internal val echInBuild: Boolean by lazy {
    parsedEch(
        kotlin.io.encoding.Base64
            .decode(RFC9848_FIGURE_1),
    ) != null
}

private const val RFC9848_FIGURE_1 =
    "AEj+DQBEAQAgACAdd+scUi0IYFsXnUIU7ko2Nd9+F8M26pAGZVpz/KrWPgAEAAEAAWQVZWNoLXNpdGVzLmV4YW1wbGUubmV0AAA="
