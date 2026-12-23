// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.HttpClient
import io.ktor.http.URLProtocol
import io.ktor.http.Url
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.WebTransportSession
import io.kuicksilver.http3.http3Request
import io.kuicksilver.ktor.network.checkSentField

/**
 * Opens a WebTransport session (draft-ietf-webtrans-http3-17) to [urlString], an `https` URL. Sessions share the
 * engine's pooled HTTP/3 connection to the URL's host and port with each other and with requests (RFC 9114 section 3.3:
 * one connection per address and port), as long as the server allows it: with WebTransport flow control on both sides
 * (draft-17 section 5.1) a connection carries up to `http3 { webTransport { maxSessionsPerConnection } }` sessions (4 by default)
 * and as many as the server accepts (section 5.2: a session it refuses with H3_REQUEST_REJECTED is opened again on
 * another connection to the same server, which the next sessions share too, unless none of this client's sessions was on
 * the refusing connection: that is the server's rate, and the refusal is thrown as
 * [io.kuicksilver.http3.Http3Exception.RequestNotProcessed]); without flow control a connection carries
 * one session, and each further one gets a connection of its own. A pooled connection that is not WebTransport-capable
 * (opened for requests without WebTransport's SETTINGS and `reset_stream_at`) is replaced by one that is, which carries
 * the origin's requests from then on; the old one finishes its requests and closes. A connection stays open while a
 * session or a request uses it, and then idles as any pooled connection does; an extra connection a server's limit
 * made closes with its last session. [protocols] are offered in `WT-Available-Protocols`; [headers] go with the CONNECT
 * (an `origin`, for a server that checks it).
 *
 * The engine's `connectTimeout` bounds the connection's setup ([io.ktor.client.network.sockets.ConnectTimeoutException]);
 * then the server's SETTINGS and its answer to the CONNECT are waited for up to ten seconds each. With
 * `network { httpsRecords }` the origin's HTTPS records are resolved first (RFC 9848 section 5.3: no ClientHello before
 * that): the resolution and the endpoints' connections share twice `connectTimeout`, each endpoint at most one, and the
 * origin, tried after them, gets one of its own (RFC 9460 section 3). So a setup takes at most twice `connectTimeout`,
 * then one for the origin's connections, then twenty seconds for each connection the session tries (one, plus up to
 * two after a refusal the server did not process and two after a connection that ended as the session joined it);
 * when every endpoint has `ech` there is no origin. A server without
 * WebTransport fails with [io.kuicksilver.http3.Http3Exception.Settings], a refusal with
 * [io.kuicksilver.http3.Http3Exception.ConnectRejected] (a 429 too: the server's own rate limit, section 5.2, is the
 * application's to handle); there is no fallback to HTTP/1.1 or HTTP/2, which carry no WebTransport here. When the
 * connection is lost, every session on it ends with the connection's reason ([WebTransportSession.closed]). Needs the
 * Kuicksilver engine (IllegalStateException otherwise) and an open client (IllegalStateException after `close()`).
 *
 * Refused with UnsupportedOperationException: under `http3 { enabled = false }`, while
 * `http3 { allowed }` returns false (read once per call; one that throws allows it), and when a proxy applies to the URL (WebTransport runs over UDP, which an HTTP proxy does not carry) unless
 * `http3 { webTransport { proxyPolicy } }` asks to connect directly. At most `http3 { webTransport { maxSessions } }`
 * (64) sessions are open at once on the client; one more fails at once with IllegalStateException.
 *
 * The connection goes to the endpoints of the origin's HTTPS records first, when `network { httpsRecords }` looks them
 * up (those whose ALPN set has `h3`, in priority order, the next when one cannot be connected to; TLS, `:authority` and
 * the certificate check still name the origin, RFC 9460 section 9.1), then to the URL's host and port, unless every
 * endpoint has `ech` (RFC 9848 section 5.1); without records straight to the URL's host and port. Alt-Svc is not
 * consulted, and the CONNECT never goes in 0-RTT. The resolved addresses of each are tried in order within its connect
 * timeout. Closing the client ends the sessions
 * still open with their connections, without a close capsule; `HttpClient.closeHttp3Connections()` sends each open
 * session WT_DRAIN_SESSION and its connection a GOAWAY, asking the server to wind it down. A session still being set up
 * when it runs is drained as soon as it opens, or, when its CONNECT had not gone out yet, the call fails with
 * IllegalStateException naming `closeHttp3Connections()`.
 */
@ExperimentalKuicksilverApi
public suspend fun HttpClient.webTransport(
    urlString: String,
    protocols: List<String> = emptyList(),
    headers: Http3Headers = Http3Headers.Empty,
): WebTransportSession {
    val engine =
        engine as? KuicksilverEngine
            ?: throw IllegalStateException("webTransport needs the Kuicksilver engine, not ${engine::class.simpleName}")
    val url = Url(urlString)
    require(url.protocol == URLProtocol.HTTPS) { "WebTransport needs an https URL, not ${url.protocol.name}" }
    for ((name, value) in headers.fields) checkSentField(name, value, engine.config.allowNonAsciiFieldValues)
    if (!engine.config.http3.enabled) {
        throw UnsupportedOperationException("WebTransport needs HTTP/3, which http3 { enabled = false } turns off")
    }
    // the kill switch, as for H3Only requests: WebTransport has no TCP fallback, so it fails before any connection
    if (!engine.http3Allowed()) throw UnsupportedOperationException("WebTransport needs HTTP/3, which http3 { allowed } turns off")
    // as every request's route: a host platforms read differently goes nowhere, and the network is looked at first (a
    // throwing networkId fails the session, as it fails an HTTP/3 request; a throwing AltSvcStore does not: the session
    // reads no Alt-Svc); a session HTTP/3 is off for never reads the network
    requireOneReading(url.host)
    try {
        engine.checkNetwork()
    } catch (_: AltSvcStoreBehindException) {
        // the engine's own state took the network; only the store is behind, which the session does not use
    }
    val policy = engine.config.http3.webTransport.proxyPolicy
    val viaConnectUdp =
        engine.config.proxies.connectUdp
            ?.applies
            ?.invoke(url) == true
    val bypassUdp = policy == WebTransportProxyPolicy.BypassConnectUdpProxy || policy == WebTransportProxyPolicy.BypassAll
    val bypassHttp = policy == WebTransportProxyPolicy.BypassHttpProxy || policy == WebTransportProxyPolicy.BypassAll
    if (viaConnectUdp && !bypassUdp) {
        throw UnsupportedOperationException(
            "WebTransport does not go through the CONNECT-UDP proxy that applies to ${url.host}: exempt the host with its " +
                "applies, or set http3 { webTransport { proxyPolicy = WebTransportProxyPolicy.BypassConnectUdpProxy } } to connect directly",
        )
    }
    if (!bypassHttp && engine.effectiveProxyFor(url) != null) {
        throw UnsupportedOperationException(
            "WebTransport runs over UDP and cannot go through the proxy that applies to ${url.host}: exempt the host from the " +
                "proxy (the proxy's bypass list), configure no proxy for it, or set " +
                "http3 { webTransport { proxyPolicy = WebTransportProxyPolicy.BypassHttpProxy } } " +
                "to connect directly",
        )
    }
    val authority = url.wireAuthority() // an IPv6 literal in brackets, without its zone (wireHost)
    val request = http3Request("CONNECT", authority, url.requestTarget()) { this.headers = headers }
    // through the origin's HTTPS records when they are looked up, as a request (RFC 9848 section 5.3)
    return engine.webTransportSession(url, request, protocols)
}

/**
 * The proxy that applies to [url], or null for a direct connection: the one a request to [url] would go through, so
 * WebTransport refuses exactly the URLs a request sends through a proxy.
 */
internal suspend fun KuicksilverEngine.effectiveProxyFor(url: Url): ResolvedProxy? = proxyFor(url)
