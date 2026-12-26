// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.plugins.HttpTimeoutCapability
import io.ktor.client.plugins.HttpTimeoutConfig
import io.ktor.client.plugins.sse.SSECapability
import io.ktor.client.plugins.websocket.WEBSOCKETS_KEY
import io.ktor.client.request.HttpRequestData
import io.ktor.http.HttpHeaders
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.availableForRead
import io.kuicksilver.io.keptCause
import io.kuicksilver.ktor.network.MAX_CAUSE_DEPTH
import io.kuicksilver.tls.TlsConfig
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.TrustConfig
import io.kuicksilver.tls.tlsConfig
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.Source
import kotlin.time.Duration.Companion.milliseconds

/**
 * Connect timeout of a request: `HttpTimeout`'s, else the engine's; while a [ConnectBudget] runs for it
 * ([ConnectBudgetKey]: an attempt at an endpoint of the HTTPS records), no more than what is left of that budget.
 */
internal fun HttpRequestData.connectTimeoutMillis(config: KuicksilverEngineConfig): Long {
    val base = baseConnectTimeoutMillis(config)
    val budget = attributes.getOrNull(ConnectBudgetKey) ?: return base
    return minOf(base, budget.forWait().ceilMillis().coerceAtLeast(1))
}

/**
 * Whole milliseconds no shorter than this: a timer set from a budget so never fires before the budget's deadline.
 * Truncated, a setup timeout fired up to 1 ms early, so a records phase was not yet spent when its endpoint's attempt
 * timed out with all that was left, and the next endpoint started with more than ct left of it (hosted CI 2026-12-18).
 */
internal fun kotlin.time.Duration.ceilMillis(): Long {
    val ns = inWholeNanoseconds
    return if (ns <= 0) ns / 1_000_000 else (ns - 1) / 1_000_000 + 1
}

/**
 * The connect timeout a timeout of this call names, the one owner of that rule (rv-plat13 m-3): the ct the call was
 * given, or the budget it was cut to ([ConnectBudget.named]: an endpoint's attempt capped late in its records phase).
 * Never what is left at the moment the timeout fires, nor another call's ct.
 */
internal fun HttpRequestData.namedConnectTimeoutMillis(config: KuicksilverEngineConfig): Long =
    attributes
        .getOrNull(ConnectBudgetKey)
        ?.named
        ?.inWholeMilliseconds
        ?.coerceAtLeast(1) ?: baseConnectTimeoutMillis(config)

/** [connectTimeoutMillis] without a budget's cap: the connect timeout the request was given (ct). */
internal fun HttpRequestData.baseConnectTimeoutMillis(config: KuicksilverEngineConfig): Long =
    getCapabilityOrNull(HttpTimeoutCapability)?.connectTimeoutMillis?.takeIf { it != HttpTimeoutConfig.INFINITE_TIMEOUT_MS }
        ?: config.connectTimeout.inWholeMilliseconds

/**
 * The connect time of one phase of a call (docs/spec/endpoint-selection.md, Budgets): the records phase, one endpoint's
 * attempt, or the origin's attempt. Every wait of the phase reads it, so none can outlast it: the resolution, the ECH or
 * secure-DNS wait, each connection setup (a race's sides, the TCP fallback, the ECH retry, the pool's repeats, a setup
 * another call joins), the SETTINGS wait and a WebTransport session's setup.
 *
 * [connectTimeout] is the call's ct. A phase with a deadline ends there; one without ([origin]) gives every wait a full
 * ct. [capped]: the budget was made shorter than ct by more than [CAP_SLACK] (an endpoint's attempt late in the records
 * phase), so a timeout under it says nothing about the endpoint, which is not marked broken for it (a design rule of
 * this project, after Chromium's: a mark says HTTP/3 failed where another path worked).
 */
internal class ConnectBudget private constructor(
    val connectTimeout: kotlin.time.Duration,
    private val deadline: kotlin.time.ComparableTimeMark?,
    val capped: Boolean,
    /** What a timeout under this budget names ([namedConnectTimeoutMillis]): ct, or the cut budget of a capped attempt. */
    val named: kotlin.time.Duration = connectTimeout,
    /** The clock of [deadline]: the engine's ([time]). */
    private val clock: kotlin.time.TimeSource.WithComparableMarks,
) {
    /** What is left of the phase (a full ct when it has no deadline). */
    fun left(): kotlin.time.Duration = deadline?.let { -it.elapsedNow() } ?: connectTimeout

    /** What one wait of the phase may take: ct, or what is left of the phase when that is less (never negative). */
    fun forWait(): kotlin.time.Duration = minOf(connectTimeout, left()).coerceAtLeast(kotlin.time.Duration.ZERO)

    /** Nothing is left: no further attempt of the phase starts. */
    fun spent(): Boolean = !left().isPositive()

    /**
     * An endpoint's attempt made when the phase has [left] ends with the phase (it gets what is left, no more than ct): a
     * timeout of it is the phase running out, as much as a phase found [spent] before an endpoint is. [left] is the one
     * reading the attempt is made of too ([attempt]), so the two cannot disagree.
     */
    fun endsWithPhase(left: kotlin.time.Duration): Boolean = deadline != null && left <= connectTimeout

    /** One endpoint's attempt within this phase: ct from now, or what is left of the phase, [capped] when that is less. */
    fun attempt(): ConnectBudget = attempt(left())

    /** [attempt] when the phase has [left]: one reading of the clock for the attempt and [endsWithPhase]. */
    fun attempt(left: kotlin.time.Duration): ConnectBudget = attempt(clock, connectTimeout, left)

    companion object {
        /** How much shorter than ct a budget must be to be [capped]: less is the overhead between two attempts. */
        val CAP_SLACK = 50.milliseconds

        /** An endpoint's attempt when [left] is what its phase has left: ct from now, or [left], [capped] when that is less. */
        fun attempt(
            clock: kotlin.time.TimeSource.WithComparableMarks,
            connectTimeout: kotlin.time.Duration,
            left: kotlin.time.Duration,
        ): ConnectBudget =
            ConnectBudget(
                connectTimeout,
                clock.markNow() + minOf(connectTimeout, left),
                // a few ms short of ct is overhead (the previous endpoint spent its full ct), not a cap (rv-plat12 m-D)
                capped = left < connectTimeout - CAP_SLACK,
                named = if (left < connectTimeout - CAP_SLACK) left.coerceAtLeast(kotlin.time.Duration.ZERO) else connectTimeout,
                clock = clock,
            )

        /**
         * The rest of a budget the call already has ([named] carried over): a setup of its own by its own deadline, after
         * the setup it joined was abandoned, or a WebTransport session's new main connection. [capped] as [attempt]'s (a
         * short remainder says nothing about the endpoint), but a timeout under it names what the call was given.
         */
        fun remainder(
            clock: kotlin.time.TimeSource.WithComparableMarks,
            connectTimeout: kotlin.time.Duration,
            left: kotlin.time.Duration,
            named: kotlin.time.Duration,
        ): ConnectBudget =
            ConnectBudget(
                connectTimeout,
                clock.markNow() + minOf(connectTimeout, left),
                capped = left < connectTimeout - CAP_SLACK,
                named = named,
                clock = clock,
            )

        /** The records phase: the resolution and every endpoint's attempt share twice the connect timeout. */
        fun recordsPhase(
            clock: kotlin.time.TimeSource.WithComparableMarks,
            connectTimeout: kotlin.time.Duration,
        ): ConnectBudget = ConnectBudget(connectTimeout, clock.markNow() + connectTimeout * 2, capped = false, clock = clock)

        /** The origin's attempt after the records phase (RFC 9460 section 3: never starved): a full ct for each wait. */
        fun origin(
            clock: kotlin.time.TimeSource.WithComparableMarks,
            connectTimeout: kotlin.time.Duration,
        ): ConnectBudget = ConnectBudget(connectTimeout, null, capped = false, clock = clock)
    }
}

/**
 * The [ConnectBudget] of the attempt that runs now for the request (an endpoint of its HTTPS records): its connections
 * read it ([connectTimeoutMillis]), and its failures say whether they ran under a [ConnectBudget.capped] budget. None:
 * the request's own connect timeout for each connection.
 */
internal val ConnectBudgetKey: io.ktor.util.AttributeKey<ConnectBudget> =
    io.ktor.util.AttributeKey("io.kuicksilver.ktor.client.ConnectBudget")

/**
 * Set while the request may only go on a connection that is open: its origin's HTTPS records are not known, and a client that
 * offers ECH from them, or takes them from a protected source, sets up none before they are (RFC 9848 section 5.3, RFC 9460
 * section 3.1). Where a pool would connect, [NoOpenConnection] is thrown instead.
 */
internal val OpenConnectionOnlyKey: io.ktor.util.AttributeKey<Unit> =
    io.ktor.util.AttributeKey("io.kuicksilver.ktor.client.OpenConnectionOnly")

/** A request under [OpenConnectionOnlyKey] needs a new connection: it did not go out, or may go again. */
internal class NoOpenConnection : Exception("no open connection takes the request")

/**
 * Set once the call repeated a request that went out and failed before its response (h3Alone moving on to the next
 * endpoint, or HTTP/3's fallback to TCP): RFC 9110 section 9.2.2, "A client SHOULD NOT automatically retry a failed
 * automatic retry", so a later failure of a request that went out is the call's. A new one per call (execute removes
 * the one a redirect or a retry copied).
 */
internal val SentRepeatKey: io.ktor.util.AttributeKey<Unit> = io.ktor.util.AttributeKey("io.kuicksilver.ktor.client.SentRepeat")

/**
 * The one owner of the call's repeat count: counts a repeat in the call's `ProtocolDiagnostics.attempts` and returns its
 * number there, the `retry` event's attempt, so every layer (the engine, the HTTP/1.1 and HTTP/2 pool, the HTTP/3 pool)
 * numbers it the same (rv-plat12 n3); [layer], the layer's own number, when the call has no diagnostics.
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal fun io.ktor.client.request.HttpRequestData.countRepeat(layer: Int): Int {
    val d = attributes.getOrNull(KuicksilverDiagnosticsKey) ?: return layer
    d.attempts++
    return d.attempts
}

/**
 * The one owner of the rule "at most one automatic repeat of a request that went out, per call" (RFC 9110 section
 * 9.2.2: only an idempotent request whose body can be sent again, and "A client SHOULD NOT automatically retry a failed
 * automatic retry"): true, and the call's repeat claimed ([SentRepeatKey]), when the request may go again; false when it
 * is not idempotent, its body cannot be sent again ([replayable]) or the call repeated one already. Every layer that
 * sends again a request the server may have processed asks here: the engine (an endpoint's lost request, HTTP/3's
 * fallback to TCP, an HTTP/2 preface miss), the HTTP/1.1 stale-connection retry and HTTP/2's HTTP_1_1_REQUIRED after a
 * loss. A request the server did not process (RFC 9113 section 8.7, RFC 9114 section 4.1.1) goes again without it.
 */
internal fun io.ktor.client.request.HttpRequestData.claimSentRepeat(replayable: Boolean): Boolean {
    if (!method.isIdempotent() || !replayable || attributes.contains(SentRepeatKey)) return false
    attributes.put(SentRepeatKey, Unit)
    return true
}

/**
 * Set by the HTTP/2 exchange when the request's connection came up over TCP and TLS but the server's preface never came
 * within the connect budget (RFC 9113 section 3.4), the failure a ConnectTimeoutException: the connection was not set up,
 * so an endpoint of the HTTPS records is left for the next one (KuicksilverEngine.prefaceMissed). Read once, then removed.
 */
internal val H2PrefaceMissedKey: io.ktor.util.AttributeKey<Unit> = io.ktor.util.AttributeKey("io.kuicksilver.ktor.client.H2PrefaceMissed")

/**
 * Set by the HTTP/1.1 pool when the server did not process an HTTP/2 request (REFUSED_STREAM, GOAWAY above its stream:
 * RFC 9113 section 8.7) after the pool's repeats, or when the request was never sent: the wait for the server's preface
 * ended before it got its stream or before its HEADERS left (the failure is then a ConnectTimeoutException), or the
 * connection of a repeat after such a failure could not be set up. The server's refusal of this client's credentials never
 * sets it. An endpoint of the HTTPS records is left for the next one, as RR over HTTP/3, at no cost to the call's one
 * repeat of a request that went out. Read once, then removed.
 */
internal val H2NotProcessedKey: io.ktor.util.AttributeKey<Unit> = io.ktor.util.AttributeKey("io.kuicksilver.ktor.client.H2NotProcessed")

/** Whether the attempt that runs now for the request has a [ConnectBudget.capped] budget. */
internal fun HttpRequestData.budgetCapped(): Boolean = attributes.getOrNull(ConnectBudgetKey)?.capped == true

/**
 * Whether [this] failure says only that a setup ran out of time: the connect timeout ([io.ktor.client.network.sockets.ConnectTimeoutException]),
 * or QUIC's handshake timeout, anywhere in its causes. Under a [ConnectBudget.capped] budget such a failure is the
 * budget's, not the endpoint's, and marks nothing (the engine's mark rule, docs/spec/endpoint-selection.md, "Mark": a
 * mark says HTTP/3 failed where another path worked; RFC 7838 defines no marks).
 */
internal fun Throwable.isSetupTimeout(): Boolean =
    generateSequence(this) { it.cause }.any {
        it is io.ktor.client.network.sockets.ConnectTimeoutException ||
            (it is io.kuicksilver.quic.QuicException.ConnectionLost.Timeout && it.kind == io.kuicksilver.quic.TimeoutKind.Handshake)
    }

/**
 * A setup whose race made no connection within its budget; [capped]: that budget was capped ([ConnectBudget.capped]). It
 * is the cause of the setup's connect timeout, so the cap goes with the failure to every call that takes it (a joiner
 * of the setup, rv-plat14 MINOR-1): [ranUnderCap].
 */
internal class SetupTimedOut(
    val capped: Boolean,
) : Exception("no QUIC connection within the connect timeout")

/** Whether this failure is a setup timeout that ran under a capped budget, its own call's or another's it joined. */
internal fun Throwable.ranUnderCap(): Boolean =
    generateSequence(this) { it.cause }.take(MAX_CAUSE_DEPTH).any {
        it is SetupTimedOut &&
            it.capped
    }

/**
 * Whether [failure] is only a timeout ([isSetupTimeout]) under a capped budget, [capped] (the call's own) or the one of a
 * setup it joined ([ranUnderCap]): it says nothing about the endpoint, which is not marked broken for it. The one rule of
 * h3Alone's and the race's marks.
 */
internal fun timeoutUnderCap(
    failure: Throwable,
    capped: Boolean,
): Boolean = failure.isSetupTimeout() && (capped || failure.ranUnderCap())

/** Whether [failure] ran under a capped budget ([budgetCapped], or a joined setup's) and is only its timeout: no broken mark. */
internal fun HttpRequestData.timedOutUnderCap(failure: Throwable): Boolean = timeoutUnderCap(failure, budgetCapped())

/**
 * Ktor's `ConnectTimeoutException` for [this] request, naming [millis], the connect timeout the engine applied
 * ([connectTimeoutMillis]). Ktor's own `ConnectTimeoutException(request, cause)` reads `HttpTimeout`'s alone, so with only
 * the engine's `connectTimeout` set its message said `connect_timeout=unknown ms`. The message is Ktor's form, [what]
 * then the request's URL and the timeout: `Connect timeout has expired [url=..., connect_timeout=... ms]`; a WebSocket
 * whose handshake was not answered in time says so in [what].
 */
internal fun HttpRequestData.connectTimeoutException(
    millis: Long?,
    cause: Throwable?,
    what: String = "Connect timeout has expired",
): io.ktor.client.network.sockets.ConnectTimeoutException =
    io.ktor.client.network.sockets
        .ConnectTimeoutException("$what [url=$url, connect_timeout=${millis ?: "unknown"} ms]", cause)

/**
 * Ktor's `SocketTimeoutException` for [this] request, naming [millis], the socket timeout that fired
 * ([socketTimeoutMillis]). Ktor's own `SocketTimeoutException(request, cause)` reads `HttpTimeout`'s alone, so with only
 * the engine's `socketTimeout` its message said `socket_timeout=unknown`. The message is Ktor's form:
 * `Socket timeout has expired [url=..., socket_timeout=...] ms`.
 */
internal fun HttpRequestData.socketTimeoutException(
    millis: Long?,
    cause: Throwable?,
): io.ktor.client.network.sockets.SocketTimeoutException =
    io.ktor.client.network.sockets
        .SocketTimeoutException("Socket timeout has expired [url=$url, socket_timeout=${millis ?: "unknown"}] ms", cause)

/**
 * [connectTimeoutException] naming [namedConnectTimeoutMillis], the one formatter of a call's connect timeout (rv-plat13
 * m-3): every timeout of a call names the value it was given, its ct or the budget it was cut to.
 */
internal fun HttpRequestData.connectTimeoutException(
    config: KuicksilverEngineConfig,
    cause: Throwable?,
    what: String = "Connect timeout has expired",
): io.ktor.client.network.sockets.ConnectTimeoutException = connectTimeoutException(namedConnectTimeoutMillis(config), cause, what)

/**
 * [HttpRequestData.connectTimeoutException]'s `what` for a connect timeout spent waiting before any address was tried
 * ([stage]): a full pool or a lookup that never answered is not taken for a dead network. Ktor's text for any other.
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal fun connectTimeoutWhat(stage: ConnectStage?): String =
    when (stage) {
        ConnectStage.PoolWait -> {
            "Connect timeout has expired waiting for a free connection to the route (every one of pool { maxConnectionsPerRoute } " +
                "was in use: a response body not read to its end or closed holds its connection)"
        }

        ConnectStage.H2DialWait -> {
            "Connect timeout has expired waiting for another request's HTTP/2 connect to the route"
        }

        ConnectStage.NameLookup -> {
            "Connect timeout has expired in the name lookup of the host"
        }

        else -> {
            "Connect timeout has expired"
        }
    }

/** [HttpRequestData.connectTimeoutException]'s `what` for a WebSocket not connected within the connect timeout. */
internal const val WEBSOCKET_NOT_CONNECTED = "The WebSocket was not connected within the connect timeout"

/** Request timeout of a request (`HttpTimeout`'s, which the plugin enforces itself), null for none. */
internal fun HttpRequestData.requestTimeoutMillis(): Long? =
    getCapabilityOrNull(HttpTimeoutCapability)?.requestTimeoutMillis?.takeIf { it != HttpTimeoutConfig.INFINITE_TIMEOUT_MS }

/**
 * The socket (inactivity) timeout `HttpTimeout` set for a request, null for none: what a WebSocket session keeps after its
 * opening handshake (the engine's `socketTimeout` never applies there). The request timeout itself belongs to the
 * `HttpTimeout` plugin.
 */
internal fun HttpRequestData.explicitSocketTimeoutMillis(): Long? =
    getCapabilityOrNull(HttpTimeoutCapability)?.socketTimeoutMillis?.takeIf { it != HttpTimeoutConfig.INFINITE_TIMEOUT_MS }

/**
 * The socket (inactivity) timeout of a request until its response head and over its request body, null for none:
 * `HttpTimeout`'s `socketTimeoutMillis` when it sets one (`INFINITE_TIMEOUT_MS` turns it off for the request), else the
 * engine's [KuicksilverEngineConfig.socketTimeout], except for the long-lived exchanges it leaves alone by design: a
 * WebSocket (its opening handshake is bounded by the connect timeout, its session by its pings) and an SSE session (Ktor's
 * `SSE` plugin, [SSECapability]). WebTransport sessions never take a socket timeout.
 */
@OptIn(InternalAPI::class)
internal fun HttpRequestData.socketTimeoutMillis(config: KuicksilverEngineConfig): Long? {
    val explicit = getCapabilityOrNull(HttpTimeoutCapability)?.socketTimeoutMillis
    if (explicit != null) return explicit.takeIf { it != HttpTimeoutConfig.INFINITE_TIMEOUT_MS }
    if (attributes.contains(WEBSOCKETS_KEY) || getCapabilityOrNull(SSECapability) != null) return null
    return config.socketTimeout?.inWholeMilliseconds
}

/**
 * The socket timeout of a response body with [contentType]: [socketTimeoutMillis], and none by default for an event stream
 * (`text/event-stream`, the SSE media type) the request asked for (Ktor's `SSE` plugin, or an `Accept` that names the
 * type), since its events may lie further apart than any inactivity timeout. A server cannot turn the client's timeout off
 * by answering an ordinary request with that type. An explicit `HttpTimeout` value still applies.
 */
internal fun HttpRequestData.bodySocketTimeoutMillis(
    config: KuicksilverEngineConfig,
    contentType: String?,
): Long? {
    val asked = getCapabilityOrNull(SSECapability) != null || headers.getAll(HttpHeaders.Accept).orEmpty().any { isEventStream(it) }
    val explicit = getCapabilityOrNull(HttpTimeoutCapability)?.socketTimeoutMillis != null
    if (!explicit && asked && contentType != null && isEventStream(contentType)) return null
    return socketTimeoutMillis(config)
}

/**
 * Whether a `Content-Type` or `Accept` value is or lists `text/event-stream` (RFC 9110 sections 8.3.1 and 12.5.1: the type
 * and subtype without case, parameters dropped).
 */
internal fun isEventStream(value: String): Boolean =
    value.split(',').any { it.substringBefore(';').trim().equals("text/event-stream", ignoreCase = true) }

/**
 * The TLS configuration of a connection to [host] with [alpn]: the same trust, pins and identity for HTTP/3 and its
 * HTTP/1.1 fallback (threat-model 3.18); SNI and verification use the origin's host, an IPv6 literal without its zone
 * ([wireHost]: the certificate names the address, and a zone is this host's own), in lower case (ASCII letters, RFC 9110
 * section 4.2.3: the host is case-insensitive) on every transport, as an HTTP/3 target keeps it, so one origin names one
 * server however its URL spells the host, and within TCP its connections share one key of the TCP ticket cache (HTTP/3
 * keeps a cache of its own).
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal fun KuicksilverEngineConfig.tlsConfigFor(
    host: String,
    alpn: List<String>,
    // the transport: QUIC is TLS 1.3 only (RFC 9001 section 4.2)
    quic: Boolean,
    // what the connection offers for ECH (RFC 9849), from its EchRoute; null: none, GREASE as configured
    ech: EchRoute.Offer? = null,
): TlsConfig {
    val name = asciiLowercase(wireHost(host))
    return tlsConfig(TlsRole.Client) {
        // the connection decides these: one configuration per endpoint, the retry's after a rejection. Every connection of an
        // ECH route is TLS 1.3 only, the retry after a rejection included, also when it offers nothing (RFC 9849 section 6.1:
        // ECH is TLS 1.3; a TLS 1.2 server fails it, never sees the name in the clear), and so is QUIC (RFC 9001 section 4.2)
        val offered = ech?.list
        this@tlsConfigFor.tls.applyTo(this, name, tls13Only = quic || offered != null || ech?.retry == true)
        // the request decides these: another ALPN fails every handshake, another name verifies the wrong certificate
        this.alpn = alpn
        serverName = name
        ech {
            configList = offered
            grease = this@tlsConfigFor.tls.ech.grease
        }
    }
}

/**
 * The trust an `https://` proxy gets by default: the origin's base trust without what names the origin. An
 * [TrustConfig.ExpectedName] replaces the origin's reference identifier, so on the proxy hop it would accept the
 * origin's certificate from whoever sits there (RFC 9525 section 6.1: the reference identifier is the name of the
 * service connected to, here the proxy's); a [TrustConfig.Pinned] lists the origin's keys, which the proxy does not
 * hold (curl's `--pinnedpubkey` is not applied to its proxy either). Both are taken off, recursively; the CA set, the
 * platform's store, a custom verifier and TOFU stay as configured.
 */
internal fun proxyTrustOf(trust: TrustConfig): TrustConfig =
    when (trust) {
        is TrustConfig.ExpectedName -> proxyTrustOf(trust.base)
        is TrustConfig.Pinned -> proxyTrustOf(trust.base)
        else -> trust
    }

/**
 * The TLS configuration of a connection to the proxy at [host] (ADR-0023): an `https://` proxy over TCP, or a CONNECT-UDP
 * proxy over QUIC. With
 * no `proxies { tls { } }` block: the engine's [KuicksilverEngineConfig.tls] (versions, groups and the like) with its
 * trust through [proxyTrustOf] and no client certificate (the origin's identity is not shown to the proxy). With one: the
 * trust through [proxyTrustOf] and no identity, then that block, which may replace both; its `ech { configLists }` entry
 * for the proxy's host is offered to the proxy. Either way SNI and the reference identifier are
 * the proxy's host and ALPN is [alpn] alone (`http/1.1` over TCP, `h3` to a CONNECT-UDP proxy), set last.
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal fun KuicksilverEngineConfig.proxyTlsConfigFor(
    host: String,
    alpn: List<String> = listOf(PROXY_ALPN),
    // a CONNECT-UDP proxy is reached over QUIC, TLS 1.3 only (RFC 9001 section 4.2); an https:// proxy over TCP
    quic: Boolean = false,
): TlsConfig =
    tlsConfig(TlsRole.Client) {
        val own = this@proxyTlsConfigFor.proxies.tlsBlock
        val origin = this@proxyTlsConfigFor.tls
        // ECH (RFC 9849) on the proxy hop: GREASE as configured, never the origin's configuration; a proxies { tls { } } block
        // may give the proxy's own
        if (own == null) {
            val proxy = origin.copy()
            proxy.trust = proxyTrustOf(origin.trust)
            proxy.identity = null
            proxy.applyTo(this, host, tls13Only = quic)
            ech {
                configList = null
                grease = origin.ech.grease
            }
        } else {
            val proxy = ClientTlsConfig()
            proxy.trust = proxyTrustOf(origin.trust)
            proxy.ech.grease = origin.ech.grease
            proxy.own()
            val offered = proxy.ech.listFor(host)
            proxy.applyTo(this, host, tls13Only = quic || offered != null)
            ech {
                configList = offered
                grease = proxy.ech.grease
            }
        }
        // HTTP/1.1 to an https:// proxy (CONNECT over HTTP/2, RFC 9113 section 8.5, is not offered: ADR-0023), h3 to a
        // CONNECT-UDP one
        this.alpn = alpn
        serverName = host
    }

internal const val PROXY_ALPN: String = "http/1.1"

/**
 * [delegate] with the request's socket timeout on every wait for data (as the CIO engine's socket timeout): a body that
 * stalls longer than [millis] fails with `SocketTimeoutException`, whose cause is [cause]'s (an HTTP/3 body: the stall its
 * connection is in). While [hold] is true (an HTTP/3 stall detected: `stall { abandonAfter }` governs then) the timer
 * stands still and starts over when it turns false. Reads go straight to [delegate]'s buffer, so wrapping the connection
 * input for one body never reads past it.
 */
@OptIn(InternalAPI::class)
internal class SocketTimeoutChannel(
    private val delegate: ByteReadChannel,
    private val millis: Long,
    private val request: HttpRequestData,
    /** Test hook: runs once a wait for data returned, still inside the socket timeout. */
    private val contentForTest: (suspend () -> Unit)? = null,
    private val hold: StateFlow<Boolean>? = null,
    private val cause: () -> Throwable? = { null },
) : ByteReadChannel {
    override val closedCause: Throwable? get() = delegate.closedCause
    override val isClosedForRead: Boolean get() = delegate.isClosedForRead
    override val readBuffer: Source get() = delegate.readBuffer

    override suspend fun awaitContent(min: Int): Boolean {
        if (delegate.availableForRead >= min) return true
        if (hold != null) {
            try {
                return Activity().within(millis, { request.socketTimeoutException(millis, cause()) }, hold = hold) {
                    delegate.awaitContent(min).also { contentForTest?.invoke() }
                }
            } catch (e: io.ktor.client.network.sockets.SocketTimeoutException) {
                delegate.cancel(e)
                throw e
            }
        }
        // set as the wait returns: data that arrived as the timeout fires is read, though withTimeoutOrNull drops what the
        // wait returned when its timeout lands after it
        var arrived: Boolean? = null
        withTimeoutOrNull(millis) {
            arrived = delegate.awaitContent(min)
            contentForTest?.invoke()
        }
        arrived?.let { return it }
        val timeout = request.socketTimeoutException(millis, cause())
        delegate.cancel(timeout)
        throw timeout
    }

    override fun cancel(cause: Throwable?) {
        delegate.cancel(keptCause(cause))
    }
}

/** [this] with [millis] as the socket timeout of [request]'s body (see [SocketTimeoutChannel]), or as it is for null. */
internal fun ByteReadChannel.withSocketTimeout(
    request: HttpRequestData,
    millis: Long?,
    hold: StateFlow<Boolean>? = null,
    cause: () -> Throwable? = { null },
): ByteReadChannel = millis?.let { SocketTimeoutChannel(this, it, request, null, hold, cause) } ?: this

/**
 * The server answered an HTTP/2 request with HTTP_1_1_REQUIRED (RFC 9113 section 7), on its stream or for the whole
 * connection, after it may have processed it: a request that is not idempotent, or whose body cannot be sent again, is
 * not repeated over HTTP/1.1 by the engine (RFC 9110 section 9.2.2). The route (origin and proxy) now offers only
 * HTTP/1.1 (`FallbackReason.H2Refused`), so the application may send the request again and it goes over HTTP/1.1.
 * [cause][Http11RequiredException.cause] is the `Http2Exception` the server's answer produced.
 */
@io.kuicksilver.annotations.ExperimentalKuicksilverApi
public class Http11RequiredException(
    message: String,
    cause: Throwable? = null,
) : kotlinx.io.IOException(message, cause)

/**
 * The engine would have sent the request again, but its streamed body was already consumed by the attempt that did not
 * count: over HTTP/3 the attempt failed before the server processed it, or an alternative or another origin's connection
 * answered 421; over HTTP/2 the server did not process the request (GOAWAY, REFUSED_STREAM), answered 421 on another
 * origin's connection, or asked for HTTP/1.1 (HTTP_1_1_REQUIRED). The request cannot be repeated over another protocol
 * or on a new connection: the application decides whether to send it again with a body it can produce again. Bodies
 * from bytes, from a writer or without content are sent again by the engine and never fail so.
 *
 * Only the engine makes one. It is an [H3BodyConsumed], the name it had while only HTTP/3 threw it, so code that catches
 * that one keeps working.
 */
@Suppress("DEPRECATION")
public class RequestBodyConsumedException internal constructor(
    message: String,
    cause: Throwable? = null,
) : H3BodyConsumed(message, cause)

/**
 * The name of [RequestBodyConsumedException] before 0.3.0, when only HTTP/3 threw it: kept as its supertype, so a
 * `catch (e: H3BodyConsumed)`, also one compiled against 0.2, still catches what the engine throws.
 */
@Deprecated(
    "Renamed: the exception is thrown for HTTP/2 requests as well",
    ReplaceWith("RequestBodyConsumedException", "io.kuicksilver.ktor.client.RequestBodyConsumedException"),
    DeprecationLevel.WARNING,
)
public open class H3BodyConsumed internal constructor(
    message: String,
    cause: Throwable? = null,
) : IllegalStateException(message, cause)

/**
 * An HTTP/3 request's connection stalled (docs/guide/client-http3.md, "Stalled HTTP/3 connections"; `http3 { stall { enabled
 * } }`): the path stopped carrying packets — [probeTimeouts] probe timeouts in a row went unanswered (RFC 9002 section
 * 6.2) and nothing came back from the server for [silence], or, while the request waited on a 0-RTT connection, nothing
 * came back at all — as on a network that cuts UDP flows. The engine drained the connection and marked the HTTP/3
 * alternative broken (the engine's mark rule, docs/spec/endpoint-selection.md; RFC 7838 defines no marks). A request that may be repeated (an idempotent method, RFC 9110 section
 * 9.2.2, a body that can be sent again, no response yet) goes over TCP instead and never shows this exception, only
 * `FallbackReason.QuicStalled`; one that may not, and the read of a response body that was under way, wait up to
 * `stall { abandonAfter }` for the path to come back and then fail with it, instead of at the connection's idle timeout (RFC
 * 9000 section 10.1). [cause][QuicStalledException.cause] is what the request itself saw when the connection was
 * closed, if anything.
 */
@io.kuicksilver.annotations.ExperimentalKuicksilverApi
public class QuicStalledException internal constructor(
    internal val stall: io.kuicksilver.ktor.client.h3.Stall,
    cause: Throwable?,
) : kotlinx.io.IOException(stallMessage(stall), cause) {
    /** How long nothing came back from the server when the stall was declared. */
    public val silence: kotlin.time.Duration get() = stall.silence

    /** The probe timeouts in a row without an acknowledgement then (RFC 9002 section 6.2). */
    public val probeTimeouts: Int get() = stall.probeTimeouts
}

private fun stallMessage(s: io.kuicksilver.ktor.client.h3.Stall): String =
    if (s.handshakeComplete) {
        "HTTP/3 connection stalled: no packet from the server for ${s.silence.inWholeMilliseconds} ms after " +
            "${s.probeTimeouts} probe timeouts in a row (UDP is likely cut on the path)"
    } else {
        "HTTP/3 connection stalled: no answer from the server for ${s.silence.inWholeMilliseconds} ms while the request " +
            "waited for the QUIC handshake (UDP is likely blocked on the path)"
    }
