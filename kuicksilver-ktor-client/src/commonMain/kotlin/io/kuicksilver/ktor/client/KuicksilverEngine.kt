// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import io.ktor.client.call.UnsupportedContentTypeException
import io.ktor.client.engine.ClientEngineClosedException
import io.ktor.client.engine.HttpClientEngineBase
import io.ktor.client.engine.HttpClientEngineCapability
import io.ktor.client.engine.callContext
import io.ktor.client.plugins.HttpTimeoutCapability
import io.ktor.client.plugins.sse.SSECapability
import io.ktor.client.plugins.websocket.WEBSOCKETS_KEY
import io.ktor.client.plugins.websocket.WebSocketCapability
import io.ktor.client.plugins.websocket.WebSocketExtensionsCapability
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.content.OutgoingContent
import io.ktor.http.isSecure
import io.ktor.http.takeFrom
import io.ktor.util.date.getTimeMillis
import io.ktor.utils.io.InternalAPI
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.ktor.client.dns.AliasProgress
import io.kuicksilver.ktor.client.dns.HTTPS_DEFAULT_ALPN
import io.kuicksilver.ktor.client.dns.HttpsEndpoint
import io.kuicksilver.ktor.client.dns.HttpsRecords
import io.kuicksilver.ktor.client.dns.HttpsResolution
import io.kuicksilver.ktor.client.dns.httpsQueryName
import io.kuicksilver.ktor.client.h1.H1Pool
import io.kuicksilver.ktor.client.h1.SpinLock
import io.kuicksilver.ktor.client.h1.WebSocketConnecting
import io.kuicksilver.ktor.client.h1.isCredentialRefusal
import io.kuicksilver.ktor.client.h1.monotonicMillis
import io.kuicksilver.ktor.client.h3.AttemptNetwork
import io.kuicksilver.ktor.client.h3.H3NetworkKey
import io.kuicksilver.ktor.client.h3.H3NoBrokenMarkKey
import io.kuicksilver.ktor.client.h3.H3NotSent
import io.kuicksilver.ktor.client.h3.H3Pool
import io.kuicksilver.ktor.client.h3.H3Pool.Companion.isReplayable
import io.kuicksilver.ktor.client.h3.H3Target
import io.kuicksilver.ktor.client.h3.OriginRtts
import io.kuicksilver.ktor.client.h3.QuicPath
import io.kuicksilver.ktor.client.h3.credentialRefusal
import io.kuicksilver.ktor.network.TcpAddress
import io.kuicksilver.ktor.network.engineSelector
import io.kuicksilver.native.LeakRegistry
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.LogLevel
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.TransportError
import io.kuicksilver.quic.activePath
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.CoroutineContext
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/** `HttpClient(Kuicksilver)`: HTTP/3, HTTP/2 and HTTP/1.1 over TLS 1.3, or TLS 1.2 over TCP (docs/guide/ktor.md). */
@OptIn(InternalAPI::class, DelicateCoroutinesApi::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)
internal class KuicksilverEngine(
    override val config: KuicksilverEngineConfig,
) : HttpClientEngineBase("ktor-kuicksilver") {
    // WebSocket extensions are negotiated by Ktor's plugin; the engine checks the answer against the offer and the frames'
    // RSV bits against what was negotiated (RFC 6455 sections 4.1 and 5.2). No Unix sockets
    override val supportedCapabilities: Set<HttpClientEngineCapability<*>> =
        setOf(HttpTimeoutCapability, WebSocketCapability, WebSocketExtensionsCapability, SSECapability)

    /**
     * The engine's job, a supervisor child of the base context (as in the CIO engine): `close()` completes it, and it
     * completes once the cleanup below, its child, has closed the pools, the UDP endpoints (every connection on them and
     * its qlog trace) and the selector, so `engine.coroutineContext.job.join()` waits for all of that. The calls hang on
     * [requests], a child of it the cleanup waits for: were they on this job itself, the cleanup would wait for its own
     * parent and every closed client kept its sockets (found by the vendored Ktor client contract tests).
     */
    override val coroutineContext: CoroutineContext = super.coroutineContext.let { it + SupervisorJob(it[Job]) }

    /** The requests' job: every call in flight ([execute]) and [engineJob] hang on it; [close] completes it. */
    private val requests = SupervisorJob(coroutineContext[Job])

    init {
        require(config.http3.enabled || config.http3.discovery != Http3Discovery.H3Only) {
            "http3 { discovery = H3Only } needs http3 { enabled }: with HTTP/3 off no request could be sent"
        }
        config.socketTimeout?.let { require(it >= 1.milliseconds) { "socketTimeout must be at least 1 ms or null (none), was $it" } }
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        val extraWait = config.network.httpsRecordWait
        // RFC 9460 section 5.1: "Clients implementing this optimization SHOULD wait for 50 milliseconds"
        require(extraWait >= MIN_HTTPS_RECORD_EXTRA_WAIT && extraWait <= MAX_HTTPS_RECORD_EXTRA_WAIT) {
            "network { httpsRecordWait } must be 50 ms..1 s, was $extraWait"
        }
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        val wsLimit = config.webSockets.maxMessageSize
        require(wsLimit >= 1) { "webSockets { maxMessageSize } must be at least 1, was $wsLimit" }
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        val stallPtos = config.http3.stall.probeTimeouts
        require(stallPtos in 1..10) { "http3 { stall { probeTimeouts } } must be 1..10, was $stallPtos" }
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        val stallSilence = config.http3.stall.minSilence
        require(stallSilence >= MIN_STALL_SILENCE && stallSilence <= MAX_STALL_SILENCE) {
            "http3 { stall { minSilence } } must be 100 ms..60 s, was $stallSilence"
        }
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        val abandon = config.http3.stall.abandonAfter
        require(abandon >= MIN_STALL_SILENCE && abandon <= MAX_STALL_ABANDON) {
            "http3 { stall { abandonAfter } } must be 100 ms..10 min, was $abandon"
        }
        // every refusal of the tls blocks happens here, not at the first request: the engine's own block as its TCP connections
        // take it (TLS 1.3 only with H3Only: no TLS goes over TCP then, and QUIC is TLS 1.3 whatever tls { versions } says), and
        // the proxies' block as an https:// proxy's connection takes it
        checkTlsBlock("tls { }") {
            io.kuicksilver.tls.tlsConfig(io.kuicksilver.tls.TlsRole.Client) {
                config.tls.applyTo(this, host = null, tls13Only = config.http3.discovery == Http3Discovery.H3Only)
            }
        }
        config.tls.checkPins()
        config.proxies.tlsBlock?.let { block ->
            ClientTlsConfig().apply { trust = proxyTrustOf(config.tls.trust) }.apply(block).checkPins("proxies")
        }
        if (config.proxies.tlsBlock != null) checkTlsBlock("proxies { tls { } }") { config.proxyTlsConfigFor(PROXY_CHECK_HOST) }
        // RFC 9113 section 9.2.2: "Deployments of HTTP/2 that use TLS 1.2 MUST support TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        // [TLS-ECDHE] with the P-256 elliptic curve [RFC8422]": a client that offers h2 over TLS 1.2 keeps secp256r1
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        require(
            config.tls.versions != io.kuicksilver.tls.TlsVersions.Tls12And13 ||
                !config.http2.enabled ||
                config.http3.discovery == Http3Discovery.H3Only ||
                io.kuicksilver.tls.KeyExchangeGroups.SECP256R1 in config.tls.keyExchangeGroups.groups,
        ) {
            "tls { keyExchangeGroups } must list secp256r1 while tls { versions = Tls12And13 } and http2 { enabled }: HTTP/2 over " +
                "TLS 1.2 needs TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 with P-256 (RFC 9113 section 9.2.2); add secp256r1, set " +
                "tls { versions = TlsVersions.Tls13 } or http2 { enabled = false }"
        }
        // a list given for a host is offered or refused now: one without a usable ECHConfig, or any in a build without ECH,
        // would otherwise send the host's name in the clear (with GREASE) on every connection
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        config.tls.ech.checkConfigLists { _, list ->
            // a connection that offers it is TLS 1.3 only, whatever tls { versions } says (RFC 9849 section 6.1)
            io.kuicksilver.tls.tlsConfig(io.kuicksilver.tls.TlsRole.Client) {
                config.tls.applyTo(this, host = null, tls13Only = true)
                ech { configList = list }
            }
        }

        // the proxies' own entries, as a connection to that proxy takes them
        @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
        config.proxies.tlsBlock?.let { block ->
            val ech = ClientTlsConfig().apply { trust = proxyTrustOf(config.tls.trust) }.apply(block).ech
            ech.checkConfigLists("proxies") { host, _ -> config.proxyTlsConfigFor(host) }
        }
    }

    /**
     * Whether connections offer the `ech` of the HTTPS records (RFC 9848; `ech.fromHttpsRecords`); such a connection is TLS
     * 1.3 only ([ClientTlsConfig.applyTo]). Never in a build without ECH: RFC 9848's rules are for ECH-capable clients, so
     * the records' `ech` is dropped there, one with `mandatory=ech` is incompatible, and nothing waits or relies on it.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private val echFromRecords: Boolean = config.tls.ech.fromHttpsRecords && (config.echInBuildForTest ?: echInBuild)

    /** The ECH routes of one request to [host] through its HTTPS records' endpoints. */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private fun echRoutesFor(host: String) = EchRoutesOfEndpoints(config.tls.ech.listFor(host))

    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    private val selector =
        // a socket closed on it is released at once (EngineSelector.kt); a death of its selection loop fails every TCP
        // connection of the engine from then on (connects and the sockets on it fail with an IOException): an error
        engineSelector(dispatcher) { e ->
            runCatching {
                val logger = events.logger
                if (logger.isEnabled(LogLevel.Error)) {
                    logger.log(LogLevel.Error, "the TCP selector died, the engine's TCP connections fail from now on: $e", e)
                }
            }
        }
    private val engineJob = SupervisorJob(requests)

    /** Background work that outlives a call (a QUIC setup that lost the race); completed by [close] so the cleanup can run. */
    private val engineScope = CoroutineScope(coroutineContext + engineJob)

    /** [engineJob], which [close] completes (tests: work started on [engineScope] after that never runs). */
    internal val backgroundJobForTest: Job get() = engineJob

    /**
     * Where a call's QUIC setup and its settlement run ([raced]): on the requests' job itself. That job takes new work
     * as long as one call is in flight, also after [close] (which lets the calls already made finish, and they may still
     * have to connect), while [engineScope]'s job is complete from then on and cancels what is started on it. A setup
     * outlives its call when the call lost the race or was cancelled; the cleanup waits for it, and [close] cancels the
     * ones no call waits for ([keepLostSetup]).
     */
    private val setupScope = CoroutineScope(coroutineContext + requests)

    /**
     * The networks `http3 { migration }` follows ([Http3ConnectionMigration.networks]), the engine's network while `networkId`
     * is not set; null when there is no such source.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private val followedNetworks: kotlinx.coroutines.flow.Flow<Any?>? =
        if (config.network.networkId != null) null else config.http3.migration?.networks

    /** The last network [followedNetworks] reported (`toString()`), once it reported one ([followedNetworkKnown]). */
    @kotlin.concurrent.Volatile
    private var followedNetwork: String? = null

    @kotlin.concurrent.Volatile
    private var followedNetworkKnown = false

    /** Completed by the first value of [followedNetworks], or by its end: requests wait a moment for it ([checkNetwork]). */
    private val firstFollowedNetwork = kotlinx.coroutines.CompletableDeferred<Unit>()

    /**
     * Until when requests wait for [firstFollowedNetwork]: [FIRST_NETWORK_WAIT] after the engine was created, one deadline
     * for all of them (a source that says nothing, offline or without replay, delays no request past it). Internal for tests.
     */
    internal var firstNetworkDeadline: kotlin.time.TimeMark =
        config.time.markNow() + FIRST_NETWORK_WAIT

    /** Requests that waited for [firstFollowedNetwork]; internal for tests. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    internal val firstNetworkWaits = kotlin.concurrent.atomics.AtomicInt(0)

    /** How many values of [followedNetworks] the engine has processed; internal for tests. */
    internal val followedNetworkUpdates = kotlinx.coroutines.flow.MutableStateFlow(0)

    /**
     * The HTTPS record lookups (`http3.httpsRecords`, RFC 9460), null when off. A lookup is shared by the calls that wait
     * for it, each at most its own connect timeout (its records phase's wait, `HttpTimeout`'s or the engine's), so it lives
     * [MAX_HTTPS_RECORD_QUERY], not the engine's connect timeout (rv-plat12 m-A): an answer within a call's wait is that
     * call's answer, and a resolver that never answers holds nothing past 30 s. Internal for tests.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    internal val httpsRecordsForTest: HttpsRecords? =
        MAX_HTTPS_RECORD_QUERY.let { timeout ->
            config.network.httpsRecords
                .lookup(timeout, config.systemHttpsQueriesForTest ?: platformAsksHttpsRecords)
                // RFC 9460 section 12: answers are cached only where a network change can be seen (networkId, or the
                // networks http3 { migration } follows). TTLs run on an ExpiryClock, the boot clock: no wall clock step
                // moves one, and a device that slept keeps no record past its TTL
                ?.let {
                    HttpsRecords(
                        it,
                        engineScope,
                        timeout,
                        ExpiryClock(),
                        caching =
                            followedNetworks != null || config.network.networkId != null,
                    )
                }
        }
    private val httpsRecords: HttpsRecords? get() = httpsRecordsForTest

    /** The [KuicksilverEventListener] of the configuration, behind a guard that never fails a call. */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private val events = EngineEvents(config.observability.eventListener, config.observability.logger)

    /**
     * The jobs that let HTTP/3 connections follow the network (`http3 { migration }`): outside the requests' job, so
     * a closed client's calls still migrate while they finish, and cancelled by the cleanup before the connections close.
     * Internal for tests.
     */
    internal val migrationJob = SupervisorJob()

    /**
     * Where [migrationJob]'s work runs, and the pool's other work that outlives a call (stall monitors, entries put back,
     * handshakes watched); a failure that escapes it is logged ([backgroundFailures]), never thrown at the application.
     */
    private val migrationScope =
        CoroutineScope(
            dispatcher + migrationJob + CoroutineName("kuicksilver-h3-background") + backgroundFailures(events.logger),
        )

    /** `proxies { resolver }`'s answers per route ([proxyFor]). */
    internal val proxies = ProxyRouting(config, events.logger)
    internal val h1 = H1Pool(config, selector, events, altSvcFrame = ::onAltSvcFrame) // internal for tests (the engine's session cache)

    // internal for tests (0-RTT reconnects); one WebSocket CONNECTING per host over HTTP/1.1 and HTTP/3 together
    internal val h3 = H3Pool(config, events, migrationScope = migrationScope, webSocketConnecting = h1.webSocketConnecting)
    private val altSvc = AltSvcCache(config.http3.altSvcStore) { getTimeMillis() }

    init {
        // a stall marks the alternatives of the requests on the connection, also one found while a response body was read
        h3.stallJudge = ::judgeStall
        // a connection that carried a whole exchange and ended without ever stalling walks a stall's backoff one level down
        h3.exchangeCompleted = { k ->
            engineScope.launch {
                altSvcLock.withLock { brokenAltSvc.decayStall(k.substringBefore('|'), k.substringAfter('|')) }
                stallDecayedForTest?.invoke()
            }
        }
    }

    internal val altSvcLock = Mutex()

    /** Serializes [FileAltSvcStore] writes, which run after [altSvcLock] is released; internal for tests. */
    internal val altSvcWriteLock = Mutex()

    /** Broken alternatives and networks where QUIC worked; internal for tests. */
    internal val brokenAltSvc = BrokenAltSvc(::bootTimeMillis) // never stepped, sleep counted

    /**
     * One Warn line when the first alternative is marked broken on a network (ADR-0026): the per-call line of the protocol
     * choice is Info, which the default logger leaves out, so an application would otherwise never learn that it lost
     * HTTP/3. [backoffMillis] is what [BrokenAltSvc.markBroken] returned: null for every later mark on the same network.
     */
    private fun warnFirstBroken(
        origin: String,
        reason: FallbackReason,
        backoffMillis: Long?,
    ) {
        backoffMillis ?: return
        val logger = events.logger
        try {
            if (!logger.isEnabled(LogLevel.Warn)) return
            logger.log(
                LogLevel.Warn,
                "HTTP/3 to $origin failed ($reason); using TCP for ${backoffMillis.milliseconds}. See response.kuicksilverDiagnostics",
            )
        } catch (_: Throwable) {
            // a failing logger is never the call's failure
        }
    }

    /**
     * A broken mark made under [altSvcLock]: its first-on-the-network backoff ([BrokenAltSvc.markBroken]) and epoch; [fresh]
     * is false when the alternative's mark was already there and lives on.
     */
    internal class Marked(
        val reason: FallbackReason,
        val backoffMillis: Long?,
        val epoch: Long,
        val fresh: Boolean,
    )

    /** Marks [alt] of [origin] broken; the caller holds [altSvcLock] and passes the result to [reportMark] after it. */
    internal fun markBrokenLocked(
        origin: String,
        alt: String,
        reason: FallbackReason,
    ): Marked {
        val fresh = !brokenAltSvc.isMarked(origin, alt)
        return Marked(reason, brokenAltSvc.markBroken(origin, alt, reason), brokenAltSvc.epoch, fresh)
    }

    /**
     * [markBrokenLocked] and its report, for a failure of an attempt that ran on [network] ([H3Pool.networkEpoch]); false
     * without a mark when the network changed since: the change forgot the marks, and a failure on the network before says
     * nothing of HTTP/3 on this one (the engine's mark rule, docs/spec/endpoint-selection.md).
     */
    private suspend fun markBroken(
        origin: String,
        alt: String,
        reason: FallbackReason,
        network: Long,
    ): Boolean {
        val marked =
            altSvcLock.withLock {
                if (network == h3.networkEpoch) markBrokenLocked(origin, alt, reason) else null
            } ?: return false
        reportMark(origin, alt, marked)
        return true
    }

    /**
     * The warning ([warnFirstBroken]) and the `altSvcMarkedBroken` event of [marked], outside [altSvcLock] (neither the logger
     * nor a listener runs under the lock every request's Alt-Svc lookup waits for). None for an alternative that was marked
     * already ([Marked.fresh]): its mark was reported. Dropped when the network changed (or
     * every mark was cleared) since the mark: the mark is gone then, and a warning or event for it would follow the change's
     * own. A change that lands between this check and the emit is not caught: the order is kept for every change that
     * completed before the check.
     */
    internal suspend fun reportMark(
        origin: String,
        alt: String,
        marked: Marked,
    ) {
        if (!marked.fresh || altSvcLock.withLock { brokenAltSvc.epoch != marked.epoch }) return
        warnFirstBroken(origin, marked.reason, marked.backoffMillis)
        events.emit("altSvcMarkedBroken") { altSvcMarkedBroken(origin, alt) }
    }

    /** Races HTTP/3 against TCP with the configured head start (`http3 { expert { raceHeadStart } }`). */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private val race = ProtocolRace(config.http3.expert.raceHeadStart)

    /**
     * Each origin's RTT from its last HTTP/3 connection on the current network; a new network starts a new one. Set and
     * used under [altSvcLock]; an attempt reads it as it starts and records in that one ([recordQuicWorking]).
     */
    @kotlin.concurrent.Volatile
    internal var rtts = OriginRtts(config.historyClock())
        private set
    private var lastNetwork: String? = null
    private var networkSeen = false

    /**
     * The [AltSvcStore] has not yet taken the last network [checkNetwork] saw (its `clearNonPersistent` or `networkId`
     * threw): the next check tries again. [storeCompares]: it still is to be compared with the store's network (the first one
     * seen, from `networkId`), not cleared outright.
     */
    private var storeBehind = false
    private var storeCompares = false

    /** The cleanup that runs once every request finished after [close]; internal so a test can wait for it. */
    internal val cleanup: Job

    /** Closes expired idle connections of both pools and prunes their bookkeeping; cancelled by [close]. */
    private val reaper: Job =
        engineScope.launch(CoroutineName("kuicksilver-pool-reaper")) {
            reapIdleConnections(h1, h3, config, events.logger)
        }

    /**
     * Serializes [checkNetwork]'s update of the network and its clears; declared before the network follower, which
     * starts in the constructor and may run on another thread before a later initializer.
     */
    private val networkCheckLock = Mutex()

    /** Test hook: runs when a network change starts its clears, inside [checkNetwork]'s lock and not cancellable. */
    internal var networkClearsForTest: (suspend () -> Unit)? = null

    /** Test hook: runs before a followed network update of an unchanged value flushes the HTTPS records, under the lock. */
    internal var recordsFlushForTest: (suspend () -> Unit)? = null

    /** The coroutine that follows `http3 { migration }`'s networks; the cleanup waits for it ([checkNetwork]'s clears). */
    private var networkFollower: Job? = null

    init {
        networkFollower =
            followedNetworks?.let { networks ->
                migrationScope.launch(CoroutineName("kuicksilver-network-follower")) {
                    var failure: Exception? = null
                    try {
                        networks.collect { n ->
                            followedNetwork = n?.toString()
                            followedNetworkKnown = true
                            try {
                                // RFC 9460 section 12: "Clients MUST ensure that their DNS cache is partitioned for each local
                                // network, or flushed on network changes": every update the source reports flushes it, also one
                                // whose value equals the last (an update of the network that the value does not tell apart),
                                // under the check's lock as a change's clears; the Alt-Svc rule (RFC 7838 section 2.2) looks at
                                // changed values only
                                checkNetwork(flushRecords = true)
                            } catch (e: Exception) {
                                // the client's close ends the follower; the store's own cancellation is a failure as any other
                                if (e is CancellationException) kotlinx.coroutines.currentCoroutineContext().ensureActive()
                                // the store failed (an application's own AltSvcStore): the engine's own state took the change, the
                                // store is brought up to date at the next check
                                runCatching {
                                    if (events.logger.isEnabled(LogLevel.Warn)) {
                                        events.logger.log(LogLevel.Warn, "a network change could not be applied to the Alt-Svc store", e)
                                    }
                                }
                            }
                            firstFollowedNetwork.complete(Unit)
                            followedNetworkUpdates.value++
                        }
                    } catch (e: Exception) {
                        // the client's close; else the source's own cancellation (a callbackFlow that ends with cancel(...)), its end
                        if (e is CancellationException) kotlinx.coroutines.currentCoroutineContext().ensureActive()
                        failure = e
                    }
                    // the source failed (on Android, no more network callbacks) or ended: the engine no longer sees network
                    // changes, so it keeps no HTTPS records of its own any more (RFC 9460 section 12)
                    followedNetworkKnown = false
                    firstFollowedNetwork.complete(Unit)
                    httpsRecords?.stopCaching()
                    runCatching {
                        if (events.logger.isEnabled(LogLevel.Info)) {
                            events.logger.log(
                                LogLevel.Info,
                                "the network source of http3 { migration } ${if (failure != null) "failed" else "ended"}; " +
                                    "network changes are no longer seen",
                                failure,
                            )
                        }
                    }
                    followedNetworkUpdates.value++
                }
            }
        // a child of the engine's job, which so completes only after it: `engine.coroutineContext.job.join()` returns once
        // the endpoints are closed (their connections' qlog traces with them); the job never completes before close()
        cleanup =
            CoroutineScope(coroutineContext).launch(start = CoroutineStart.ATOMIC) {
                try {
                    requests.join()
                } finally {
                    // every step runs whatever the one before it threw (the first failure is rethrown at the end, later ones
                    // suppressed), none of them cut by a cancellation; the selector, which the TCP sockets use, goes last
                    var failure: Throwable? = null
                    withContext(NonCancellable) {
                        suspend fun step(block: suspend () -> Unit) {
                            try {
                                block()
                            } catch (t: Throwable) {
                                failure?.addSuppressed(t) ?: run { failure = t }
                            }
                        }
                        step { altSvcUpdate {} } // a snapshot no request took (an expiry dropped on lookup)
                        step { migrationJob.cancel() } // the migrators end before their connections
                        // the network follower's clears are not cancellable and touch the HTTP/3 sessions: they end first,
                        // waited for a bounded time (a source that ignores cancellation, a blocking emitter, holds no close)
                        step { joinNetworkFollower() }
                        // at the same time (the waits do not add up): what the HTTP/3 connections sent last (a failed call's
                        // reset) reaches the server before their close, within 1 s; a failure of that wait is its own (the
                        // endpoints below close whatever happened)
                        val h1Closed =
                            coroutineScope {
                                launch { runCatching { h3.closeOrderly() } }
                                async { runCatching { h1.closeAll() } }.await()
                            }
                        step { h1Closed.getOrThrow() }
                        step { h3.closeAndJoin() }
                        step { h3.closeSessions() }
                        step { selector.close() }
                    }
                }
            }
        // the leak sentinel's record of this engine (off in production: one read): it ends once the cleanup after close() ran
        val leak = LeakRegistry.open("client.engine")
        if (leak != 0L) cleanup.invokeOnCompletion { LeakRegistry.close(leak) }
    }

    /**
     * Waits at most [FOLLOWER_JOIN_WAIT] for the cancelled network follower; one that does not end (its `networks` Flow
     * ignores cancellation) is warned about and left: what it may still clear is mutex-guarded and finds the pools closed.
     */
    private suspend fun joinNetworkFollower() {
        val follower = networkFollower ?: return
        if (withTimeoutOrNull(FOLLOWER_JOIN_WAIT) { follower.join() } != null) return
        runCatching {
            if (events.logger.isEnabled(LogLevel.Warn)) {
                events.logger.log(
                    LogLevel.Warn,
                    "the network source of http3 { migration } did not end within $FOLLOWER_JOIN_WAIT of close() (its Flow does " +
                        "not take cancellation); the client closes without waiting for it",
                )
            }
        }
    }

    /** Set by [close]: new calls fail at once, the ones already made finish before the cleanup runs. */
    @kotlin.concurrent.Volatile
    private var closed = false

    /** The WebSocket sessions not ended yet: [close] ends their waits for the server at once (WebSocketLifetime.hurry). */
    internal val webSockets = WebSocketSessions(config.seamsForTest)

    override fun close() {
        closed = true
        // a session waiting for the server's Close or its close of the transport would hold the cleanup for up to its close
        // waits: they end now, the session's own Close and its clean end of the transport still go out (RFC 6455 5.5.1)
        webSockets.hurryAll()
        h3.refuseWebTransport() // at once, so a WebTransport call after close() fails instead of binding an endpoint
        reaper.cancel()
        cancelLostSetups()
        httpsRecords?.close() // a DNS lookup still running would hold up the cleanup for up to its timeout
        engineJob.complete()
        requests.complete()
        super.close()
    }

    /** Whether [warnHostField] has spoken: one line per engine. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private val hostFieldWarned = kotlin.concurrent.atomics.AtomicBoolean(false)

    /**
     * One Warn line when a request carries a Host field for another authority than its URL's ([hostFieldDiffers]): the
     * field is not sent, over any protocol, and an application that meant to reach another virtual host would otherwise
     * not learn why it reached the URL's.
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private fun warnHostField(data: HttpRequestData) {
        if (hostFieldWarned.load()) return
        val given = hostFieldDiffers(data) ?: return
        if (!hostFieldWarned.compareAndSet(false, true)) return
        val logger = events.logger
        try {
            if (!logger.isEnabled(LogLevel.Warn)) return
            val authority = data.url.wireAuthority()
            logger.log(
                LogLevel.Warn,
                "the request's Host field \"$given\" names another authority than its URL's (\"$authority\") and is not sent: " +
                    "the Host of HTTP/1.1 and the :authority of HTTP/2 and HTTP/3 are the URL's (RFC 9112 section 3.2); put the " +
                    "host into the URL. Logged once per client",
            )
        } catch (_: Throwable) {
            // a failing logger is never the call's failure
        }
    }

    /** Tests: runs between [execute]'s first closed check and the attach of the call to the requests' job. */
    internal var beforeCallAttachForTest: (suspend () -> Unit)? = null

    override suspend fun execute(data: HttpRequestData): HttpResponseData {
        // the requests' job stays active while calls finish after close(), so Ktor's own closed check lets new calls in
        if (closed) throw ClientEngineClosedException()
        beforeCallAttachForTest?.invoke()
        val callContext = callContext()
        // Ktor's call job is not a child of the requests' job: a child of that job lives as long as the call (its response
        // body included), so the cleanup after close() waits for the call (as CIO's) instead of closing its socket under it
        val inFlight = Job(requests)
        return try {
            executeInFlight(data, callContext, inFlight)
        } finally {
            // last: the handlers of a job run in the order they came, and those the pools gave the call's job let its connection
            // go. The cleanup would otherwise find a connection the call still held, and close it as one nothing waits for. The
            // call's job cannot end before: Ktor runs this in a child of it
            callContext[Job]!!.invokeOnCompletion { inFlight.complete() }
        }
    }

    /** Tests: [close] was called and every call is over, so the cleanup goes on to the pools. */
    internal val callsOverForTest: Boolean get() = requests.isCompleted

    /** [execute], once [inFlight] holds back the cleanup after close() for this call. */
    private suspend fun executeInFlight(
        data: HttpRequestData,
        callContext: CoroutineContext,
        inFlight: CompletableJob,
    ): HttpResponseData {
        // a close() since the check above may have completed the requests' job before the attach: the cleanup then does not
        // wait for this call and closes the pools under it (the HTTP/3 pool failed it with IllegalStateException, a TCP
        // connect on the closed selector with an IOException). close() sets the flag first, so it is seen here
        if (closed) throw ClientEngineClosedException()
        // a WebSocket session may outlive its call while it writes its own Close: it holds this call in flight until it
        // ended (WebSocketLifetime), so the cleanup after close() waits for it too
        data.attributes.put(WebSocketCallTrackKey, WebSocketCallTrack(inFlight, events, webSockets))
        events.emit("callStart") { callStart(data) }
        warnHostField(data)
        // a new one per call, also when the request's attributes came with one (a redirect or a retry copies them): the
        // pools count their retries in it, and the response hands it out
        val diagnostics = ProtocolDiagnostics()
        data.attributes.put(KuicksilverDiagnosticsKey, diagnostics)
        data.attributes.remove(NeverIndexedReceivedKey) // a redirect or a retry copies the previous response's
        data.attributes.remove(SentRepeatKey) // the same: this call has repeated no request yet
        data.attributes.remove(H2PrefaceMissedKey) // nor missed a preface
        data.attributes.remove(H2NotProcessedKey) // nor had one refused
        data.attributes.remove(NoCoalescingKey) // a 421 of the previous call's coalesced attempt is not this call's
        data.attributes.remove(AbandonResponseKey) // nor the previous call's response (a redirect or a retry copies them)
        data.attributes.remove(MeasuredBytesKey) // nor the previous call's bytes: the content may make others now
        data.attributes.remove(io.kuicksilver.ktor.client.h3.KeptRequestBodyKey) // nor the channel it kept (released at its end)
        val r =
            try {
                AbandonableBody.guard(route(data, callContext, diagnostics), callContext)
            } catch (e: Throwable) {
                // a connection's failure, which every call on the connection gets, is thrown as this call's own copy
                val thrown = settleFailure(diagnostics, e)
                // the listener reads the failed call's diagnostics from the request; then no response, no diagnostics on it:
                // the exception carries them
                events.emit("callFailed") { callFailed(data, thrown) }
                data.attributes.remove(KuicksilverDiagnosticsKey)
                throw thrown
            }
        diagnostics.protocol = r.version
        diagnostics.transport = if (r.version == HttpProtocolVersion.HTTP_3_0) Transport.Quic else Transport.Tcp
        if (r.version == HttpProtocolVersion.HTTP_3_0) {
            diagnostics.fallback = null
        } else if (diagnostics.fallback == FallbackReason.BrokenAlternative && diagnostics.h3Failure is QuicStalledException) {
            // avoided because this very call's connection stalled ([overOpenHttp3])
            diagnostics.fallback = FallbackReason.QuicStalled
            diagnostics.brokenSince = null
        }
        events.emit("callEnd") { callEnd(data, r.version, r.statusCode.value) }
        logDiagnostics(data, diagnostics)
        return r
    }

    /**
     * One line per answered call: at `observability { protocolChoiceLogLevel }` when HTTP/3 was an option, or the mode would have used it, and
     * the call went over another protocol; at Debug otherwise (HTTP/3 served it, or it was never a candidate). Built only
     * when the logger wants that level. A call over TCP for want of an alternative ([FallbackReason.NoAlternative]) whose
     * response advertised no HTTP/3 either (the store holds no fresh, usable `h3` entry for the origin once the response's
     * `Alt-Svc` was learned) also gets one line at the protocol-choice level, once per origin for this client
     * ([noAlternativeLogged]): so "why not HTTP/3" has an answer at Info when the server sends no `Alt-Svc` at all, and an
     * origin's first call that learns its alternative logs nothing. An origin that announces HTTP/3 only in an ALTSVC frame
     * on its HTTP/2 connection (RFC 7838 section 4) may still get the line on its first call, when the frame is learned
     * after the response.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun logDiagnostics(
        data: HttpRequestData,
        d: ProtocolDiagnostics,
    ) {
        val wanted = config.observability.protocolChoiceLogLevel ?: return
        val level =
            when (d.fallback) {
                null, FallbackReason.NotSecure, FallbackReason.Configuration, FallbackReason.NoAlternative -> LogLevel.Debug
                else -> wanted
            }
        val logger = events.logger
        try {
            if (d.fallback == FallbackReason.NoAlternative && logger.isEnabled(wanted)) {
                val url = data.url
                val origin =
                    buildString {
                        append(url.protocol.name).append("://").append(logSafe(uriHost(url.host.lowercase())))
                        if (url.port != url.protocol.defaultPort) append(':').append(url.port)
                    }
                // what the response taught: the store after its Alt-Svc; the checks under the locks, the logging after them
                val advertised = altSvcLock.withLock { altSvc.h3For(url) != null }
                if (!advertised && firstNoAlternative(origin)) {
                    logger.log(wanted, "kuicksilver: $origin: no usable HTTP/3 alternative, using ${d.protocol}")
                }
            }
            if (logger.isEnabled(level)) logger.log(level, d.line(data.method.value, data.url))
        } catch (e: CancellationException) {
            throw e // the call's cancellation (the Alt-Svc lock above suspends), never swallowed as a logger's failure
        } catch (_: Throwable) {
            // a logger that fails never fails the call (as EngineEvents.emit)
        }
    }

    /**
     * The origins whose call without an advertised HTTP/3 alternative was logged, least recently seen first (insertion
     * order, a hit moves the origin to the end). Bounded: past [NO_ALTERNATIVE_LOG_ORIGINS] the least recently seen origin
     * is forgotten, so a client that talks to very many origins may log a rarely seen one again, never grows without limit.
     */
    private val noAlternativeLogged = LinkedHashSet<String>()
    private val noAlternativeLock = SpinLock()

    /** True for the first call to [origin] without an alternative (since it was last forgotten). */
    internal fun firstNoAlternative(origin: String): Boolean =
        noAlternativeLock.withLock {
            if (noAlternativeLogged.remove(origin)) {
                noAlternativeLogged.add(origin) // seen again: the most recent now
                return@withLock false
            }
            if (noAlternativeLogged.size >= NO_ALTERNATIVE_LOG_ORIGINS) noAlternativeLogged.remove(noAlternativeLogged.first())
            noAlternativeLogged.add(origin)
            true
        }

    /** Tells the listener and [d] that [data] goes over [protocol] for [reason]; reasons that say it all set [d]'s fallback. */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private fun selected(
        data: HttpRequestData,
        protocol: HttpProtocolVersion,
        reason: ProtocolReason,
        d: ProtocolDiagnostics,
    ) {
        d.reason = reason
        d.fallback = if (protocol == HttpProtocolVersion.HTTP_3_0) null else fallbackOf(reason) ?: d.fallback
        if (protocol == HttpProtocolVersion.HTTP_1_1 && d.h2Refused && d.fallback != FallbackReason.H2Refused) {
            // HTTP/1.1 because the server refused HTTP/2: that is what the call needs to say; the HTTP/3 reason stays in the log
            d.h3Fallback = d.fallback
            d.fallback = FallbackReason.H2Refused
        }
        events.emit("protocolSelected") { protocolSelected(data, protocol, reason) }
    }

    /** The fallback reason a TCP connection for [reason] reports; null: the caller's, from the HTTP/3 failure if any. */
    private fun fallbackOf(reason: ProtocolReason): FallbackReason? =
        when (reason) {
            ProtocolReason.NotSecure -> FallbackReason.NotSecure

            ProtocolReason.Proxy -> FallbackReason.Proxy

            ProtocolReason.Configuration -> FallbackReason.Configuration

            ProtocolReason.NoAlternative -> FallbackReason.NoAlternative

            ProtocolReason.BrokenAlternative -> FallbackReason.BrokenAlternative

            ProtocolReason.WebSocket -> FallbackReason.WebSocket

            ProtocolReason.Http3Disabled -> FallbackReason.Http3Disabled

            // the application's store, so its configuration: HttpResponse.http3Fallback says Configuration
            ProtocolReason.AltSvcStoreFailed -> FallbackReason.Configuration

            ProtocolReason.Race, ProtocolReason.Fallback, ProtocolReason.ExistingConnection,
            ProtocolReason.HttpsRecord,
            -> null
        }

    /**
     * The TCP path (HTTP/1.1, or HTTP/2 when the server picks it): `protocolSelected` goes out with the protocol of the
     * connection once it is in hand ([H1Pool.execute]), for [reason]; [after] runs after it.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun tcp(
        data: HttpRequestData,
        callContext: CoroutineContext,
        reason: ProtocolReason,
        d: ProtocolDiagnostics,
        preopened: H1Pool.Opened? = null,
        dns: RequestDns = config.newRequestDns(events.dnsObserver(data)),
        proxy: ResolvedProxy? = null,
        after: () -> Unit = {},
    ): HttpResponseData {
        // from here a failure is TCP's; a connection of an HTTP/3 attempt before is not this call's any more
        d.transport = Transport.Tcp
        if (d.connectionTransport == Transport.Quic) d.connection = null
        return h1.execute(data, callContext, preopened, dns, proxy) { protocol ->
            selected(data, protocol, reason, d)
            after()
        }
    }

    /** From here the call goes over QUIC: a failure is HTTP/3's unless a fallback follows. */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private fun overQuic(d: ProtocolDiagnostics) {
        d.transport = Transport.Quic
        if (d.connectionTransport == Transport.Tcp) d.connection = null
    }

    private fun takesOverTheConnection(body: OutgoingContent): Boolean =
        when (body) {
            is OutgoingContent.ProtocolUpgrade -> true
            is OutgoingContent.ContentWrapper -> takesOverTheConnection(body.delegate())
            else -> false
        }

    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun route(
        data: HttpRequestData,
        callContext: CoroutineContext,
        d: ProtocolDiagnostics,
    ): HttpResponseData {
        // a body that takes over the connection (OutgoingContent.ProtocolUpgrade) is never sent, over any protocol: HTTP/3
        // and HTTP/2 have no Upgrade (RFC 9114 section 4.5, RFC 9113 section 8.6; RFC 9110 section 7.8), and over HTTP/1.1
        // the engine hands no connection to the content. The call fails here, before name resolution, a connection or a
        // byte of the request: HTTP/3 sent it as a POST without a body and succeeded, HTTP/1.1 sent the head and reset the
        // connection (which could drop our TLS Finished still queued in front of the socket)
        if (takesOverTheConnection(data.body)) throw UnsupportedContentTypeException(data.body)
        checkSentRequest(data, config.allowNonAsciiFieldValues)
        val url = data.url
        // a method, a target or a Content-Length that no protocol can send: before any connection as well
        requireSendable(data)
        // a host that platforms read differently goes nowhere, directly or through a proxy: no rule (no_proxy, loopback)
        // may judge one address while a proxy reaches another
        requireOneReading(url.host)
        // a new network first, on every path and before the proxy answer is read: what the engine keeps per network (the
        // HTTP_1_1_REQUIRED routes, the proxy answers, the kept name lookups, the NAT64 prefixes) must not outlive it on a
        // TCP-only or proxied request either
        val seen = checkNetworkOrWarn() // the request's one reading of the network, which its HTTP/3 paths go on
        // RFC 9460 section 9.5: an http request first asks for the HTTPS records of its https URL. Through a proxy only
        // when it takes names and the records come from an exchange the application marked private (section 3.2: "a
        // separate SVCB resolution procedure with appropriate privacy properties"); otherwise no SVCB resolution there
        // ("SVCB-optional clients MUST disable SVCB resolution entirely")
        val records = httpsRecords
        var upgradeDns: RequestDns? = null // the origin's addresses, looked up while the records were
        if (records != null && url.protocol == io.ktor.http.URLProtocol.HTTP && hasHttpsRecords(url.host)) {
            val httpProxy = proxyFor(url)
            val privateRecords = httpProxy != null && httpProxy.namedDestinations && config.network.httpsRecords.isPrivate()
            if (httpProxy == null || privateRecords) {
                // a new network first (section 12, MUST): the decision must not rest on the old network's records; a check
                // that failed fails the upgrade, as before, unless only the Alt-Svc store is behind (the records were cleared)
                seen.networkOrThrow()
                if (httpProxy == null) {
                    upgradeDns = config.newRequestDns(events.dnsObserver(data))
                    httpsUpgrade(records, data, callContext, upgradeDns)?.let { return it }
                } else {
                    // through the proxy: no A or AAAA lookups of our own (section 3.2), and HTTP/3 is no compatible ALPN
                    // over a TCP proxy (section 8)
                    httpsUpgrade(records, data, callContext, null)?.let { return it }
                }
            }
        }
        // H3Only promises HTTP/3 or a failure, never TCP: through a proxy there is no HTTP/3 (UDP would need CONNECT-UDP,
        // RFC 9298, or SOCKS5 UDP ASSOCIATE, neither supported), so the request fails instead of going over HTTP/1.1
        // HTTP/3 is only for https (RFC 9114 section 3.1): an http:// or ws:// request fails too, never goes over TCP
        if (!url.protocol.isSecure() && config.http3.discovery == Http3Discovery.H3Only) {
            throw UnsupportedOperationException(
                "Http3Discovery.H3Only: HTTP/3 needs an https URL (RFC 9114 section 3.1), not ${url.protocol.name}; " +
                    "use https or another discovery mode",
            )
        }
        // the kill switch, read once per request before anything connects; H3Only cannot fall back, so it fails
        val disabled =
            url.protocol.isSecure() && config.http3.enabled && !http3Allowed()
        if (disabled && config.http3.discovery == Http3Discovery.H3Only) {
            throw UnsupportedOperationException("HTTP/3 is disabled by http3 { allowed }; Http3Discovery.H3Only never uses TCP")
        }
        // a CONNECT-UDP proxy carries the https requests it applies to over HTTP/3 only: no TCP path, which would leave it out
        config.proxies.connectUdp?.takeIf { url.protocol.isSecure() && it.applies(url) }?.let { udp ->
            if (!config.http3.enabled) {
                throw UnsupportedOperationException(
                    "proxies { connectUdp } carries HTTP/3 only, which http3 { enabled = false } turns off; exempt ${url.host} with " +
                        "its applies, or use another discovery mode",
                )
            }
            if (disabled) {
                throw UnsupportedOperationException("HTTP/3 is disabled by http3 { allowed }, and proxies { connectUdp } never uses TCP")
            }
            selected(data, HttpProtocolVersion.HTTP_3_0, ProtocolReason.Proxy, d)
            // the call's transport, as on the direct HTTP/3 path: a failed proxied call says Quic too
            overQuic(d)

            suspend fun toOrigin(): HttpResponseData =
                try {
                    h3.execute(H3Target(url.host, url.host, url.port, udpProxy = udp), data, callContext)
                } catch (e: H3NotSent) {
                    throw e.cause ?: e
                }
            // RFC 9460 section 3.2: the proxy takes names (RFC 9298 target_host), so the origin's HTTPS records are used
            // only from an exchange the application marked private, their endpoints given to the proxy as their
            // TargetName and port; otherwise no SVCB resolution ("MUST disable SVCB resolution entirely")
            if (records != null && hasHttpsRecords(url.host) && config.network.httpsRecords.isPrivate()) {
                return autoWithRecords(
                    data,
                    callContext,
                    data.attributes.contains(WEBSOCKETS_KEY),
                    seen.networkOrThrow(),
                    d,
                    records,
                    alt = null,
                    learn = false,
                    reason = ProtocolReason.Proxy,
                    tcp = false,
                    toOrigin = ::toOrigin,
                    udpProxy = udp,
                )
            }
            return toOrigin()
        }
        val proxy = proxyFor(url) // explicit, else the resolver's: a proxy the engine cannot use fails here, never bypassed
        // an IPv6 zone has meaning on this node only (RFC 4007 section 6): a proxy would take the address on its own link, so
        // another node; a zoned literal goes through no proxy, as CONNECT-UDP refuses it (RFC 9298 section 3)
        if (proxy != null && hasZone(url.host)) {
            throw kotlinx.io.IOException(
                "${url.host} has an IPv6 zone, which means something on this host only (RFC 4007 section 6): it is not sent " +
                    "through the proxy $proxy; exempt it from the proxy",
            )
        }
        // a proxy that cannot carry HTTP/3 (today every one: ResolvedProxy.carriesHttp3, the seam for CONNECT-UDP) keeps
        // the request on TCP through it, an https:// proxy included
        val tcpOnlyProxy = proxy != null && !proxy.carriesHttp3
        if (tcpOnlyProxy && url.protocol.isSecure() && config.http3.discovery == Http3Discovery.H3Only) {
            throw UnsupportedOperationException(
                "Http3Discovery.H3Only: HTTP/3 cannot go through the proxy for ${url.host} (UDP through an HTTP CONNECT, " +
                    "plain or over TLS, or a SOCKS5 proxy is not supported); remove the proxy or use another discovery mode",
            )
        }
        // HTTP/3 needs TLS and no proxy (through a proxy only TCP)
        if (!url.protocol.isSecure() || tcpOnlyProxy ||
            !config.http3.enabled || disabled
        ) {
            val reason =
                when {
                    proxy != null -> ProtocolReason.Proxy
                    !config.http3.enabled && url.protocol.isSecure() -> ProtocolReason.Configuration
                    disabled -> ProtocolReason.Http3Disabled
                    else -> ProtocolReason.NotSecure
                }
            // the kill switch turns HTTP/3 off, not HTTP/2: the TCP path still offers h2
            // no Alt-Svc is used or learned through a proxy; switched off, Auto keeps learning it, so switching back needs no
            // warm-up (not while the store is behind: learnAltSvc)
            val learn = disabled && proxy == null && config.http3.discovery == Http3Discovery.Auto
            // every mode resolves the origin's HTTPS records over TCP alone too (RFC 9460 section 3: their TCP endpoints; RFC
            // 9848 section 5.3, MUST: no ClientHello before the resolution, and section 5.1: an SVCB-reliant request keeps
            // ECH). Through a proxy only when it takes names and the records come from an exchange the application marked
            // private (section 3.2: "a separate SVCB resolution procedure with appropriate privacy properties"); the
            // endpoints then go to the proxy as their TargetName and port, and nothing is looked up here
            val privateRecords = proxy != null && proxy.namedDestinations && records != null && config.network.httpsRecords.isPrivate()
            if ((proxy == null || privateRecords) && url.protocol.isSecure() && records != null && hasHttpsRecords(url.host)) {
                return autoWithRecords(
                    data,
                    callContext,
                    data.attributes.contains(WEBSOCKETS_KEY),
                    seen.networkOrThrow(),
                    d,
                    records,
                    alt = null,
                    quic = false,
                    learn = learn,
                    reason = reason,
                    proxy = proxy,
                )
            }
            val r = tcp(data, callContext, reason, d, dns = upgradeDns ?: config.newRequestDns(events.dnsObserver(data)), proxy = proxy)
            if (learn) learnAltSvc(url, r, verifiedTls = true)
            return r
        }
        // the HTTP/3 paths below connect directly: a proxy that carries HTTP/3 (CONNECT-UDP) needs a path through it first,
        // so until then such a proxy fails the request rather than being gone around
        if (proxy != null) throw UnsupportedOperationException("HTTP/3 through the proxy $proxy is not supported")
        val preferred = config.http3.discovery == Http3Discovery.Preferred || HostPort(url.host, url.port) in config.http3.hints
        val target =
            H3Target(
                url.host,
                url.host,
                url.port,
                source =
                    when {
                        config.http3.discovery == Http3Discovery.H3Only -> AlternativeSource.H3Only
                        config.http3.discovery == Http3Discovery.Preferred -> AlternativeSource.Preferred
                        preferred -> AlternativeSource.QuicHint
                        else -> null
                    },
            )
        val webSocket = data.attributes.contains(WEBSOCKETS_KEY)
        // the origin's HTTPS records, when they are looked up, in every mode: SVCB resolution decides where to connect (RFC
        // 9460 section 3), and with ECH from the records no ClientHello goes out before it (RFC 9848 section 5.3, MUST)
        val withRecords = records != null && hasHttpsRecords(url.host)
        // an Alt-Svc store that did not take the network change: Alt-Svc is neither used nor learned until it does (RFC
        // 7838 section 2.2 needs the store's entries partitioned by network), so an Auto request goes on without it:
        // through the origin's HTTPS records when they are looked up, else over TCP. H3Only, Preferred and the hints read
        // no Alt-Svc: they go on as usual below
        if (seen.exceptionOrNull() is AltSvcStoreBehindException && config.http3.discovery == Http3Discovery.Auto && !preferred) {
            if (withRecords) {
                return autoWithRecords(
                    data,
                    callContext,
                    webSocket,
                    seen.networkOrThrow(),
                    d,
                    records,
                    alt = null,
                    learn = false,
                    reason = ProtocolReason.AltSvcStoreFailed,
                )
            }
            return tcp(
                data,
                callContext,
                ProtocolReason.AltSvcStoreFailed,
                d,
                dns =
                    upgradeDns ?: config.newRequestDns(events.dnsObserver(data)),
            )
        }
        // a store that is behind: only the modes that read no Alt-Svc come here (H3Only, Preferred, the hints)
        val network = seen.networkOrThrow()
        return when {
            config.http3.discovery == Http3Discovery.H3Only -> {
                // to the origin itself: without records, or when theirs could not be reached (an SVCB-optional request)
                val toOrigin: suspend () -> HttpResponseData = {
                    d.alternative(target.host, target.port, target.source!!)
                    selected(data, HttpProtocolVersion.HTTP_3_0, ProtocolReason.Configuration, d)
                    overQuic(d)
                    try {
                        h3.execute(target, data, callContext)
                    } catch (e: H3NotSent) {
                        throw e.cause
                            ?: e
                    }
                }
                if (!withRecords) {
                    toOrigin()
                } else {
                    // H3Only promises HTTP/3: the records' endpoints over QUIC alone
                    autoWithRecords(
                        data,
                        callContext,
                        webSocket,
                        network,
                        d,
                        records,
                        alt = null,
                        tcp = false,
                        learn = false,
                        toOrigin = toOrigin,
                    )
                }
            }

            preferred -> {
                val toOrigin: suspend () -> HttpResponseData = {
                    d.alternative(target.host, target.port, target.source!!)
                    // WebSockets take HTTP/3 only on a connection that already allows Extended CONNECT (RFC 9220; else h1.1 Upgrade first)
                    if (webSocket &&
                        !h3.canConnectProtocol(target)
                    ) {
                        tcp(data, callContext, ProtocolReason.WebSocket, d)
                    } else {
                        raced(target, data, callContext, network, emptyList(), d)
                    }
                }
                if (!withRecords) {
                    toOrigin()
                } else {
                    autoWithRecords(data, callContext, webSocket, network, d, records, alt = null, learn = false, toOrigin = toOrigin)
                }
            }

            else -> {
                auto(data, callContext, target, webSocket, network, d)
            }
        }
    }

    /**
     * [checkNetwork] at the start of every request (before 0.3.0 final only the HTTP/3 paths and the HTTPS record upgrade
     * looked at the network; a TCP-only or proxied request, CONNECT-UDP included, did not): a throwing `networkId` or
     * [AltSvcStore] fails no request here; it is logged (Warn, at most once per 5 minutes). A throwing `networkId` leaves what
     * the engine keeps per network as it was (no network was read); a throwing store still lets a change clear what the engine
     * keeps itself, and the store is brought up to date at the next check. The HTTP/3 paths, the HTTPS record upgrade and an
     * `Auto` request through the origin's HTTPS records (over TCP alone too) go on its result (one reading of the network per
     * request, taken before the proxy lookup: a change during the rest of the request is the next request's): a throwing
     * `networkId` fails them (the records must not be the old network's, RFC 9460 section 12); a store that is behind
     * ([AltSvcStoreBehindException]) sends an `Auto` request on without Alt-Svc ([ProtocolReason.AltSvcStoreFailed]):
     * through the origin's HTTPS records when they are looked up, else over TCP; `H3Only`, `Preferred` and hinted requests
     * and a WebTransport session, which read no Alt-Svc, go on as usual. With the networks
     * `http3 { migration }`
     * follows, the first request waits for the first network at most [FIRST_NETWORK_WAIT] after the engine started, as
     * every HTTP/3 request does.
     */
    private suspend fun checkNetworkOrWarn(): Result<String?> =
        try {
            Result.success(checkNetwork())
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            runCatching {
                if (networkCheckWarning.tryAcquire() && events.logger.isEnabled(LogLevel.Warn)) {
                    events.logger.log(
                        LogLevel.Warn,
                        if (e is AltSvcStoreBehindException) {
                            "the network could not be checked: the Alt-Svc store threw while it was recorded; requests go on " +
                                "without Alt-Svc (over TCP, or to the endpoints of HTTPS records) until it works (H3Only, Preferred " +
                                "and hinted requests and a WebTransport session go on over HTTP/3); reported at most once per 5 minutes"
                        } else {
                            "the network could not be checked: networkId threw; a request over TCP goes on, one over HTTP/3 or " +
                                "through HTTPS records fails; reported at most once per 5 minutes"
                        },
                        e,
                    )
                }
            }
            Result.failure(e)
        }

    /** Warns about a failing network check of [checkNetworkOrWarn] at most once per 5 minutes. */
    private val networkCheckWarning =
        io.kuicksilver.ktor.network
            .RateLimitedLog(5.minutes)

    /** Warns about an [AltSvcStore] that threw in a call ([storeOr]) at most once per 5 minutes. */
    private val altSvcStoreWarning =
        io.kuicksilver.ktor.network
            .RateLimitedLog(5.minutes)

    /** Warns about a throwing `http3 { allowed }` at most once per 5 minutes; internal for tests (its clock). */
    internal val http3SwitchWarning =
        io.kuicksilver.ktor.network
            .RateLimitedLog(5.minutes)

    /**
     * `http3 { allowed }`, failing open: a switch that throws an Exception allows HTTP/3 (a broken remote configuration must not
     * break traffic). A CancellationException and an Error go to the caller: the call is being cancelled, or the VM is in
     * trouble, neither of which is the switch's answer. Also used by `webTransport`.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    internal fun http3Allowed(): Boolean =
        try {
            config.http3.allowed()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (http3SwitchWarning.tryAcquire()) {
                runCatching {
                    val logger = events.logger
                    if (logger.isEnabled(LogLevel.Warn)) {
                        logger.log(LogLevel.Warn, "http3 { allowed } threw; HTTP/3 stays allowed (reported at most once per 5 minutes)", e)
                    }
                }
            }
            true
        }

    /** `HttpClient.closeHttp3Connections()`: GOAWAY on every HTTP/3 connection and WebTransport session ([H3Pool.goAwayAll]). */
    internal suspend fun closeHttp3Connections() = h3.goAwayAll(engineScope)

    /**
     * `HttpClient.clearAlternativeServices(origin)` (RFC 7838 section 9.4): the cached alternatives, broken marks and RTT of
     * the origin of [origin], or of every origin; the store's file is written before this returns.
     */
    internal suspend fun clearAlternativeServices(origin: io.ktor.http.Url?): Boolean {
        val key = origin?.let(::originKey)
        val (complete, written) =
            altSvcUpdateWritten {
                brokenAltSvc.clear(key)
                rtts.clear(key)
                altSvc.clear(key)
            }
        h3.clearResumptionBackoff(origin?.host)
        if (!complete || !written) {
            runCatching {
                if (events.logger.isEnabled(LogLevel.Warn)) {
                    events.logger.log(
                        LogLevel.Warn,
                        if (!complete) {
                            "clearAlternativeServices: the AltSvcStore does not implement clear(); the origins seen since the " +
                                "client started were removed, entries of other origins it kept from earlier may remain (RFC " +
                                "7838 section 9.4)"
                        } else {
                            "clearAlternativeServices: the file of the FileAltSvcStore could not be written, so it may still " +
                                "hold what was to be removed (RFC 7838 section 9.4)"
                        },
                        null,
                    )
                }
            }
        }
        return complete && written
    }

    /**
     * A new network (`networkId`, else the networks `http3 { migration }` follows) forgets broken marks, QUIC confirmation,
     * the origins' RTTs and which addresses answered QUIC (RFC 8305 section 4), the resumption backoff, the
     * HTTP_1_1_REQUIRED routes, the HTTPS records, the NAT64 prefixes ([Nat64]), the kept name lookups and, if asked,
     * non-persistent alternatives (RFC 7838 section 2.2), and takes no new request on a TCP connection of the old one
     * ([H1Pool.onNetworkChanged]).
     *
     * The first network the engine sees is compared with the one the store's entries were learned on
     * ([AltSvcStore.networkId], kept across restarts by [FileAltSvcStore]) when it comes from `networkId`. A network of the
     * followed source has no identity that is stable across restarts (an Android network handle is a number the system
     * reuses, an Apple path key an interface), so it is never stored: at its first value the engine takes the network as
     * changed, as it does for what it learned before that value came (requests wait for it until [firstNetworkDeadline], one
     * deadline for all). Without either source the engine knows no network: null, and nothing is compared.
     */
    internal suspend fun checkNetwork(flushRecords: Boolean = false): String? {
        val networkId = config.network.networkId
        if (networkId == null) {
            if (followedNetworks == null) return null
            if (!followedNetworkKnown && !firstFollowedNetwork.isCompleted) {
                val left = -firstNetworkDeadline.elapsedNow()
                if (left.isPositive()) {
                    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
                    firstNetworkWaits.addAndFetch(1)
                    withTimeoutOrNull(left) { firstFollowedNetwork.await() }
                }
            }
            if (!followedNetworkKnown) return null
        }
        // one check at a time: a request that comes while another applies a change waits until the old network's state is
        // gone (RFC 9460 section 12), so none goes on with it once the new network was recorded
        return networkCheckLock.withLock { applyNetworkCheck(networkId, flushRecords) }
    }

    /** [checkNetwork] under its lock; [flushRecords]: the HTTPS records are flushed also without a change. */
    private suspend fun applyNetworkCheck(
        networkId: (() -> String?)?,
        flushRecords: Boolean,
    ): String? {
        var changed = false
        var storeFailure: Exception? = null
        val network =
            try {
                altSvcUpdate {
                    val fromNetworkId = networkId != null
                    val id = if (networkId != null) networkId() else followedNetwork
                    // what the engine keeps itself is settled first: an app's store that throws below loses no change
                    if (networkSeen) {
                        if (id != lastNetwork) {
                            brokenAltSvc.onNetworkChanged()
                            h3.networkEpoch++
                            changed = true
                            storeBehind = true
                            storeCompares = false
                        }
                    } else {
                        // learned on another network, on one nobody recorded, or before the followed source said which one
                        // (RFC 7838 section 3.1: "cached alternative services will be cleared when the client detects a network
                        // change"); the HTTPS records kept meanwhile go too
                        changed = !fromNetworkId
                        storeBehind = true
                        storeCompares = fromNetworkId
                    }
                    if (changed) rtts = OriginRtts(config.historyClock())
                    networkSeen = true
                    lastNetwork = id
                    if (storeBehind) {
                        // the application's store may throw: the engine's own state above is settled, the store is tried again
                        // at the next check, and the caller learns it is behind (AltSvcStoreBehindException)
                        try {
                            if (!storeCompares || id != altSvc.network) {
                                altSvc.onNetworkChanged(config.http3.expert.clearAltSvcOnNetworkChange)
                            }
                            if (fromNetworkId) altSvc.network = id
                            storeBehind = false
                        } catch (e: Exception) {
                            storeFailure = e
                        }
                    }
                    id
                }
            } finally {
                // not cancellable: the clears wait for locks, and a request cancelled meanwhile must not leave them half done
                // (the change, recorded, is not seen again)
                if (changed) {
                    withContext(NonCancellable) {
                        networkClearsForTest?.invoke()
                        // the old network's resolver answered those; before the clears below, after which a request may look a
                        // name up for the new network (a PAC script's host) and would join a lookup still under way
                        @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
                        io.kuicksilver.ktor.network
                            .clearLookupCache()
                        h3.clearResumptionBackoff(null) // the backoff and the tickets stored during it
                        h1.h2Refused.onNetworkChanged()
                        proxies.onNetworkChanged() // the answers (a PAC script's included) and a WPAD detection that found nothing
                        httpsRecords?.onNetworkChanged()
                        Nat64.system.reset() // RFC 7050 section 3: the new network's Pref64::/n is discovered when needed
                        // last: a request that waited for one of these connections dials with nothing of the old network left
                        h1.onNetworkChanged()
                    }
                } else if (flushRecords) {
                    withContext(NonCancellable) {
                        recordsFlushForTest?.invoke()
                        httpsRecords?.onNetworkChanged()
                    }
                }
            }
        storeFailure?.let { throw AltSvcStoreBehindException(network, it) }
        return network
    }

    /** The network a check that threw [AltSvcStoreBehindException] read; another failure is thrown. */
    private fun Result<String?>.networkOrThrow(): String? = getOrElse { e -> if (e is AltSvcStoreBehindException) e.network else throw e }

    /** One received ALTSVC frame waiting to be learned: [seq] orders it among all frames of this engine. */
    private class PendingAltSvcFrame(
        val url: io.ktor.http.Url,
        val value: String,
        val seq: Long,
    )

    /**
     * The latest ALTSVC frame per origin not yet learned (at most [AltSvcCache.MAX_ORIGINS] origins, the eldest dropped):
     * a newer frame for an origin replaces the one waiting, so a flood holds one value per origin, not one per frame.
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private val pendingAltSvcFrames = io.kuicksilver.native.SharedMap<String, PendingAltSvcFrame>()

    /** Whether the one coroutine that learns [pendingAltSvcFrames] runs. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private val altSvcFrameLearner = kotlin.concurrent.atomics.AtomicBoolean(false)

    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private val altSvcFrameSeq = kotlin.concurrent.atomics.AtomicLong(0)

    /** The sequence number of the last ALTSVC frame received ([onAltSvcFrame]); internal for tests. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    internal val altSvcFramesReceived: Long get() = altSvcFrameSeq.load()

    /** The sequence number up to which ALTSVC frames are learned (or superseded by a later one); internal for tests. */
    internal val altSvcFramesApplied = kotlinx.coroutines.flow.MutableStateFlow(0L)

    /** ALTSVC frames waiting to be learned; internal for tests. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    internal val altSvcFramesWaiting: Int get() = pendingAltSvcFrames.load().size

    /**
     * An ALTSVC frame (RFC 7838 section 4) from an HTTP/2 connection to the origin of [url]: learned as an `Alt-Svc` header
     * of a response is, in [Http3Discovery.Auto] (the mode that learns), and never through a proxy (the pool passes none);
     * dropped while the store is behind (RFC 7838 section 2.2, [learnAltSvcFrameBatch]).
     * Called on the connection's reader without blocking: the frame waits in [pendingAltSvcFrames], replacing an older one
     * of its origin, and one coroutine learns the waiting frames in order, so the last frame an origin sent is the one that
     * holds (an `h3` then a `clear` ends cleared) and a flood costs no more than one value per origin. Internal for tests.
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    internal fun onAltSvcFrame(
        url: io.ktor.http.Url,
        value: String,
    ) {
        if (config.http3.discovery != Http3Discovery.Auto) return
        val origin = originKey(url)
        while (true) {
            val m = pendingAltSvcFrames.load()
            val next = LinkedHashMap(m)
            next.remove(origin)
            next[origin] = PendingAltSvcFrame(url, value, altSvcFrameSeq.addAndFetch(1))
            next.evictEldest(AltSvcCache.MAX_ORIGINS)
            if (pendingAltSvcFrames.compareAndSet(m, next)) break
        }
        if (altSvcFrameLearner.compareAndSet(false, true)) {
            engineScope.launch(CoroutineName("kuicksilver-altsvc-frames")) { learnAltSvcFrames() }
        }
    }

    /**
     * The one learner of [pendingAltSvcFrames]: takes them all, learns them in order of arrival, until none waits.
     *
     * This loop calls only this class's private functions and works on an array, never through an interface or an open
     * method: the frames are taken in [takeAltSvcFrames], learned in [learnAltSvcFrameBatch] and the batch is finished in
     * [finishAltSvcFrames], none suspending. ART 7.0 (API 24) aborted in the GC here ("Tried to mark 0xebadde09 not
     * contained by any spaces", run 45685880281, negative_altSvcFramesLearnedInOrderAndBounded) when the loop itself called
     * `Map.isEmpty`, `List.last` and the logger: the JIT-compiled loop was deoptimized at such a call when a receiver of a
     * class it had not seen came (an empty map after full ones, a batch of many frames after batches of one), the
     * deoptimization filled the registers the compiled code had found dead with 0xEBADDE09, and the coroutine state
     * machine's move-object copies at the loop's turn, run by the interpreter that went on, put one into the frame's
     * references (as in ClientH2FloodTest's batchOf). android-7.1.2_r1 has the same code, so API 25 is exposed too; the run
     * showed it on 24 only.
     *
     * The ART sources (AOSP android-7.0.0_r1, art/): the deoptimization writes kDeadValue
     * (runtime/quick_exception_handler.cc:408); a loop phi only environments use is dropped as dead
     * (compiler/optimizing/ssa_phi_elimination.cc:45); mterp's move-object copies the raw register into the frame's
     * references (runtime/interpreter/mterp/x86_64/op_move.S, SET_VREG_OBJECT). That ART's inliner brings none of the
     * helpers into this frame: it refuses a callee over 32 code units (compiler/optimizing/inliner.cc:792,
     * kDefaultInlineMaxCodeUnits in compiler/driver/compiler_options.h:45, which the JIT passes,
     * compiler/jit/jit_compiler.cc:98) and one with a try block (inliner.cc:801); [takeAltSvcFrames] is larger, the others
     * have try blocks.
     *
     * An app's R8 could inline the helpers back into this loop. R8 9.3 inlines none of them here (it inlines
     * [learnAltSvcFrameBatch] into its lambda, outside the loop); consumer-rules.pro keeps all three for a later R8 that
     * would, and tools/check/r8-inlining.sh checks an app's R8 build, its negative control showing that it sees an inlining.
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private suspend fun learnAltSvcFrames() {
        var done = false
        try {
            while (true) {
                val frames = takeAltSvcFrames()
                if (frames == null) {
                    done = true
                    return
                }
                if (frames.isEmpty()) continue
                val failures = ArrayList<Exception>()
                altSvcUpdate { learnAltSvcFrameBatch(frames, failures) }
                finishAltSvcFrames(frames, failures)
            }
        } finally {
            // cancelled or failed: the next frame starts a learner again
            if (!done) altSvcFrameLearner.store(false)
        }
    }

    /**
     * The waiting ALTSVC frames in order of arrival, taken from [pendingAltSvcFrames]; none (an empty array) when a frame
     * came after the learner found none and the learner goes on; null when none waits and the learner stopped.
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private fun takeAltSvcFrames(): Array<PendingAltSvcFrame>? {
        val batch = pendingAltSvcFrames.exchange(emptyMap())
        if (batch.isNotEmpty()) return batch.values.sortedBy { it.seq }.toTypedArray()
        altSvcFrameLearner.store(false)
        // a frame that came after the exchange and found the learner still marked running is taken here
        if (pendingAltSvcFrames.load().isEmpty() || !altSvcFrameLearner.compareAndSet(false, true)) return null
        return emptyArray()
    }

    /** Learns [frames] in order (under [altSvcLock]); what a store throws goes to [failures]. */
    private fun learnAltSvcFrameBatch(
        frames: Array<PendingAltSvcFrame>,
        failures: ArrayList<Exception>,
    ) {
        // a store that is behind learns nothing until it took the network (RFC 7838 section 2.2): the frames are dropped
        if (storeBehind) return
        for (f in frames) {
            // a store that throws (an application's own) loses this frame, not the ones after it
            try {
                altSvc.onAltSvcFrame(f.url, f.value)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                failures += e
            }
        }
    }

    /** Logs the [failures] of learning [frames] and marks them applied ([altSvcFramesApplied]). */
    private fun finishAltSvcFrames(
        frames: Array<PendingAltSvcFrame>,
        failures: ArrayList<Exception>,
    ) {
        failures.firstOrNull()?.let { e ->
            runCatching {
                if (events.logger.isEnabled(LogLevel.Warn)) {
                    events.logger.log(LogLevel.Warn, "${failures.size} ALTSVC frame(s) could not be stored", e)
                }
            }
        }
        altSvcFramesApplied.value = maxOf(altSvcFramesApplied.value, frames.last().seq)
    }

    /**
     * Learns the `Alt-Svc` of [r], the response to [url] (RFC 7838 section 3): freshness counts from the response's
     * generation, its `Age` and the time it took (section 3.1, [AltSvcCache.onResponse]).
     */
    private suspend fun learnAltSvc(
        url: io.ktor.http.Url,
        r: HttpResponseData,
        verifiedTls: Boolean,
    ) = storeOr(Unit) {
        // a store that is behind learns nothing until it took the network (RFC 7838 section 2.2)
        if (storeBehind) return@storeOr
        altSvc.onResponse(
            url,
            r.statusCode.value,
            r.headers.getAll("Alt-Svc").orEmpty(),
            verifiedTls,
            ageValues = r.headers.getAll(HttpHeaders.Age).orEmpty(),
            responseDelayMillis = getTimeMillis() - r.requestTime.timestamp,
        )
    }

    /**
     * Runs [block] under [altSvcLock], then writes the store's new content, if any, outside it (threat-model 3.18). A
     * snapshot taken under the lock is written even when the caller is cancelled meanwhile: nobody else would write it.
     */
    private suspend fun <T> altSvcUpdate(block: () -> T): T = altSvcUpdateWritten(block).first

    /**
     * [altSvcUpdate] for a call that reads or learns alternatives, or [otherwise] when the application's [AltSvcStore] threw:
     * a call does not fail for its store (RFC 7838 section 2.4: Alt-Svc is optional), least of all one the server answered,
     * whose caller would take it for one that did not reach the server. Logged at most once per 5 minutes.
     */
    private suspend fun <T> storeOr(
        otherwise: T,
        block: () -> T,
    ): T =
        try {
            altSvcUpdate(block)
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive() // the call's own cancellation is no failure of the store
            if (altSvcStoreWarning.tryAcquire()) {
                runCatching {
                    if (events.logger.isEnabled(LogLevel.Warn)) {
                        events.logger.log(
                            LogLevel.Warn,
                            "the Alt-Svc store threw while a request read or changed its alternatives; requests go on without " +
                                "that; reported at most once per 5 minutes",
                            e,
                        )
                    }
                }
            }
            otherwise
        }

    /** [altSvcUpdate], and whether the store's file holds the change (true without one to write). */
    private suspend fun <T> altSvcUpdateWritten(block: () -> T): Pair<T, Boolean> {
        val (value, write) = altSvcLock.withLock { block() to altSvc.takePendingWrite() }
        return value to (write == null || withContext(NonCancellable) { altSvcWriteLock.withLock { write() } })
    }

    /**
     * HTTP/3 against HTTP/1.1 (docs/guide/ktor.md): connection setups race ([ProtocolRace]); the request runs once, on the winner.
     * A broken alternative goes straight to HTTP/1.1; HTTP/3 failing while HTTP/1.1 works marks it broken. An HTTP/1.1
     * connection that lost the race is closed; when both setups fail, the HTTP/1.1 failure is the result (the race already
     * was the one HTTP/1.1 attempt, RFC 8305 section 5).
     */
    private suspend fun raced(
        t: H3Target,
        data: HttpRequestData,
        callContext: CoroutineContext,
        network: String?,
        extraHeaders: List<Pair<String, String>>,
        d: ProtocolDiagnostics,
        // one resolution for both sides of the race and a fallback after it (RFC 8305 section 3)
        dns: RequestDns = config.newRequestDns(events.dnsObserver(data)),
        // the TCP side's: an HTTPS record's endpoint (RFC 9460 section 3) instead of the origin's addresses
        tcpDns: RequestDns = dns,
        // a failure to set up any connection is EndpointUnreachable: the next endpoint of the records is tried
        setupFailures: Boolean = false,
    ): HttpResponseData {
        racedHeadersForTest?.invoke(extraHeaders)
        // read now: the lost setup's settlement runs after this attempt's budget left the request
        val capped = data.budgetCapped()
        val origin = originKey(data.url)
        val alt = "${t.host}:${t.port}"
        val rtts = rtts // this network's: what the attempt measures says nothing about the next one
        val (broken, confirmed, kept) =
            altSvcLock.withLock {
                Triple(brokenAltSvc.brokenReason(origin, alt), brokenAltSvc.quicConfirmedOn(network), rtts.find(origin))
            }
        if (broken != null) {
            d.brokenSince = broken
            val opened = if (setupFailures) openOrUnreachable(data, tcpDns) else null
            return tcp(data, callContext, ProtocolReason.BrokenAlternative, d, opened, tcpDns)
        }
        // an established HTTP/3 connection is used as is: the race is about setting one up
        if (h3.existing(t) != null) {
            selected(data, HttpProtocolVersion.HTTP_3_0, ProtocolReason.ExistingConnection, d)
            return h3WithFallback(t, data, callContext, d, extraHeaders, dns, tcpDns = tcpDns, setupFailures = setupFailures)
        }
        val rtt = kept?.rttVia(dns.sort()::sourceOf)
        // the HTTP/3 attempt outlives a lost race: it fills the pool for the next request, or marks the alternative broken.
        // A 0-RTT connection is usable before its handshake, but on a network where QUIC was never seen working it must
        // complete the handshake to win (as Chromium requires confirmation there): a path that drops UDP then loses to
        // HTTP/1.1 at once instead of holding the request until the connect timeout
        val attempt = h3.newAttempt()
        val h3Attempt =
            setupScope.async {
                if (confirmed) h3.connection(t, data, dns, attempt) else h3.handshakenConnection(t, data, dns, attempt)
            }
        var bothFailedH3: Throwable? = null
        val result =
            try {
                race.race<Any>({ h3Attempt.await() }, { h1.openOrLost(data, tcpDns) }, rtt, confirmed, onLoser = {
                    (it as? H1Pool.Opened)?.let { o -> h1.recycle(o) } // unused: back to the pool, or its HTTP/2 stream given back
                }, onBothFailed = { bothFailedH3 = it })
            } catch (e: CancellationException) {
                // the call was cancelled while its setups ran: the QUIC one goes on without it, so its outcome still has
                // an owner (it confirms QUIC or marks the alternative, as after a lost race) and close() can end it
                settleLostQuic(h3Attempt, network, origin, alt, capped, attempt, rtts, dns)
                throw e
            } catch (e: Throwable) {
                // both setups failed: the TCP failure is the call's, HTTP/3's is in it (suppressed) and in the diagnostics
                d.raced(race.headStart(rtt, confirmed))
                d.transport = Transport.Tcp
                val h3Failure = bothFailedH3
                if (h3Failure != null && h3Failure !is CancellationException) {
                    d.h3Failure = h3Failure
                    d.fallback = classifyH3Failure(h3Failure)
                }
                // either side's failure is the server's refusal of this client's credentials: the call's answer, as in
                // openOrUnreachable, not a failed endpoint (endpoint-selection.md, row CC); TCP's first, the call's failure
                if (!setupFailures || e.isCredentialRefusal()) throw e
                if (h3Failure != null && h3Failure !is CancellationException && h3Failure.isCredentialRefusal()) throw h3Failure
                // no mark yet: nothing worked, so HTTP/3's failure says nothing of the endpoint until another path serves
                // the call (autoWithRecords)
                val marks =
                    h3Failure != null && h3Failure !is CancellationException && !isTransientRefusal(h3Failure) &&
                        !resumptionOnly(h3Failure) && !timeoutUnderCap(h3Failure, capped)
                throw EndpointUnreachable(e, marks, h3Failure, attempt.epoch)
            }
        // the TCP side is HTTP/2 when the server picked h2 in ALPN
        val winner =
            when {
                result.winner == Protocol.H3 -> HttpProtocolVersion.HTTP_3_0
                result.value is H1Pool.LostBeforeRequest -> HttpProtocolVersion.HTTP_2_0
                (result.value as H1Pool.Opened).h2 != null -> HttpProtocolVersion.HTTP_2_0
                else -> HttpProtocolVersion.HTTP_1_1
            }
        val headStart = race.headStart(rtt, confirmed)
        events.emit("raceEnded") { raceEnded(data, winner, headStart, result.h3Failure) }
        d.raced(headStart)
        if (result.winner == Protocol.H1) {
            // HTTP/3 failed first, or had not answered yet when HTTP/1.1 was ready
            d.h3Failure = result.h3Failure
            d.fallback = classifyH3Failure(result.h3Failure) ?: FallbackReason.H3NotReady
        }
        if (result.winner == Protocol.H3) selected(data, winner, ProtocolReason.Race, d) // the TCP side: once its exchange starts
        return when (result.winner) {
            Protocol.H3 -> {
                val conn = result.value as io.kuicksilver.http3.Http3Connection
                // QUIC works here and the alternative works only once the handshake completed, not on a 0-RTT start (this
                // side's handshake completion, RFC 9001 section 4.1.1, not its confirmation, section 4.1.2, which comes with
                // HANDSHAKE_DONE; Chromium marks QUIC working when the handshake completes too); the RTT is a measured one then. A failed
                // handshake marks nothing here: the request's fallback marks the alternative broken
                @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
                if (conn.quic.isHandshakeComplete) {
                    recordQuicWorking(network, rtts, origin, alt, conn, dns)
                } else {
                    // no call waits for it: a close ends it, or the cleanup would wait for a handshake on a path gone silent
                    keepLostSetup(
                        setupScope.launch {
                            if (runCatching { conn.quic.awaitHandshake() }.isSuccess) {
                                recordQuicWorking(network, rtts, origin, alt, conn, dns)
                            }
                        },
                    )
                }
                h3WithFallback(t, data, callContext, d, extraHeaders, dns, prefer = conn, tcpDns = tcpDns, setupFailures = setupFailures)
            }

            Protocol.H1 -> {
                settleLostQuic(h3Attempt, network, origin, alt, capped, attempt, rtts, dns)
                val lost = result.value as? H1Pool.LostBeforeRequest
                if (lost != null) {
                    // the TCP setup completed and won; its new HTTP/2 connection was refused before it took the request
                    // (over TLS 1.3, the server's alert after the client's side of the handshake): the call fails as over
                    // TCP, with the events and diagnostics of a loss after the request got its stream
                    d.transport = Transport.Tcp
                    if (d.connectionTransport == Transport.Quic) d.connection = null
                    h1.announceLost(data, lost.lost) { selected(data, it, ProtocolReason.Race, d) }
                    throw lost.loss
                }
                tcp(data, callContext, ProtocolReason.Race, d, result.value as H1Pool.Opened, tcpDns)
            }
        }
    }

    /**
     * QUIC setups that lost their race, or whose call was cancelled, their settlements ([settleLostQuic]) and the waits for
     * the handshake of a 0-RTT connection that won: they go on only to fill the pool, to note that QUIC works or to mark the
     * alternative broken, no call waits for them. [close] cancels them (Ktor's close() lets running requests finish, and these are none), so a closed engine
     * ends at once instead of after a setup's own bound, the connect or the handshake timeout.
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private val lostSetups = kotlin.concurrent.atomics.AtomicReference<Set<Job>>(emptySet())

    /** [setup] is one no call waits for ([lostSetups]): it ends with the engine's close, or on its own before. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private fun keepLostSetup(setup: Job) {
        while (true) {
            val s = lostSetups.load()
            if (lostSetups.compareAndSet(s, s + setup)) break
        }
        setup.invokeOnCompletion {
            while (true) {
                val s = lostSetups.load()
                if (lostSetups.compareAndSet(s, s - setup)) break
            }
        }
        if (closed) setup.cancel() // lost as the engine closed: close() may have looked at the set before it was added
    }

    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private fun cancelLostSetups() {
        for (j in lostSetups.load()) j.cancel()
    }

    /**
     * [h3Attempt] lost its race, or its call was cancelled: once it is settled, QUIC is confirmed on [network] or [alt] of
     * [origin] is marked broken. Called while the call is still in flight.
     */
    private fun settleLostQuic(
        h3Attempt: kotlinx.coroutines.Deferred<io.kuicksilver.http3.Http3Connection>,
        network: String?,
        origin: String,
        alt: String,
        // the setup ran under a capped budget (ConnectBudget.capped): its timeout marks nothing
        capped: Boolean,
        attempt: AttemptNetwork,
        // the RTTs of the network the setup began on, and its resolution
        rtts: OriginRtts,
        dns: RequestDns,
    ) {
        keepLostSetup(h3Attempt)
        // started now, while the call is still in flight (the scope takes it), not when the setup ends: by then the engine
        // may be closed with nothing in flight, and the settlement would never run
        val settle =
            setupScope.launch {
                h3Attempt.join()
                // a 0-RTT connection counts once its handshake completed (or failed)
                val outcome =
                    h3Attempt.getCompletionExceptionOrNull()
                        ?: runCatching { h3Attempt.getCompleted().quic.awaitHandshake() }.exceptionOrNull()
                ensureActive() // ended by close(): nothing is marked
                if (outcome == null) {
                    // lost the race, but QUIC works here
                    val conn = h3Attempt.getCompleted()
                    val path = pathOf(conn, dns)
                    altSvcLock.withLock {
                        brokenAltSvc.confirmQuic(network)
                        rtts.remember(origin, conn.quic.stats.smoothedRtt, path)
                    }
                } else if (outcome !is CancellationException && !isTransientRefusal(outcome) && !resumptionOnly(outcome) &&
                    !timeoutUnderCap(outcome, capped)
                ) {
                    // a refusal (CONNECTION_REFUSED) is no failure of the alternative: the next call tries it again
                    markBroken(origin, alt, classifyH3Failure(outcome) ?: FallbackReason.Other, attempt.epoch)
                }
            }
        // also when close() ended it before it ran
        settle.invokeOnCompletion { raceLoserSettledForTest?.invoke() }
        keepLostSetup(settle)
    }

    /**
     * QUIC completed a handshake on [network] through [alt] of [origin], with [conn]'s measured RTT, which goes to [rtts]:
     * those of the network the attempt began on.
     */
    private suspend fun recordQuicWorking(
        network: String?,
        rtts: OriginRtts,
        origin: String,
        alt: String,
        conn: io.kuicksilver.http3.Http3Connection,
        dns: RequestDns,
    ) {
        val path = pathOf(conn, dns)
        altSvcLock.withLock {
            brokenAltSvc.confirmQuic(network)
            brokenAltSvc.markWorking(origin, alt)
            rtts.remember(origin, conn.quic.stats.smoothedRtt, path)
        }
    }

    /** Where [conn] goes, with the source address the system has for it; null without one. Reads literals, looks nothing up. */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)
    private fun pathOf(
        conn: io.kuicksilver.http3.Http3Connection,
        dns: RequestDns,
    ): QuicPath? {
        val remote = (conn.quic.activePath ?: conn.quic.paths.firstOrNull())?.remoteAddress ?: return null
        val ip = WebSocketConnecting.peerIp(remote) ?: return null
        val address = TcpAddress(if (isIpv4Mapped(ip)) ip.copyOfRange(12, 16) else ip, remote.port)
        return dns.sort().sourceOf(address)?.let { QuicPath(address, it) }
    }

    /** Runs once a records endpoint's new QUIC connection over QUIC alone completed its handshake ([h3Alone]; tests). */
    internal var h3AloneHandshakeDoneForTest: (suspend () -> Unit)? = null

    /** Gets the extra header fields of each h3/TCP race (`Alt-Used`) as it starts (tests). */
    internal var racedHeadersForTest: ((List<Pair<String, String>>) -> Unit)? = null

    /** Runs after a stall's backoff was walked down for one origin and alternative (tests). */
    internal var stallDecayedForTest: (() -> Unit)? = null

    /** The backoff level of [alt]'s broken mark for [origin], -1 without one (tests). */
    internal suspend fun altSvcLevelForTest(
        origin: String,
        alt: String,
    ): Int = altSvcLock.withLock { brokenAltSvc.levelForTest(origin, alt) }

    /** Ends [alt]'s broken mark for [origin] now, keeping its level (tests). */
    internal suspend fun expireAltSvcMarkForTest(
        origin: String,
        alt: String,
    ) = altSvcLock.withLock { brokenAltSvc.expireForTest(origin, alt) }

    /** Called once the HTTP/3 setup that lost a race is settled: QUIC confirmed, the alternative marked broken, or neither (tests). */
    internal var raceLoserSettledForTest: (() -> Unit)? = null

    /** Test hook: runs once a request's HTTPS records were resolved (or its upgrade decided), still in the connect timeout. */
    internal var httpsResolvedForTest: (suspend () -> Unit)? = null

    /** The cached alternatives for the origin of [url] (tests). */
    internal suspend fun altSvcSnapshot(url: io.ktor.http.Url): List<AltSvcEntry> =
        altSvcLock.withLock { config.http3.altSvcStore.get(originKey(url)) }

    /** The engine's table sizes (the resource probe, [KuicksilverClientProbe]). */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    internal suspend fun probeSizes(): Map<String, Long> {
        val h1Pool = h1.pool
        val (broken, srtt) = altSvcLock.withLock { brokenAltSvc.size to rtts.size }
        return linkedMapOf(
            "client.h1Live" to h1Pool.liveCount.toLong(),
            "client.h1Idle" to h1Pool.idleCount.toLong(),
            "client.h1Routes" to h1Pool.routeCount.toLong(),
            "client.h1Waiters" to h1Pool.waiterCount.toLong(),
            "client.h1Sessions" to (h1.sessions.size() + h1.tunnelSessions.size()).toLong(),
            "client.h2Connections" to h1.h2.connectionCount.toLong(),
            "client.h2Streams" to h1.h2.streamCount.toLong(),
            "client.h2Routes" to h1.h2.routeCount.toLong(),
            "client.h2Refused" to h1.h2Refused.size.toLong(),
            "client.h3Connections" to h3.connectionsForProbe().toLong(),
            "client.h3WebTransportSessions" to h3.webTransportSessions.value.toLong(),
            "client.brokenAltSvc" to broken.toLong(),
            "client.srtt" to srtt.toLong(),
        )
    }

    /** Whether an HTTP/3 connection to the origin of [url] is open (tests). */
    internal suspend fun hasH3Connection(url: io.ktor.http.Url): Boolean = h3.existing(H3Target(url.host, url.host, url.port)) != null

    private fun originKey(url: io.ktor.http.Url): String = originKeyOf(url)

    /**
     * The key of an alternative (a broken mark's, a tried endpoint's): `host:port` with the host as an [H3Target] keeps
     * it, so a mark made for a connection's target is found for the name an `Alt-Svc` field, an HTTPS record
     * or a URL spells otherwise.
     */
    private fun altKey(
        host: String,
        port: Int,
    ): String = "${canonicalHost(host)}:$port"

    /**
     * `Auto` (RFC 7838): HTTP/3 to a live alternative the origin announced, with `Alt-Used`; otherwise HTTP/1.1,
     * learning `Alt-Svc` from its responses (always over verified TLS here: the engine's TLS rejects what the trust
     * configuration rejects). A 421 from the alternative drops that alternative, the origin's others stay (RFC 7838
     * section 6), and the request goes to the origin over HTTP/1.1.
     */
    private suspend fun auto(
        data: HttpRequestData,
        callContext: CoroutineContext,
        origin: H3Target,
        webSocket: Boolean,
        network: String?,
        d: ProtocolDiagnostics,
    ): HttpResponseData {
        val url = data.url
        val originKey = originKey(url)
        // a broken alternative is passed over for the next fresh one (the engine's mark rule, docs/spec/endpoint-selection.md)
        var storeFailed = true
        val alt =
            storeOr(null) {
                altSvc
                    .h3For(url) { brokenAltSvc.brokenReason(originKey, altKey(it.host ?: url.host, it.port)) == null }
                    .also { storeFailed = false }
            }
        // a store that could not be read: no alternative, and the diagnostics say why
        val noAlternative = if (storeFailed) ProtocolReason.AltSvcStoreFailed else ProtocolReason.NoAlternative
        // the origin's HTTPS records (RFC 9460), when looked up: SVCB resolution decides where to connect (section 3)
        val records = httpsRecords
        if (records != null && hasHttpsRecords(url.host)) {
            val reason = noAlternative.takeIf { storeFailed }
            return autoWithRecords(data, callContext, webSocket, network, d, records, alt, reason = reason)
        }
        var misdirected = false
        if (alt != null) {
            val altHost = alt.host ?: url.host
            val t = H3Target(url.host, altHost, alt.port)
            d.alternative(altHost, alt.port, AlternativeSource.AltSvc)
            if (!webSocket || h3.canConnectProtocol(t)) {
                events.emit("altSvcUsed") { altSvcUsed(data, altUsedValue(altHost, alt.port)) }
                val r =
                    try {
                        raced(t, data, callContext, network, listOf("alt-used" to altUsedValue(altHost, alt.port)), d)
                    } catch (e: Throwable) {
                        removeMisdirecting(url, alt, e)
                        throw e
                    }
                removeMisdirecting(url, alt, d.h3Failure)
                // the origin's Alt-Svc on any answer, over HTTP/3 as over HTTP/1.1 (broken alternative, lost race, fallback): a
                // new list or `clear` replaces the cached one (RFC 7838 section 3); a 421 is not authoritative and changes
                // nothing (RFC 9110 section 15.5.20), except that one from the alternative removes it (below, RFC 7838 section 6)
                learnAltSvc(url, r, verifiedTls = url.protocol.isSecure())
                if (r.statusCode.value != 421 || r.version != HttpProtocolVersion.HTTP_3_0) return r
                r.drop(data)
                storeOr(Unit) { altSvc.removeAlternative(url, alt) }
                if (!data.body.isReplayable()) {
                    throw RequestBodyConsumedException(
                        "421 Misdirected Request from the alternative, and the request body was already consumed",
                    )
                }
                data.countRepeat(d.attempts + 1) // the alternative's 421 was one; the origin over HTTP/1.1 is the next
                misdirected = true
            }
        }
        val r =
            tcp(
                data,
                callContext,
                // after the alternative's 421 it is gone: no alternative, whatever the request (a WebSocket included)
                if (alt != null && webSocket && !misdirected) ProtocolReason.WebSocket else noAlternative,
                d,
            ) { if (misdirected && d.fallback != FallbackReason.H2Refused) d.fallback = FallbackReason.MisdirectedRequest }
        learnAltSvc(url, r, verifiedTls = url.protocol.isSecure())
        return r
    }

    /**
     * Removes [alt] when it answered this call's Extended CONNECT (a WebSocket's) with 421, which reaches the engine as
     * HTTP/3's [failure] and not as a response: RFC 7838 section 6 holds for it as for a request's 421. True when it did.
     */
    private suspend fun removeMisdirecting(
        url: io.ktor.http.Url,
        alt: AltSvcEntry,
        failure: Throwable?,
    ): Boolean {
        if ((failure as? Http3Exception.ConnectRejected)?.status != 421) return false
        storeOr(Unit) { altSvc.removeAlternative(url, alt) }
        return true
    }

    /**
     * RFC 9460 section 9.5 for an `http` [data]: the `https` URL is the same one with the scheme replaced and port 80 made
     * 443; when the HTTPS records of that URL have an AliasMode or a compatible ServiceMode record, the answer is a 307
     * (Temporary Redirect) to it, made here without any connection, which Ktor's `HttpRedirect` follows as it follows a
     * 307 from a server, and a client without it sees. It carries no more trust than a cleartext 307 (section 9.5, MUST
     * NOT): nothing is remembered beyond the records' TTL. Null to go on over http (no records, or a failed lookup over
     * plain DNS); a failed lookup over protected DNS abandons the request (section 3.1).
     */
    @OptIn(
        io.kuicksilver.annotations.ExperimentalKuicksilverApi::class,
        InternalAPI::class,
        io.kuicksilver.annotations.InternalKuicksilverApi::class,
    )
    private suspend fun httpsUpgrade(
        records: HttpsRecords,
        data: HttpRequestData,
        callContext: CoroutineContext,
        // the request's resolution, whose origin addresses are looked up meanwhile; null: through a proxy that takes
        // names, which looks them up itself (RFC 9460 section 3.2): none here, and no HTTP/3 (a TCP proxy)
        dns: RequestDns?,
        // the source's protection, read once by the caller for a proxied request
        secure: Boolean = config.network.httpsRecords.isSecure(),
    ): HttpResponseData? {
        val url = data.url
        val https =
            io.ktor.http
                .URLBuilder(url)
                .apply {
                    protocol = io.ktor.http.URLProtocol.HTTPS
                    port = if (url.specifiedPort == 0 || url.specifiedPort == 80) io.ktor.http.DEFAULT_PORT else url.specifiedPort
                }.build()
        // waited for as before an https request: while the origin's addresses resolve and the extra wait after them
        // (section 5.1), all of it for a secure source (section 3.1); an answer that comes later is cached for the next
        // set inside the scope, as it is made: a decision made as the connect timeout fires is the decision (the timeout
        // dropped it, also when it landed while the scope completed, and a secure source's request failed); boxed, as the
        // decision itself may be null
        var decided: List<Boolean?>? = null
        // section 8: an h3 record is compatible only while HTTP/3 can be used, with HTTP/3 on and the kill switch read (once:
        // the https request after the redirect reads it again, as every https request does)
        val quic = dns != null && config.http3.enabled && http3Allowed()
        // the call's own connect timeout (HttpTimeout's, else the engine's), as for the https request's resolution
        val connectTimeout = data.baseConnectTimeoutMillis(config).milliseconds
        withTimeoutOrNull(connectTimeout) {
            coroutineScope {
                val query =
                    async {
                        records.upgradesToHttps(
                            https.host,
                            https.port,
                            supportedAlpn(webSocket = false, quic = quic),
                            echFromRecords,
                        )
                    }
                // none through a proxy that takes names (a Job that never ends: the records alone decide)
                val addresses: kotlinx.coroutines.Job =
                    if (dns != null) {
                        resolving(records, dns, url.host, connectTimeout)
                    } else {
                        kotlinx.coroutines.Job()
                    }
                select {
                    query.onJoin {}
                    addresses.onJoin {}
                }
                if (secure) {
                    query.join()
                } else if (!query.isCompleted) {
                    withTimeoutOrNull(config.network.httpsRecordWait) { query.join() }
                }
                val answer =
                    if (query.isCompleted && !query.isCancelled) {
                        query.getCompleted()
                    } else if (secure) {
                        null
                    } else {
                        false
                    }
                query.cancel()
                decided = listOf(answer)
                httpsResolvedForTest?.invoke()
            }
        }
        val made = decided
        val upgrade =
            if (made != null) {
                made[0]
            } else if (secure) {
                null
            } else {
                false
            }
        if (upgrade == null && secure) {
            throw kotlinx.io.IOException(
                "the HTTPS records of ${https.host} could not be resolved over the secure DNS source before an http request: " +
                    "the request is abandoned (RFC 9460 sections 3.1 and 9.5)",
            )
        }
        if (upgrade != true) return null
        return HttpResponseData(
            io.ktor.http.HttpStatusCode.TemporaryRedirect,
            io.ktor.util.date
                .GMTDate(),
            io.ktor.http.headersOf(HttpHeaders.Location, https.toString()),
            HttpProtocolVersion.HTTP_1_1,
            io.ktor.utils.io.ByteReadChannel.Empty,
            callContext,
        )
    }

    /** One connection attempt of [autoWithRecords]: QUIC to [h3] and TCP to [tcp] (the origin itself with [tcpToOrigin]). */
    private class Attempt(
        val h3: HttpsEndpoint?,
        val tcp: HttpsEndpoint?,
        val tcpToOrigin: Boolean,
        /** [h3] is an Alt-Svc alternative (with `Alt-Used`), not an endpoint of the origin's records. */
        val altSvc: Boolean,
        /** [h3] or [tcp] came from the origin's HTTPS records. */
        val fromRecords: Boolean,
    )

    /**
     * `Auto` with HTTPS records (RFC 9460 sections 3 and 9): SVCB resolution of the origin gives the endpoints, tried in
     * order with fallback to the next when one cannot be connected to (section 3: "Clients SHOULD try higher-priority
     * alternatives first, with fallback to lower-priority alternatives"); each over the transports its ALPN set allows,
     * QUIC and TCP racing as for an alternative (section 7.1.2), TCP to the endpoint's TargetName and port, TLS and the
     * request naming the origin (sections 2.3 and 9.1, MUST). When they all fail, or there are none, the request goes to the
     * origin as without records (section 3: "the client now attempts to use non-SVCB connection modes"). A cached Alt-Svc
     * alternative comes first, its TCP side going to the origin's first TCP endpoint.
     *
     * A request that needs no new connection needs no records, which say how to set one up: an open HTTP/3 connection that
     * the records or an alternative led to takes it at once; beside an open connection to the origin itself, HTTP/3 or TCP,
     * the records are waited for `network { httpsRecordWait }` at most (they may name another endpoint, or offer HTTP/3), and
     * then it goes there. That holds for ECH from the records (RFC 9848 section 5.3 is about a
     * ClientHello, and none goes out) and for a protected source (RFC 9460 section 3.1 is about reaching the service, which
     * the open connection did, after a resolution that completed). When the connection turns out closed, the request comes
     * back here and waits for the records as any other.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun autoWithRecords(
        data: HttpRequestData,
        callContext: CoroutineContext,
        webSocket: Boolean,
        network: String?,
        d: ProtocolDiagnostics,
        records: HttpsRecords,
        alt: AltSvcEntry?,
        // false: TCP alone (HTTP/3 off or switched off), the records' QUIC-only endpoints skipped
        quic: Boolean = true,
        // false: the responses' Alt-Svc is not learned
        learn: Boolean = true,
        // the reason of the non-SVCB connection to the origin; null: NoAlternative (WebSocket after an alternative)
        reason: ProtocolReason? = null,
        // false: QUIC alone (H3Only), the records' TCP-only endpoints skipped
        tcp: Boolean = true,
        // the non-SVCB connection to the origin of a mode that has its own (Preferred, the hints, H3Only); null: over TCP
        toOrigin: (suspend () -> HttpResponseData)? = null,
        // a TCP proxy that takes names (RFC 9460 section 3.2): every TCP connection goes through it, to the endpoint's
        // TargetName and port (RequestDns.tunnelTo), and no A or AAAA lookup is made here
        proxy: ResolvedProxy? = null,
        // a CONNECT-UDP proxy: every QUIC connection goes through it, to the endpoint's TargetName and port
        udpProxy: ConnectUdpProxy? = null,
        // the source's protection (RFC 9460 section 3.1), read once per request; a proxied request gets here only when the
        // source is private (section 3.2)
        secure: Boolean = config.network.httpsRecords.isSecure(),
    ): HttpResponseData {
        val viaProxy = proxy != null || udpProxy != null
        val url = data.url
        // the records phase, the resolution and every attempt below, has twice the connect timeout, and each attempt at most
        // one, all its setups included; the origin after it gets one of its own (RFC 9460 section 3: the non-SVCB
        // connection is never starved)
        val connectTimeout = data.baseConnectTimeoutMillis(config).milliseconds
        var outOfTime = false
        val dns = config.newRequestDns(events.dnsObserver(data))
        val supported = supportedAlpn(webSocket, quic = quic, tcp = tcp)
        val altAuthority = alt?.let { (it.host ?: url.host) to it.port }
        var misdirected = false

        // a 421 from an Alt-Svc alternative removes it (RFC 7838 section 6), and the request goes on without it: true then
        suspend fun leavesAlternative(r: HttpResponseData): Boolean {
            if (alt == null || r.statusCode.value != 421 || r.version != HttpProtocolVersion.HTTP_3_0) return false
            r.drop(data)
            storeOr(Unit) { altSvc.removeAlternative(url, alt) }
            if (!data.body.isReplayable()) {
                throw RequestBodyConsumedException(
                    "421 Misdirected Request from the alternative, and the request body was already consumed",
                )
            }
            data.countRepeat(d.attempts + 1)
            misdirected = true
            return true
        }

        suspend fun overOpen(t: H3Target): HttpResponseData? {
            val r = overOpenHttp3(t, data, callContext, d, dns, stallWatch = tcp) ?: return null
            if (learn) learnAltSvc(url, r, verifiedTls = true)
            return r.takeIf { t.altUsed == null || !leavesAlternative(it) }
        }
        val altUsed = altAuthority?.let { altUsedValue(it.first, it.second) }
        val openHttp3 = if (quic && !webSocket) h3.openTarget(originKey(url), altUsed, udpProxy) else null
        if (openHttp3?.isAlternative == true) overOpen(openHttp3)?.let { return it }
        val openToOrigin = openHttp3?.takeUnless { it.isAlternative }
        var phase = ConnectBudget.recordsPhase(config.time, connectTimeout)

        suspend fun resolutions(besideOpen: Boolean) =
            awaitResolutions(
                records,
                url,
                dns,
                supported,
                secure,
                altAuthority,
                phase,
                echFromRecords,
                ownLookups = !viaProxy,
                besideOpen = besideOpen,
            )
        val besideOpenTcp = tcp && !webSocket && h1.hasOpen(data, proxy)
        val besideOpen = openToOrigin != null || besideOpenTcp
        var resolved = resolutions(besideOpen)
        if (besideOpen && (resolved == null || (resolved.first is HttpsResolution.Failed && secure))) {
            openToOrigin?.let { overOpen(it) }?.let { return it }
            if (besideOpenTcp) {
                val r =
                    onOpenConnection(data) { tcp(data, callContext, reason ?: ProtocolReason.NoAlternative, d, dns = dns, proxy = proxy) }
                if (r != null) {
                    if (learn) learnAltSvc(url, r, verifiedTls = true)
                    return r
                }
            }
            // the time that attempt took is not the records phase's
            phase = ConnectBudget.recordsPhase(config.time, connectTimeout)
            resolved = resolved ?: resolutions(false)
        }
        val (origin, altResolution) = resolved!!
        // the addresses the answers carried for endpoint names: no follow-up query for them (section 5); through a proxy
        // none is used, the proxy looks the TargetName up (section 3.2)
        if (!viaProxy) {
            for (r in listOf(origin, altResolution)) (r as? HttpsResolution.Endpoints)?.addresses?.forEach { (h, a) -> dns.seed(h, a) }
        }
        if (origin is HttpsResolution.Failed && secure) {
            // section 3.1: "the client SHOULD abandon its attempt to reach the service, even if the client is SVCB-optional"
            throw kotlinx.io.IOException(
                "the HTTPS records of ${url.host} could not be resolved over the secure DNS source (an error answer, a transport " +
                    "error or a timeout): the request is abandoned (RFC 9460 section 3.1)",
            )
        }
        // RFC 9848 section 5.1: every endpoint has `ech`, so the request is SVCB-reliant: no connection without the records'
        // ECH, neither the endpoint appended after AliasMode records (no SvcParams), nor the origin itself, nor an Alt-Svc
        // alternative whose own records give no `ech` (section 6: consistent with ECH, and the name stays hidden)
        val echReliant = origin is HttpsResolution.Endpoints && origin.echReliant
        // one ECH route per endpoint (the host's configured list, else the record's `ech`, RFC 9848), shared by its QUIC and
        // TCP sides: one retry for both
        val echRoutes = echRoutesFor(url.host)
        val originEndpoints =
            when (origin) {
                is HttpsResolution.Endpoints -> echRoutes.permitted(origin)

                // section 3: the AliasMode endpoint is appended "whether successful or not"
                is HttpsResolution.Failed -> listOfNotNull(origin.aliasEndpoint)

                HttpsResolution.None -> emptyList()
            }
        val attempts = ArrayList<Attempt>()
        if (altAuthority != null) {
            // section 9.3: a connection based on a cached Alt-Svc SHOULD be consistent with the alt-authority's HTTPS
            // records: their TargetName and port are used, and only where their ALPN set has h3 (Alt-Svc offers h3 only)
            val asIs = listOf(HttpsEndpoint(altAuthority.first, altAuthority.second, quic = true, tcp = false))
            // an SVCB-reliant origin's `ech` binds the alternative too (below), so its records stand beside the origin's
            val beside = (origin as? HttpsResolution.Endpoints)?.takeIf { it.echReliant }
            val altQuic =
                when (altResolution) {
                    is HttpsResolution.Endpoints -> echRoutes.permitted(altResolution, beside).filter { it.quic }

                    HttpsResolution.None -> asIs

                    // section 3.1: the alternative service is not reached when its protected resolution failed; after an
                    // AliasMode, the appended endpoint (section 3) is TCP only, so no h3 is consistent with it (section 9.3)
                    is HttpsResolution.Failed -> if (secure) emptyList() else altResolution.aliasEndpoint?.let { emptyList() } ?: asIs
                }
            val firstTcp = originEndpoints.firstOrNull { it.tcp }
            for ((i, e) in (if (echReliant) altQuic.filter { it.ech != null } else altQuic).withIndex()) {
                val toOrigin = i == 0 && firstTcp == null && !echReliant
                attempts += Attempt(e, firstTcp.takeIf { i == 0 }, toOrigin, altSvc = true, fromRecords = false)
            }
        }
        for (e in originEndpoints) {
            attempts += Attempt(e.takeIf { quic && it.quic }, e.takeIf { tcp && it.tcp }, false, altSvc = false, fromRecords = true)
        }
        // why this request is on TCP alone, or without Alt-Svc (HTTP/3 off or switched off, a store that is behind): a
        // record's TCP endpoint that serves it says so too, as the origin would (an HTTP/3 one clears it, selected)
        reason?.let(::fallbackOf)?.let { d.fallback = it }
        val triedQuic = HashSet<String>()
        val triedTcp = HashSet<String>()

        fun echOf(e: HttpsEndpoint?): EchRoute? = echRoutes.of(e)
        var lastFailure: Throwable? = null
        var tried = 0
        // with no other way to the service (SVCB-reliant: RFC 9848 section 5.1), an endpoint over QUIC alone that is marked
        // broken is tried last rather than skipped: a mark says another path worked (BrokenAltSvc), and here there is none;
        // with one (TCP, or H3Only's HTTP/3 to the origin), it is skipped as an alternative (the engine's mark rule, docs/spec/endpoint-selection.md). Every
        // caller without TCP (H3Only) passes a toOrigin, so a request that is not SVCB-reliant always has the origin
        val noOtherPath = echReliant
        // the endpoints over QUIC alone, and those with TCP too whose setups both failed, in this call: marked broken once another way served it (BrokenAltSvc:
        // HTTP/3 failed where another path worked), so the next calls do not wait on them again: only for a failure that
        // says the endpoint does not work (EndpointUnreachable.marks), not for a TargetName that did not resolve
        val failedAlone = ArrayList<Triple<String, Throwable, Long>>()

        suspend fun markFailedAlone() {
            for ((key, e, on) in failedAlone) markBroken(originKey(url), key, classifyH3Failure(e) ?: FallbackReason.Other, on)
            failedAlone.clear()
        }
        // the mark an alternative was passed over for: what the diagnostics say when the origin serves the call over TCP
        var skippedAlternative: FallbackReason? = null
        val queue = ArrayDeque(attempts.map { it to false })
        while (queue.isNotEmpty()) {
            val (a, last) = queue.removeFirst()
            if (misdirected && a.altSvc) continue
            val tcpKey = if (a.tcpToOrigin) "" else a.tcp?.let { "${it.host}:${it.port}" }
            val tcpDns =
                when {
                    tcpKey == null || tcpKey in triedTcp || !tcp -> null
                    a.tcpToOrigin -> dns
                    proxy != null -> dns.tunnelTo(a.tcp!!.host, a.tcp.port, echOf(a.tcp))
                    else -> dns.connectTo(a.tcp!!.host, a.tcp.port, echOf(a.tcp))
                }
            val h3t =
                a.h3
                    ?.takeIf { altKey(it.host, it.port) !in triedQuic }
                    ?.let {
                        H3Target(
                            url.host,
                            it.host,
                            it.port,
                            echOf(it),
                            udpProxy = udpProxy,
                            source = if (a.altSvc) AlternativeSource.AltSvc else AlternativeSource.HttpsRecord,
                            altUsed = if (a.altSvc) altUsedValue(altAuthority!!.first, altAuthority.second) else null,
                            tcp = (a.tcp ?: originEndpoints.firstOrNull { e -> e.tcp })?.let { e -> e.host to e.port },
                        )
                    }
                    // a WebSocket takes HTTP/3 only where SETTINGS allow Extended CONNECT (RFC 9220): with a TCP side it
                    // goes there unless a pooled connection allows it already; with none, the QUIC connection is opened
                    // to learn it (h3Alone)
                    ?.takeIf { !webSocket || tcpDns == null || h3.canConnectProtocol(it) }
            if (h3t == null && tcpDns == null) continue
            // a marked endpoint over QUIC alone, or a marked Alt-Svc alternative when the records have endpoints: they are
            // tried in their order (section 3), where the alternative's TCP side would take the request to the first one's
            // TCP although its HTTP/3 may work. A dual endpoint's own mark is read by the race
            if (h3t != null && !last && if (tcpDns == null) h3.existing(h3t) == null else a.altSvc && originEndpoints.isNotEmpty()) {
                val broken = altSvcLock.withLock { brokenAltSvc.brokenReason(originKey(url), "${h3t.host}:${h3t.port}") }
                if (broken != null) {
                    if (a.altSvc) skippedAlternative = broken
                    if (noOtherPath) queue.addLast(a to true)
                    continue
                }
            }
            config.recordsEndpointForTest?.invoke((a.h3 ?: a.tcp)?.host ?: url.host, phase.left())
            if (phase.spent()) {
                // the records phase is over: the endpoints not tried yet are left out, the origin goes on with its own
                outOfTime = true
                if (lastFailure == null) lastFailure = data.connectTimeoutException(config, null)
                break
            }
            if (h3t != null) triedQuic += "${h3t.host}:${h3t.port}"
            if (tcpDns != null) triedTcp += tcpKey!!
            tried++
            // one reading of the phase for the attempt and its judgment: a timeout of an attempt that ends with the phase is
            // the phase running out, the last endpoint's included
            val left = phase.left()
            val endsWithPhase = phase.endsWithPhase(left)
            // ct, or what is left of the phase: every setup of this endpoint reads it (connectTimeoutMillis)
            data.attributes.put(ConnectBudgetKey, phase.attempt(left))
            // the diagnostics keep the HTTP/3 failure of an attempt before this one: another server's, not the alternative's
            val earlierH3Failure = d.h3Failure
            try {
                val r =
                    try {
                        attempt(a, h3t, tcpDns, data, callContext, network, d, dns, webSocket, altAuthority, proxy)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: EndpointUnreachable) {
                        throw e
                    } catch (e: Throwable) {
                        if (a.altSvc && alt != null) removeMisdirecting(url, alt, e)
                        // RR over HTTP/2: the server did not process the request (RFC 9113 section 8.7), so the next
                        // endpoint (RFC 9460 section 3), whatever the method, as over HTTP/3 (rv-plat12 m-E). HS: it was
                        // never sent (the HTTP/2 preface wait ended before it got its stream, or a repeat's connection
                        // could not be set up, whatever that failure is), a failed setup like any other, at no cost to the
                        // call's one repeat
                        if (data.attributes.contains(H2NotProcessedKey)) throw EndpointUnreachable(e)
                        if (e is io.ktor.client.network.sockets.ConnectTimeoutException) throw prefaceMissed(data, d, e) ?: e
                        throw e
                    } finally {
                        data.attributes.remove(ConnectBudgetKey)
                        // the attempt's own mark: a refusal on this endpoint says nothing of the next one or the origin
                        data.attributes.remove(H2NotProcessedKey)
                    }
                markFailedAlone()
                if (a.altSvc && alt != null) removeMisdirecting(url, alt, d.h3Failure.takeIf { it !== earlierH3Failure })
                if (learn) learnAltSvc(url, r, verifiedTls = true)
                if (!a.altSvc || !leavesAlternative(r)) return r
                // the request went over the alternative's HTTP/3, not to its TCP side: the origin, or the record's endpoint
                // that side was, is still to be tried (RFC 7838 section 6, "MAY retry the request ... at the origin"; RFC
                // 9460 section 3, "Clients SHOULD try higher-priority alternatives first")
                if (tcpDns != null) triedTcp -= tcpKey!!
            } catch (e: EndpointUnreachable) {
                lastFailure = e.cause
                // over QUIC alone the 421 is the cause; after a race it is what the fallback, which failed too, was for
                if (a.altSvc && alt != null &&
                    removeMisdirecting(url, alt, if (tcpDns == null) e.cause else d.h3Failure.takeIf { it !== earlierH3Failure })
                ) {
                    misdirected = true
                }
                if (endsWithPhase && e.cause?.isSetupTimeout() == true) outOfTime = true
                // TCP to the origin as the alternative's TCP side ran under the alternative's budget, which its HTTP/3 side
                // may have spent: the origin is still tried after the phase, with a connect timeout of its own (RFC 9460
                // section 3: the non-SVCB connection is never starved)
                if (a.tcpToOrigin) triedTcp -= ""
                val cause = e.cause
                // what h3Alone, or the race whose two setups failed, judged a failure of the endpoint itself
                // (marksAlternativeBroken), never on the origin's own key, which the origin's own connections are judged
                // under (but a raced alternative there is marked as without records), and not for a name that did not resolve
                val h3Failure = if (tcpDns == null) cause else e.h3Failure
                if (h3t != null && h3Failure != null && e.marks &&
                    (altKey(h3t.host, h3t.port) != altKey(url.host, url.port) || (a.altSvc && tcpDns != null)) &&
                    dns.resolvedSome(h3t.host)
                ) {
                    failedAlone += Triple(altKey(h3t.host, h3t.port), h3Failure, e.network)
                }
            }
        }
        // the non-SVCB connection: the origin over TCP, unless an attempt above already was exactly that; never for an
        // SVCB-reliant request (RFC 9848 section 5.1, MUST: "fallback would negate the privacy benefits of ECH")
        if ("" in triedTcp) throw lastFailure ?: IllegalStateException("no endpoint of the HTTPS records could be reached")
        if (echReliant) {
            throw kotlinx.io.IOException(
                (
                    if (outOfTime) {
                        "no endpoint of the HTTPS records of ${url.host} could be reached within twice the connect timeout"
                    } else if (tried > 0) {
                        "no endpoint of the HTTPS records of ${url.host} could be reached"
                    } else {
                        "no endpoint of the HTTPS records of ${url.host} can carry this request"
                    }
                ) +
                    ", and all of them have an ech parameter: the request does not fall back to a connection without ECH " +
                    "(RFC 9848 section 5.1)",
                lastFailure,
            )
        }
        if (toOrigin != null) return toOrigin().also { markFailedAlone() }
        if (skippedAlternative != null && !misdirected) d.brokenSince = skippedAlternative
        val r =
            tcp(
                data,
                callContext,
                when {
                    alt != null && webSocket && !misdirected -> ProtocolReason.WebSocket
                    reason != null -> reason
                    skippedAlternative != null && !misdirected -> ProtocolReason.BrokenAlternative
                    else -> ProtocolReason.NoAlternative
                },
                d,
                dns = dns,
                proxy = proxy,
            ) { if (misdirected && d.fallback != FallbackReason.H2Refused) d.fallback = FallbackReason.MisdirectedRequest }
        markFailedAlone()
        if (learn) learnAltSvc(url, r, verifiedTls = true)
        return r
    }

    /**
     * A WebTransport session to [url] (HTTP/3 only, RFC 9220 and the WebTransport over HTTP/3 draft): with HTTPS records
     * looked up, the origin's SVCB resolution comes first, as for a request (RFC 9460 section 3; RFC 9848 section 5.3: no
     * ClientHello before it). The records' QUIC endpoints are tried in order, the next one when a connection cannot be set
     * up (a session the server refuses is the call's answer); then the origin, unless every endpoint has `ech` (section
     * 5.1, SVCB-reliant). A failed resolution over protected DNS abandons the session (RFC 9460 section 3.1). The
     * resolution and the endpoints share twice the connect timeout, each endpoint at most one; the origin gets its own.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    internal suspend fun webTransportSession(
        url: io.ktor.http.Url,
        request: io.kuicksilver.http3.Http3Request,
        protocols: List<String>,
    ): io.kuicksilver.http3.WebTransportSession {
        // the records phase, the resolution and every endpoint's connection, has twice the connect timeout, and each endpoint
        // at most one; the origin after it gets one of its own (RFC 9460 section 3), as on the request path
        val timeout = config.connectTimeout.inWholeMilliseconds
        val records = httpsRecords
        if (records == null || !hasHttpsRecords(url.host)) return h3.webTransport(url, request, protocols, timeout)
        val data =
            io.ktor.client.request
                .HttpRequestBuilder()
                .apply {
                    this.url.takeFrom(url)
                    method = io.ktor.http.HttpMethod("CONNECT")
                }.build()
        val dns = config.newRequestDns(events.dnsObserver(data))
        // on an open connection of the origin as a request ([autoWithRecords]); without room there, a new one is needed
        val open = h3.openTarget(originKey(url), webTransport = true)

        suspend fun overOpen(t: H3Target) =
            try {
                onOpenConnection(data) {
                    h3.webTransport(
                        url,
                        request,
                        protocols,
                        timeout,
                        endpoint = t,
                        endpointDns = dns,
                        unreachable = ::EndpointUnreachable,
                        callData = data,
                    )
                }
            } catch (_: EndpointUnreachable) {
                null
            }
        if (open?.isAlternative == true) overOpen(open)?.let { return it }
        val openToOrigin = open?.takeUnless { it.isAlternative }
        var phase = ConnectBudget.recordsPhase(config.time, config.connectTimeout)
        val secure = config.network.httpsRecords.isSecure()

        suspend fun resolutions(besideOpen: Boolean) =
            awaitResolutions(
                records,
                url,
                dns,
                supportedAlpn(webSocket = false, tcp = false),
                secure,
                null,
                phase,
                echFromRecords,
                besideOpen = besideOpen,
            )
        var resolved = resolutions(openToOrigin != null)
        if (openToOrigin != null && (resolved == null || (resolved.first is HttpsResolution.Failed && secure))) {
            overOpen(openToOrigin)?.let { return it }
            phase = ConnectBudget.recordsPhase(config.time, config.connectTimeout)
            resolved = resolved ?: resolutions(false)
        }
        val (origin, _) = resolved!!
        (origin as? HttpsResolution.Endpoints)?.addresses?.forEach { (h, a) -> dns.seed(h, a) }
        if (origin is HttpsResolution.Failed && secure) {
            throw kotlinx.io.IOException(
                "the HTTPS records of ${url.host} could not be resolved over the secure DNS source (an error answer, a transport " +
                    "error or a timeout): the WebTransport session is abandoned (RFC 9460 section 3.1)",
            )
        }
        val echReliant = origin is HttpsResolution.Endpoints && origin.echReliant
        val routes = echRoutesFor(url.host)
        val endpoints =
            when (origin) {
                is HttpsResolution.Endpoints -> routes.permitted(origin)
                is HttpsResolution.Failed -> listOfNotNull(origin.aliasEndpoint)
                HttpsResolution.None -> emptyList()
            }.filter { it.quic }
        var lastFailure: Throwable? = null

        var outOfTime = false
        for (e in endpoints) {
            config.recordsEndpointForTest?.invoke(e.host, phase.left())
            if (phase.spent()) {
                outOfTime = true
                break
            }
            val route = routes.of(e)
            // one reading of the phase for the attempt and its judgment: a timeout of an attempt that ends with the phase is
            // the phase running out, the last endpoint's included
            val left = phase.left()
            val endsWithPhase = phase.endsWithPhase(left)
            // ct, or what is left of the phase: the pool's connection setup reads it, and the session's deadline is it in
            // whole milliseconds rounded up (connectTimeoutMillis, the one conversion), never before the attempt's
            data.attributes.put(ConnectBudgetKey, phase.attempt(left))
            val budget = data.connectTimeoutMillis(config)
            try {
                return h3.webTransport(
                    url,
                    request,
                    protocols,
                    budget,
                    endpoint = H3Target(url.host, e.host, e.port, route, source = AlternativeSource.HttpsRecord),
                    endpointDns = dns.connectTo(e.host, e.port, route),
                    unreachable = ::EndpointUnreachable,
                    callData = data,
                )
            } catch (x: EndpointUnreachable) {
                lastFailure = x.cause
                if (endsWithPhase && x.cause?.isSetupTimeout() == true) outOfTime = true
            } finally {
                data.attributes.remove(ConnectBudgetKey)
            }
        }
        if (echReliant && outOfTime) {
            throw data.connectTimeoutException(
                config,
                lastFailure,
                "Connect timeout has expired twice over before an endpoint of the HTTPS records of ${url.host} set up the " +
                    "WebTransport session, and all of them have an ech parameter: no fallback to a connection without ECH " +
                    "(RFC 9848 section 5.1)",
            )
        }
        if (echReliant) {
            throw kotlinx.io.IOException(
                "no endpoint of the HTTPS records of ${url.host} could be reached, and all of them have an ech parameter: the " +
                    "WebTransport session does not fall back to a connection without ECH (RFC 9848 section 5.1)",
                lastFailure,
            )
        }
        // the non-SVCB connection, with a connect timeout of its own whatever the records phase took
        return h3.webTransport(url, request, protocols, timeout, endpointDns = dns, callData = data)
    }

    /** One attempt of [autoWithRecords]; a failure to connect, before the request went out, is [EndpointUnreachable]. */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun attempt(
        a: Attempt,
        h3t: H3Target?,
        tcpDns: RequestDns?,
        data: HttpRequestData,
        callContext: CoroutineContext,
        network: String?,
        d: ProtocolDiagnostics,
        dns: RequestDns,
        webSocket: Boolean,
        altAuthority: Pair<String, Int>?,
        // a TCP proxy that takes names: the TCP side goes through it (tcpDns: RequestDns.tunnelTo)
        proxy: ResolvedProxy? = null,
    ): HttpResponseData {
        // Alt-Used names the alt-authority of the Alt-Svc entry (RFC 7838 section 5), not an HTTPS record's TargetName
        val extra = altUsedHeader(h3t?.altUsed)
        if (h3t != null) {
            h3t.source?.let { d.alternative(h3t.host, h3t.port, it) }
            if (a.altSvc) events.emit("altSvcUsed") { altSvcUsed(data, altUsedValue(h3t.host, h3t.port)) }
        }
        if (a.fromRecords) {
            val e = a.h3 ?: a.tcp!!
            events.emit("httpsRecordUsed") { httpsRecordUsed(data, "${uriHost(e.host)}:${e.port}") }
        }
        return when {
            h3t != null && tcpDns != null -> {
                raced(h3t, data, callContext, network, extra, d, dns, tcpDns, setupFailures = true)
            }

            h3t != null -> {
                h3Alone(h3t, data, callContext, network, extra, d, dns, webSocket)
            }

            else -> {
                val opened = openOrUnreachable(data, tcpDns!!, proxy)
                tcp(
                    data,
                    callContext,
                    if (webSocket) ProtocolReason.WebSocket else ProtocolReason.HttpsRecord,
                    d,
                    opened,
                    tcpDns,
                    proxy = proxy,
                )
            }
        }
    }

    /** Runs [block] with [data] on an open connection alone ([OpenConnectionOnlyKey]); null when none is left that takes it. */
    private suspend fun <T : Any> onOpenConnection(
        data: HttpRequestData,
        block: suspend () -> T,
    ): T? {
        data.attributes.put(OpenConnectionOnlyKey, Unit)
        try {
            return block()
        } catch (_: NoOpenConnection) {
            return null
        } catch (e: Throwable) {
            // not processed there after the pool's repeats: another connection may take it (H2NotProcessedKey)
            if (e !is CancellationException && data.attributes.contains(H2NotProcessedKey)) return null
            throw e
        } finally {
            data.attributes.remove(OpenConnectionOnlyKey)
            data.attributes.remove(H2NotProcessedKey)
        }
    }

    /**
     * [data] on the open HTTP/3 connection to [t] ([H3Pool.openTarget]), before the origin's HTTPS records are asked for.
     * Null when it did not go out there, or may go again after the connection failed under it (as in [h3WithFallback]): it
     * then goes on as without that connection, and what is set up next decides whether the alternative is marked broken.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun overOpenHttp3(
        t: H3Target,
        data: HttpRequestData,
        callContext: CoroutineContext,
        d: ProtocolDiagnostics,
        dns: RequestDns,
        stallWatch: Boolean,
    ): HttpResponseData? {
        val broken = altSvcLock.withLock { brokenAltSvc.brokenReason(originKey(data.url), "${t.host}:${t.port}") }
        if (broken != null) return null
        t.source?.let { d.alternative(t.host, t.port, it) }
        if (t.altUsed != null) events.emit("altSvcUsed") { altSvcUsed(data, altUsedValue(t.host, t.port)) }
        selected(data, HttpProtocolVersion.HTTP_3_0, ProtocolReason.ExistingConnection, d)
        overQuic(d)
        return try {
            onOpenConnection(data) {
                try {
                    val tcpDns = t.tcp?.let { (host, port) -> dns.connectTo(host, port) } ?: dns
                    val reaches: (suspend () -> Boolean)? = if (stallWatch) ({ tcpReaches(data, tcpDns) }) else null
                    h3.execute(t, data, callContext, altUsedHeader(t.altUsed), dns, tcpReaches = reaches)
                } catch (e: H3NotSent) {
                    throw if (e.cause is NoOpenConnection) e.cause!! else e
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            val cause = if (e is H3NotSent) e.cause ?: e else e
            if (cause.isCredentialRefusal()) throw cause
            val again = e is QuicException || e is Http3Exception || e is QuicStalledException
            if (e !is H3NotSent && !(again && data.claimSentRepeat(data.body.isReplayable()))) throw e
            h3.onResumedServerCidChange(data.url.host, cause)
            // over TCP next (the alternative is avoided from here on): this call's own failure, not an earlier one's
            if (cause is QuicStalledException) d.h3Failure = cause
            if (e !is H3NotSent || e.tried || cause is Http3Exception.RequestNotProcessed) {
                val number = data.countRepeat(d.attempts + 1)
                events.emit("retry") { retry(data, number, cause) }
            }
            null
        }
    }

    /** The `Alt-Used` field for an alternative (RFC 7838 section 5); none without one. */
    private fun altUsedHeader(value: String?): List<Pair<String, String>> = if (value == null) emptyList() else listOf("alt-used" to value)

    /**
     * A TCP connection for [data] through [dns], or [EndpointUnreachable] when none could be set up. The server's refusal
     * of this client's credentials in the handshake ([io.kuicksilver.ktor.client.h1.isCredentialRefusal]: certificate_required,
     * or an alert about the certificate the client sent) is thrown as it is: every server of the origin that asks for one
     * would refuse the client again after a full handshake, and the call names the refusal as over any other path. Every
     * other failure is EndpointUnreachable, as any failed endpoint (RFC 9460 section 3): any other alert (unrecognized_name
     * at a TargetName, no_application_protocol, handshake_failure ...), which is about that endpoint's configuration, and
     * this side's failed verification of the endpoint's certificate, as every later endpoint is verified the same way.
     */
    private suspend fun openOrUnreachable(
        data: HttpRequestData,
        dns: RequestDns,
        proxy: ResolvedProxy? = null,
    ): H1Pool.Opened =
        try {
            h1.open(data, dns, proxy)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            if (e.isCredentialRefusal()) throw e
            throw EndpointUnreachable(e)
        }

    /**
     * An endpoint of the origin's HTTPS records over QUIC alone (`no-default-alpn`, RFC 9460 section 7.1.2, or a request
     * with no TCP: H3Only): HTTP/3 there, on the pooled connection first. A connection that fails, a WebSocket's endpoint
     * whose SETTINGS do not allow Extended CONNECT (RFC 9220 section 3), a request that HTTP/3 never sent, or an idempotent
     * one that failed before its response (as [h3WithFallback] repeats it), is [EndpointUnreachable]: the next endpoint is
     * tried. No broken mark is set here: [autoWithRecords] marks the endpoint
     * once another way served the call (BrokenAltSvc: HTTP/3 failed where another path worked), and reads the marks (a
     * marked endpoint is skipped, or tried last when there is no other path).
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun h3Alone(
        t: H3Target,
        data: HttpRequestData,
        callContext: CoroutineContext,
        network: String?,
        extraHeaders: List<Pair<String, String>>,
        d: ProtocolDiagnostics,
        dns: RequestDns,
        webSocket: Boolean,
    ): HttpResponseData {
        val origin = originKey(data.url)
        val alt = "${t.host}:${t.port}"
        // the connect timeout the handshake starts covers the SETTINGS wait of a WebSocket too
        val deadline =
            config.time.markNow() + data.connectTimeoutMillis(config).milliseconds
        val existing = h3.existing(t)
        val rtts = rtts // as in raced
        val attempt = h3.newAttempt()
        val conn =
            existing ?: try {
                h3.handshakenConnection(t, data, dns, attempt)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                // the server's refusal of this client's credentials is the call's answer, as over TCP (openOrUnreachable)
                if (e.isCredentialRefusal()) throw e
                // a connection that could not be set up, as a race's HTTP/3 side that never sent its request
                throw EndpointUnreachable(
                    e,
                    marks = marksAlternativeBroken(H3NotSent(e)) && !resumptionOnly(e) && !data.timedOutUnderCap(e),
                    network = attempt.epoch,
                )
            }
        if (existing == null) h3AloneHandshakeDoneForTest?.invoke()
        if (existing == null) recordQuicWorking(network, rtts, origin, alt, conn, dns)
        if (webSocket && peerAllowsExtendedConnect(conn, -deadline.elapsedNow()) != true) {
            // a connection the server's refusal of this client's credentials ended after this side's handshake (no SETTINGS
            // come then): the call's answer, as in the handshake above, not an endpoint without Extended CONNECT
            conn.credentialRefusal()?.let { throw it }
            throw EndpointUnreachable(ExtendedConnectRefused(alt))
        }
        selected(
            data,
            HttpProtocolVersion.HTTP_3_0,
            if (existing !=
                null
            ) {
                ProtocolReason.ExistingConnection
            } else {
                ProtocolReason.HttpsRecord
            },
            d,
        )
        overQuic(d)
        return try {
            h3.execute(t, data, callContext, extraHeaders, dns, conn)
        } catch (e: CancellationException) {
            throw e
        } catch (e: H3NotSent) {
            val cause = e.cause ?: e
            // a refusal of this client's credentials after its handshake completed (certificate_required one round trip
            // later, H3FailureFacts.refusedUnconfirmed) is the call's answer too, as in the handshake above
            if (cause.isCredentialRefusal()) throw cause
            throw EndpointUnreachable(cause, marks = marksEndpoint(e, cause, data), network = data.h3Network())
        } catch (e: Throwable) {
            if (e.isCredentialRefusal()) throw e
            // RFC 9110 section 9.2.2, as h3WithFallback: a request that went out goes on to the next endpoint only when it
            // is idempotent and its body can be sent again, only before any response, and once per call ("A client SHOULD
            // NOT automatically retry a failed automatic retry")
            if ((e is QuicException || e is Http3Exception) && data.claimSentRepeat(data.body.isReplayable())) {
                val number = data.countRepeat(d.attempts + 1)
                events.emit("retry") { retry(data, number, e) }
                throw EndpointUnreachable(e, marks = marksEndpoint(e, e, data), network = data.h3Network())
            }
            throw e
        }
    }

    /**
     * An endpoint whose TCP connection came up but whose server never sent its HTTP/2 preface within the attempt's budget
     * ([H2PrefaceMissedKey], RFC 9113 section 3.4) was not set up: [EndpointUnreachable], so the next endpoint is tried (RFC
     * 9460 section 3), for a request that may go again. Its HEADERS went out before the preface, so as any request that
     * went out it goes on only when it is idempotent and its body can be sent again, and once per call (RFC 9110 section
     * 9.2.2, [SentRepeatKey]); otherwise null: [e] is the call's failure, as before.
     */
    private fun prefaceMissed(
        data: HttpRequestData,
        d: ProtocolDiagnostics,
        e: io.ktor.client.network.sockets.ConnectTimeoutException,
    ): EndpointUnreachable? {
        if (!data.attributes.contains(H2PrefaceMissedKey)) return null
        data.attributes.remove(H2PrefaceMissedKey)
        if (!data.claimSentRepeat(data.body.isReplayable())) return null
        val number = data.countRepeat(d.attempts + 1)
        events.emit("retry") { retry(data, number, e) }
        return EndpointUnreachable(e)
    }

    /**
     * Whether [failure] of a request on an endpoint says the endpoint does not work, as [fallbackToH1] judges an alternative
     * (the engine's mark rule, docs/spec/endpoint-selection.md): not a refused or unprocessed request, one stream's error or a transient refusal
     * ([marksAlternativeBroken]), not a stall (judged on its own, [judgeStall]), a resumption-only failure, a close after GOAWAY (RFC 9114
     * section 5.2) or the loss of this client's own socket.
     */
    private fun marksEndpoint(
        failure: Throwable,
        cause: Throwable,
        data: HttpRequestData,
    ): Boolean =
        marksAlternativeBroken(failure) && cause !is QuicStalledException && !resumptionOnly(cause) &&
            !data.attributes.contains(H3NoBrokenMarkKey) && !data.timedOutUnderCap(cause)

    /**
     * Whether the peer's SETTINGS on [conn] allow Extended CONNECT, waited for within [left] (what the connect timeout has
     * left) and while [conn] lives, as `H3Session.awaitPeerSettings` waits; null: none came, or the connection closed first.
     */
    private suspend fun peerAllowsExtendedConnect(
        conn: io.kuicksilver.http3.Http3Connection,
        left: kotlin.time.Duration,
    ): Boolean? {
        conn.peerSettings.value?.let { return it.enableConnectProtocol }
        // a connection that ended already is found by the select below
        if (left <= kotlin.time.Duration.ZERO) return null
        return withTimeoutOrNull(left) {
            coroutineScope {
                val settings = async { conn.peerSettings.first { it != null } }
                try {
                    select {
                        settings.onAwait { it?.enableConnectProtocol }
                        // a connection that ended carries no WebSocket, whatever SETTINGS came with the end
                        conn.closed.onAwait { null }
                    }
                } finally {
                    settings.cancel()
                }
            }
        }
    }

    /**
     * The ALPN ids this request may use, for the SVCB ALPN sets (RFC 9460 section 7.1.2): a WebSocket's own TCP connection
     * is HTTP/1.1 (it takes HTTP/2 only on a connection that is there already, RFC 8441).
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private fun supportedAlpn(
        webSocket: Boolean,
        // false: TCP alone (HTTP/3 off or switched off): no h3. Section 8: a record is compatible only if a connection to it
        // is possible, so one this request cannot use is ignored, and SVCB reliance (RFC 9848 section 5.1) is judged
        // over the records it can
        quic: Boolean = true,
        // false: QUIC alone (H3Only, WebTransport): only h3
        tcp: Boolean = true,
    ): Set<String> =
        buildSet {
            if (quic) add("h3")
            if (tcp) {
                add(HTTPS_DEFAULT_ALPN)
                if (config.http2.enabled && !webSocket) add("h2")
            }
        }

    /**
     * SVCB resolution of [url]'s origin and of [altAuthority], waited for while its addresses resolve (into [dns], for the TCP side: section 3,
     * "SVCB-optional clients SHOULD issue in parallel any other DNS queries that might be needed") and at most
     * `network { httpsRecordWait }` longer (section 5.1: an address answer first lets the client connect as if the HTTPS query
     * returned NODATA), all within the connect timeout. A resolution still running goes on, and its records are cached
     * for the next request; this one counts it as [HttpsResolution.None], or as failed when [secure]. The two do not
     * depend on each other: one that completed is used, whatever ended the wait for the other.
     *
     * With [besideOpen], a connection that needs neither is open: the records are waited for `network { httpsRecordWait }`
     * at most, whatever the addresses do, and null says that they are not in and a new connection has to wait for them.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)
    private suspend fun awaitResolutions(
        records: HttpsRecords,
        url: io.ktor.http.Url,
        dns: RequestDns,
        supported: Set<String>,
        // protected answers (section 3.1): wait for the resolution itself, and a timeout is a failure
        secure: Boolean,
        // an Alt-Svc alt-authority to resolve as well (section 9.3)
        altAuthority: Pair<String, Int>?,
        // the call's records phase: the resolution waits within it, at most ct (ConnectBudget.forWait), the call's own
        // connect timeout and not the engine's
        phase: ConnectBudget,
        // the client offers ECH from the records (RFC 9848): their `ech` is kept, and no ClientHello goes out before the
        // resolution completed (section 5.3, MUST), within the connect timeout
        ech: Boolean = false,
        // false through a proxy that takes names: no A or AAAA lookup of the origin or a TargetName here (RFC 9460
        // section 3.2: the proxy "will perform any required A and AAAA lookups")
        ownLookups: Boolean = true,
        besideOpen: Boolean = false,
    ): Pair<HttpsResolution, HttpsResolution>? {
        // section 5: "clients SHOULD issue speculative A and/or AAAA queries in parallel with each SVCB query, based on a
        // predicted value of TargetName": an alias target, looked up into the request's resolution
        val prefetch: (String) -> Unit = { name ->
            if (ownLookups) resolving(records, dns, name, phase.forWait())
        }
        // the origin's addresses, for the TCP side: in the background, so records that are in do not wait for them; none
        // through a proxy (a Job that never ends: the records alone decide)
        val addresses: kotlinx.coroutines.Job =
            if (ownLookups) resolving(records, dns, url.host, phase.forWait()) else kotlinx.coroutines.Job()
        val originProgress = AliasProgress()
        val altProgress = AliasProgress()
        // an alternative on the origin's own name and port is the same service: one resolution
        val oneService =
            altAuthority != null && httpsQueryName(altAuthority.first, altAuthority.second) == httpsQueryName(url.host, url.port)

        // a resolution this request stops waiting for: what it got so far (section 3: the AliasMode endpoint)
        fun cut(progress: AliasProgress): HttpsResolution =
            if (secure) {
                HttpsResolution.Failed(progress.endpoint)
            } else {
                progress.endpoint?.let { HttpsResolution.Endpoints(listOf(it)) }
                    ?: HttpsResolution.None
            }

        fun outcomes(): Pair<HttpsResolution, HttpsResolution> {
            val origin = originProgress.outcome
            val alternative = if (oneService) origin else altProgress.outcome
            return (origin ?: cut(originProgress)) to
                (alternative ?: if (altAuthority == null) HttpsResolution.None else cut(altProgress))
        }
        // set inside the scope, for the caller with an open connection: whether the records came in time. The outcomes are
        // kept by the resolutions themselves, so the connect timeout drops none that completed
        var resolved: Pair<HttpsResolution, HttpsResolution>? = null
        withTimeoutOrNull(phase.forWait()) {
            coroutineScope {
                val originJob =
                    async {
                        originProgress.outcome =
                            records.resolve(url.host, url.port, supported, originProgress, ech, prefetch)
                    }
                val altJob =
                    altAuthority?.takeUnless { oneService }?.let { (h, p) ->
                        async { altProgress.outcome = records.resolve(h, p, supported, altProgress, ech, prefetch) }
                    }
                val https =
                    launch {
                        originJob.join()
                        altJob?.join()
                    }
                if (!besideOpen) {
                    select {
                        https.onJoin {}
                        addresses.onJoin {}
                    }
                }
                if ((secure || ech) && !besideOpen) {
                    https.join()
                } else if (!https.isCompleted) {
                    withTimeoutOrNull(config.network.httpsRecordWait) { https.join() }
                }
                // (read before the outcomes: a resolution that ends right after it is in them)
                val pending = besideOpen && (secure || ech) && !https.isCompleted
                val result = outcomes()
                originJob.cancel()
                altJob?.cancel()
                if (!pending) resolved = result
                httpsResolvedForTest?.invoke()
            }
        }
        if (besideOpen && (secure || ech)) return resolved
        return resolved ?: outcomes()
    }

    /**
     * Looks [name] up into [dns] in the background, within [timeout] (the call's). The job returned ends as soon as the
     * addresses are known ([RequestDns.prefetch]): a family that stalls holds back the connection no more here than in the
     * race (RFC 8305 section 3), and its lookup goes on.
     */
    private fun resolving(
        records: HttpsRecords,
        dns: RequestDns,
        name: String,
        timeout: kotlin.time.Duration,
    ): kotlinx.coroutines.Job {
        val known = kotlinx.coroutines.Job()
        records
            .background { withTimeoutOrNull(timeout) { dns.prefetch(name) { known.complete() } } }
            .invokeOnCompletion { known.complete() }
        return known
    }

    /**
     * HTTP/3, falling back to HTTP/1.1 when it fails before the response headers: always if the request cannot have been
     * sent, otherwise for idempotent methods only (as Chromium's `retry_without_alt_svc_on_quic_errors`). A fallback that
     * succeeds after a connection-level HTTP/3 failure marks the alternative broken (the engine's mark rule, docs/spec/endpoint-selection.md, [marksAlternativeBroken]).
     */
    private suspend fun h3WithFallback(
        target: H3Target,
        data: HttpRequestData,
        callContext: CoroutineContext,
        d: ProtocolDiagnostics,
        extraHeaders: List<Pair<String, String>> = emptyList(),
        dns: RequestDns = config.newRequestDns(events.dnsObserver(data)),
        prefer: io.kuicksilver.http3.Http3Connection? = null, // the race's connection, used even if since retired
        tcpDns: RequestDns = dns, // where the fallback over TCP connects
        // an endpoint of the HTTPS records: a fallback whose TCP connection cannot be set up is EndpointUnreachable
        setupFailures: Boolean = false,
    ): HttpResponseData =
        try {
            overQuic(d)
            h3.execute(target, data, callContext, extraHeaders, dns, prefer) { tcpReaches(data, tcpDns) }
        } catch (
            e: CancellationException,
        ) {
            throw e
        } catch (
            e: H3NotSent,
        ) {
            fallbackToH1(target, data, callContext, e, tcpDns, d, setupFailures)
        } catch (
            e: Throwable,
        ) {
            // RFC 9110 section 9.2.2: only an idempotent request is repeated, and only before any response (execute returns
            // with the response head: a failure after it is the body's, which the call reads, never here)
            if ((e is QuicException || e is Http3Exception || e is QuicStalledException) &&
                data.claimSentRepeat(data.body.isReplayable())
            ) {
                // the call's one repeat of a request that went out (claimSentRepeat): a failure after it is the call's
                fallbackToH1(target, data, callContext, e, tcpDns, d, setupFailures)
            } else {
                throw e
            }
        } // a streamed body HTTP/3 consumed is never replayed

    /**
     * A connection to the alternative [key] (`origin|alternative`) names stalled, on [network] ([H3Pool.networkEpoch]): the
     * calls to come go over TCP ([avoided]: from now on) until [brokenAlone] says whether TCP works where HTTP/3 does not.
     * Only then the alternative is marked broken, once per stalled connection however many requests the stall failed, so its
     * backoff doubles once (the engine's mark rule, docs/spec/endpoint-selection.md): a network that was gone altogether
     * marks nothing. True when it was marked.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun judgeStall(
        key: String,
        network: Long,
        avoided: () -> Unit,
        brokenAlone: suspend () -> Boolean,
    ): Boolean {
        val origin = key.substringBefore('|')
        val alt = key.substringAfter('|')
        val suspicion = altSvcLock.withLock { if (network == h3.networkEpoch) brokenAltSvc.suspect(origin, alt) else null }
        avoided()
        suspicion ?: return false
        var broken = false
        try {
            broken = brokenAlone()
        } finally {
            // also when it failed or the engine closes: the alternative is not avoided for a stall nobody judges
            withContext(NonCancellable) {
                val marked =
                    altSvcLock.withLock {
                        // forgotten meanwhile: the network changed, or the application cleared the origin's alternatives
                        broken = brokenAltSvc.settleSuspicion(origin, alt, suspicion) && broken
                        if (broken) markBrokenLocked(origin, alt, FallbackReason.QuicStalled) else null
                    }
                marked?.let { reportMark(origin, alt, it) }
            }
        }
        return broken
    }

    /** Runs before a stall's look at TCP ([tcpReaches]); one that throws is an origin TCP does not reach (tests). */
    internal var stallTcpForTest: (suspend () -> Unit)? = null

    /**
     * Whether a TCP connection to [data]'s origin comes up, to the addresses its fallback goes to ([dns]); closed at once,
     * nothing is sent on it.
     */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class, io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    private suspend fun tcpReaches(
        data: HttpRequestData,
        dns: RequestDns,
    ): Boolean =
        try {
            stallTcpForTest?.invoke()
            val host = data.url.host
            io.kuicksilver.ktor.network
                .raceAddresses(
                    dns.raceHost(host),
                    dns.resolution(host, data.url.port),
                    config.network.happyEyeballsDelay ?: kotlin.time.Duration.INFINITE,
                    dns.order(),
                    connect = {
                        io.kuicksilver.ktor.network
                            .connectTcpAddress(selector, it)
                    },
                    close = { it.close() },
                ).close()
            true
        } catch (e: CancellationException) {
            throw e
        } catch (_: Throwable) {
            false
        }

    private suspend fun fallbackToH1(
        target: H3Target,
        data: HttpRequestData,
        callContext: CoroutineContext,
        h3Failure: Throwable,
        dns: RequestDns,
        d: ProtocolDiagnostics,
        // an endpoint of the HTTPS records (RFC 9460 section 3): a TCP connection that cannot be set up is EndpointUnreachable,
        // and the next endpoint is tried, as when the race's two setups failed
        setupFailures: Boolean = false,
    ): HttpResponseData {
        val cause = if (h3Failure is H3NotSent) h3Failure.cause ?: h3Failure else h3Failure
        // a resumed handshake that met a server SCID change: the backoff starts before the fallback (the pool's request path
        // marked it already when the failure came through a request; a mark while it lives changes nothing)
        h3.onResumedServerCidChange(data.url.host, cause)
        events.emit("fallback") { fallback(data, cause) }
        // HTTP/1.1 is one more attempt only when HTTP/3 tried the request (H3NotSent: it never reached a stream, except
        // after the repeats the server did not process, which were attempts)
        if (h3Failure !is H3NotSent || h3Failure.tried || h3Failure.cause is Http3Exception.RequestNotProcessed) {
            data.countRepeat(d.attempts + 1)
        }
        d.h3Failure = cause
        val reason = classifyH3Failure(cause) ?: FallbackReason.Other
        d.fallback = reason
        val opened =
            if (setupFailures) {
                try {
                    openOrUnreachable(data, dns)
                } catch (u: EndpointUnreachable) {
                    // HTTP/3 met the server's refusal of this client's credentials and TCP could not be set up: the refusal
                    // is the call's answer (endpoint-selection.md, row CC), not a failed endpoint
                    if (cause.isCredentialRefusal()) throw cause
                    throw u
                }
            } else {
                null
            }
        val r = tcp(data, callContext, ProtocolReason.Fallback, d, opened, dns)
        // a connection the server closed with H3_NO_ERROR after its GOAWAY ended in order (RFC 9114 section 5.2): the alternative works;
        // the loss of this client's own socket says nothing about it; a stall is judged on its own (judgeStall)
        if (marksAlternativeBroken(h3Failure) && cause !is QuicStalledException && !resumptionOnly(cause) &&
            !data.attributes.contains(H3NoBrokenMarkKey) && !data.timedOutUnderCap(cause)
        ) {
            val origin = originKey(data.url)
            val alt = "${target.host}:${target.port}"
            d.markedBroken = markBroken(origin, alt, reason, data.h3Network())
        }
        return r
    }

    /**
     * Whether [e] is `ServerConnectionIdChanged` on a handshake that offered resumption ([resumedServerCidChange]): the
     * alternative is not marked broken for it, the pool's `noResumption` backoff makes the next connections full
     * handshakes, which msquic answers. The same failure on a full handshake marks it broken like any other.
     */
    private fun resumptionOnly(e: Throwable?): Boolean = resumedServerCidChange(e)

    override fun toString(): String = "Kuicksilver"
}

/**
 * Whether an HTTP/3 failure says the alternative itself does not work (the engine's mark rule, docs/spec/endpoint-selection.md): the connection could not be
 * set up (handshake, transport) or failed as a whole. A single stream's reset, a malformed message, a refused request
 * and a field section refused locally are about one exchange and leave the alternative usable, and so does a server's
 * CONNECTION_REFUSED or INVALID_TOKEN ([isTransientRefusal]).
 */
internal fun marksAlternativeBroken(e: Throwable): Boolean =
    if (isTransientRefusal(e)) {
        false
    } else {
        when (e) {
            is H3NotSent -> e.cause !is Http3Exception.RequestNotProcessed
            is QuicException.StreamError -> false
            is QuicException -> true
            is Http3Exception.Protocol -> e.streamId == null
            is Http3Exception.Qpack, is Http3Exception.Settings -> true
            else -> false
        }
    }

/**
 * Whether an HTTP/3 failure is the server refusing a new connection for now: a CONNECTION_CLOSE from the peer with
 * CONNECTION_REFUSED (RFC 9000 section 20.1), which a server sends when it cannot take the client (section 5.2.2: a full
 * accept queue, `Drain`, a stop; also quic-go's `sendConnectionRefused` and quinn's `refuse`), at the client's first
 * Initial or on an established connection (a Kuicksilver server whose handshake completed into a full accept queue
 * closes it so, "accept queue full"; quic-go's `handleNewConn` too). That says nothing against
 * the alternative, which stays valid (RFC 7838 sections 2.2 and 3): the call falls back to HTTP/1.1 like one HTTP/3 was
 * not ready for ([FallbackReason.H3NotReady]), and the alternative is not marked broken, so the next call tries HTTP/3
 * again (another instance behind the same address may take it) instead of waiting out 5 minutes to 2 days.
 *
 * INVALID_TOKEN is one as well: the server could not open the token of its Retry (RFC 9000 section 8.1.2: it "SHOULD
 * immediately close"), because another instance made it or the server restarted in between. The next connection starts
 * without that token; one from a token store is taken out before it is used, so it does not come back either.
 */
internal fun isTransientRefusal(e: Throwable): Boolean {
    val failure = if (e is H3NotSent) e.cause ?: e else e
    // an ECH rejection (RFC 9849 section 6.1.6) says the configuration is out of date, not that QUIC does not work there
    if (echRejectionIn(failure) != null) return true
    return failure is QuicException.ConnectionLost.TransportClosed &&
        failure.initiator == Initiator.Peer &&
        (failure.code == TransportError.CONNECTION_REFUSED || failure.code == TransportError.INVALID_TOKEN)
}

/**
 * The ECHConfigList of an HTTPS record's `ech` value (RFC 9848; framing checked by the codec), or null when none of its
 * configurations is usable or this build has no ECH: a connection without a `configLists` entry for its host then sends
 * GREASE (RFC 9849 section 6.1: "If no compatible configuration is found, then the client SHOULD proceed as described in
 * Section 6.2").
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal fun parsedEch(bytes: ByteArray): io.kuicksilver.tls.EchConfigList? =
    try {
        io.kuicksilver.tls.EchConfigList
            .parse(bytes)
            .takeIf { it.isUsable }
    } catch (_: io.kuicksilver.tls.TlsException) {
        null
    }

/**
 * An endpoint that gave no SETTINGS allowing Extended CONNECT (RFC 9220 section 3): none came within the budget, the
 * connection closed first, or they did not allow it. No WebSocket there, though HTTP/3 may work.
 */
internal class ExtendedConnectRefused(
    alt: String,
) : kotlinx.io.IOException(
        "$alt gave no SETTINGS allowing Extended CONNECT (none came, the connection closed first, or they did not allow it; " +
            "SETTINGS_ENABLE_CONNECT_PROTOCOL, RFC 9220 section 3): no WebSocket over it",
    )

/**
 * An endpoint of the HTTPS records (or an alternative tried with them) could not carry the request: no connection could
 * be set up, the request never went out, or it failed where it may go again (an idempotent request with a body that can
 * be sent again, RFC 9110 section 9.2.2). The next one is tried.
 */
internal class EndpointUnreachable(
    cause: Throwable,
    /** The failure says the endpoint does not work (the engine's mark rule, docs/spec/endpoint-selection.md): it is marked once another way served the call. */
    val marks: Boolean = false,
    /** HTTP/3's own failure where [cause] is TCP's: both setups of an endpoint with both failed. */
    val h3Failure: Throwable? = null,
    /** The network HTTP/3 failed on ([H3Pool.networkEpoch]), where [marks]. */
    val network: Long = -1,
) : Exception(cause.message, cause)

/** The network ([H3Pool.networkEpoch]) of the connection or setup this request's latest attempt over HTTP/3 took. */
private fun HttpRequestData.h3Network(): Long = attributes.getOrNull(H3NetworkKey)?.epoch ?: -1

/** The shortest `network { httpsRecordWait }` allowed (RFC 9460 section 5.1). */
internal val MIN_HTTPS_RECORD_EXTRA_WAIT = kotlin.time.Duration.parse("50ms")

/** The longest `network { httpsRecordWait }` allowed. */
internal val MAX_HTTPS_RECORD_EXTRA_WAIT = 1.seconds

/** The shortest `http3 { stall { minSilence } }` allowed. */
internal val MIN_STALL_SILENCE = kotlin.time.Duration.parse("100ms")

/** The longest `http3 { stall { minSilence } }` allowed. */
internal val MAX_STALL_SILENCE = 60.seconds

/** The longest `http3 { stall { abandonAfter } }` allowed. */
internal val MAX_STALL_ABANDON = 10.minutes

/** How long an HTTPS record lookup runs, whatever the connect timeout: the calls waiting for it stop at their own. */
internal val MAX_HTTPS_RECORD_QUERY = 30.seconds

/**
 * How long after the engine's creation requests wait for the first value of the networks `http3 { migration }` follows
 * (the system answers at once: Android's default-network callback when a network is up, Apple's path monitor); past it
 * they go on without a known network and without waiting.
 */
internal val FIRST_NETWORK_WAIT = kotlin.time.Duration.parse("200ms")

/** How long the cleanup after close() waits for the cancelled network follower ([KuicksilverEngine.joinNetworkFollower]). */
internal val FOLLOWER_JOIN_WAIT = kotlin.time.Duration.parse("2s")

/**
 * [KuicksilverEngine.checkNetwork] recorded [network] and cleared what the engine keeps per network, but the application's
 * [AltSvcStore] threw while taking it ([cause]); the store is tried again at the next check.
 */
internal class AltSvcStoreBehindException(
    val network: String?,
    cause: Exception,
) : Exception("the AltSvcStore threw while the network was recorded; Alt-Svc is not used until it works", cause)

/**
 * Whether [host] may have HTTPS records to look up: no IP address, and no localhost name, which RFC 6761 section 6.3 has
 * answered negatively for every query type other than an address one, without a query (as curl and Chromium do).
 */
@OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
internal fun hasHttpsRecords(host: String): Boolean =
    !isIpLiteral(host) &&
        !io.kuicksilver.ktor.network
            .isLocalhostName(host)

/** Whether [host] (a URL host) is an IP address, which has no HTTPS records: an IPv6 literal or a dotted IPv4 address. */
internal fun isIpLiteral(host: String): Boolean =
    parseIpLiteral(host) != null || AltSvcDestination.numericV4(host.lowercase().removeSuffix("."))

/** RFC 9110 section 9.2.2. */
internal fun HttpMethod.isIdempotent(): Boolean =
    this in setOf(HttpMethod.Get, HttpMethod.Head, HttpMethod.Options, HttpMethod.Put, HttpMethod.Delete, HttpMethod("TRACE"))

/** The server name the eager check of `proxies { tls { } }` builds with (a reserved name, RFC 6761; nothing is sent to it). */
private const val PROXY_CHECK_HOST = "proxy.invalid"

/**
 * Runs [build], which builds a client TlsConfig as a connection would, when the engine is created: a refusal becomes
 * IllegalArgumentException naming [what] (with the way out when it is TLS 1.2's: no curve among the groups), and a native
 * library that cannot be loaded IllegalStateException, instead of a failure at every request.
 */
private inline fun checkTlsBlock(
    what: String,
    build: () -> Unit,
) {
    try {
        build()
    } catch (e: io.kuicksilver.tls.TlsException.Config) {
        val hint = if ("Tls12And13" in e.message.orEmpty()) " (versions = TlsVersions.Tls13 keeps them, without TLS 1.2)" else ""
        throw IllegalArgumentException("$what: ${e.message}$hint", e)
    } catch (e: kotlinx.coroutines.CancellationException) {
        throw e
    } catch (e: Throwable) {
        throw IllegalStateException("$what could not be checked: the native TLS library failed ($e)", e)
    }
}

/** How many origins [KuicksilverEngine] remembers having logged "no usable HTTP/3 alternative" for (least recently seen forgotten first). */
internal const val NO_ALTERNATIVE_LOG_ORIGINS = 1024

/**
 * A response the engine does not hand out (the alternative's 421: the request goes again over TCP) is abandoned at once,
 * not at the call's end: its HTTP/3 stream is stopped (STOP_SENDING H3_REQUEST_CANCELLED, and RESET_STREAM with it while
 * the request's content is still being sent, RFC 9114 section 4.1.1) and its body no longer holds the call
 * ([CallHeldBody]), which the repeat's response continues. Through the [AbandonResponseKey] the attempt left, so a body a
 * `ResponseAdapter` turned into something else is reached too; a response without one has its channel body cancelled.
 */
private fun HttpResponseData.drop(data: HttpRequestData) {
    val cause = kotlinx.coroutines.CancellationException("421 Misdirected Request from the alternative: the request goes again")
    val abandon = data.attributes.getOrNull(AbandonResponseKey)
    data.attributes.remove(AbandonResponseKey)
    if (abandon != null) abandon(cause) else (body as? io.ktor.utils.io.ByteReadChannel)?.cancel(cause)
}

/**
 * The last resort of the engine's background work: what leaves a coroutine is logged at Warn with that coroutine's name,
 * since the scope runs unrelated tasks; a logger that throws is ignored.
 */
@OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
internal fun backgroundFailures(logger: io.kuicksilver.quic.KuicksilverLogger): CoroutineExceptionHandler =
    CoroutineExceptionHandler { context, e ->
        runCatching {
            if (logger.isEnabled(LogLevel.Warn)) {
                logger.log(LogLevel.Warn, "a background task of the client failed (${context[CoroutineName]?.name}): $e", e)
            }
        }
    }
