// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.http3

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http3.runtime.fail
import io.kuicksilver.native.SpinLock
import io.kuicksilver.quic.EndpointStats
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicClientConfig
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicEndpoint
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.checkLoadBalancer
import io.kuicksilver.quic.closeWith
import io.kuicksilver.tls.EarlyDataState
import io.kuicksilver.tls.TlsConfig
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes

/**
 * HTTP/3 over a bound QUIC endpoint: the transport surface the Ktor engines use (layer rule, ADR-0005). TLS
 * configurations must offer ALPN `h3` (RFC 9114 section 3.1); an accepted connection that negotiated anything else is
 * closed, and [connect]/[connectEarly] fail with H3_GENERAL_PROTOCOL_ERROR ([Http3Exception.Protocol]) when the server chose
 * another protocol the client offered. `SETTINGS_H3_DATAGRAM` follows the transport: it is 1 only when [QuicConfig.Builder.Datagrams.maxFrameSize] is not 0.
 * [QuicConfig.Builder.Expert.maxUniStreams] must be at least 3, so the peer can open its control and QPACK streams (RFC 9114 section
 * 6.2): [bind], [connect] and [connectEarly] throw IllegalArgumentException for a smaller value. With
 * WebTransport on (`Http3Settings.webTransport`, an internal API), [QuicConfig.Builder.Expert.resetStreamAt] is turned on
 * (WebTransport needs `reset_stream_at` on both sides,
 * draft-ietf-webtrans-http3-17 section 3.1), as the Ktor engines do.
 */
public class Http3Endpoint private constructor(
    private val endpoint: QuicEndpoint,
    private val serverSettings: Http3Settings,
    /** The age at which a server connection gets GOAWAY (`QuicEndpointConfig.maxConnectionLifetime`); null for none. */
    private val lifetime: Duration? = null,
) : AutoCloseable {
    /** Guards [live] and [stopping]; held for a set operation or a copy, never over a call into a connection. */
    private val lock = SpinLock()

    /** The connections this endpoint made or accepted, until each is closed: whom [shutdown] sends GOAWAY. */
    private val live = HashSet<Http3Connection>()

    /** [shutdown] was called: a connection that starts from here on gets its GOAWAY at once. */
    private var stopping = false

    /** Test hook: the connections [shutdown] would tell. */
    internal val connectionsForTest: Int get() = lock.withLock { live.size }

    /** [c] is one of this endpoint's connections from now until it is closed. */
    private fun track(c: Http3Connection): Http3Connection {
        val told = lock.withLock { stopping.also { live += c } }
        c.closed.invokeOnCompletion { lock.withLock { live -= c } } // at once when it closed meanwhile
        if (told) tell(c)
        return c
    }

    /** GOAWAY on [c], in its own scope: whatever becomes of the caller, and no longer than the connection. */
    private fun tell(c: Http3Connection) {
        c.session.scope.launch { runCatching { c.goAway() } }
    }

    /**
     * [c] gets GOAWAY when its lifetime is over (RFC 9114 section 5.2: "Servers SHOULD send a GOAWAY frame when the closing
     * of a connection is known in advance"): its requests in flight finish, new ones go to another connection, and it closes
     * once it is idle. The transport cuts what is left later ([transportLifetime]). In the connection's own scope: the timer
     * ends with it.
     */
    private fun endAtItsLifetime(c: Http3Connection) {
        val age = lifetime ?: return
        c.session.scope.launch {
            delay(age)
            runCatching { c.goAway() }
        }
    }

    /** What the server engine above settles for the connections [accept] returns from now on; null without an engine. */
    @InternalKuicksilverApi
    @kotlin.concurrent.Volatile
    public var serverHost: Http3ServerHost? = null

    /** The bound UDP address, with the real port when [bind] was given port 0. */
    public val localAddress: InetSocketAddress get() = endpoint.localAddress

    /** The address family not served for want of Don't Fragment ([QuicEndpoint.noDontFragmentFamily]), or null. */
    @ExperimentalKuicksilverApi
    public val noDontFragmentFamily: io.kuicksilver.quic.IpFamily? get() = endpoint.noDontFragmentFamily

    /**
     * Opens a client connection to [remote]; the handshake and our SETTINGS are done when this returns, unless the server
     * sent GOAWAY first (it is stopping): the connection is then returned with [Http3Connection.goAwayReceived] set and
     * already closing, and a request on it fails with [Http3Exception.RequestNotProcessed] (retry-safe, RFC 9114 section
     * 5.2). Any other connection error that ends HTTP/3 before this returns (for example a malformed control
     * stream from the server) is thrown as [Http3Exception], and the QUIC connection is closed.
     *
     * The same as the [QuicClientConfig] form with only [tls] and [quic] set; that form also carries the client options
     * of the QUIC layer, such as its NEW_TOKEN store.
     */
    public suspend fun connect(
        remote: InetSocketAddress,
        tls: TlsConfig,
        quic: QuicConfig = QuicConfig.Default,
        settings: Http3Settings = Http3Settings.Default,
    ): Http3Connection {
        require(H3 in tls.alpn) { "the TLS configuration must offer ALPN \"h3\"" }
        return connect(remote, QuicClientConfig.Builder(tls).apply { this.quic = quic }.build(), settings)
    }

    /**
     * [connect] with a whole QUIC client configuration (`QuicClientConfig.Builder`): its TLS settings, transport settings
     * and the other client options, such as `tokenStore` (address-validation tokens, RFC 9000 section 8.1.3). The TLS
     * configuration must offer ALPN `h3`, and the transport settings must allow at least 3 unidirectional streams
     * (IllegalArgumentException otherwise); with WebTransport on `reset_stream_at` is turned on. The
     * connection is opened as `QuicEndpoint.connect` opens it with this configuration, except that
     * `QuicConfig.defaultStreamErrorCode`, when left at 0, becomes H3_REQUEST_CANCELLED (RFC 9114 section 4.1.1);
     * [connectEarly] is the 0-RTT form.
     */
    public suspend fun connect(
        remote: InetSocketAddress,
        config: QuicClientConfig,
        settings: Http3Settings = Http3Settings.Default,
    ): Http3Connection {
        require(H3 in config.tls.alpn) { "the TLS configuration must offer ALPN \"h3\"" }
        val quic = config.quic
        requireCriticalStreams(quic)
        val c = endpoint.connect(remote, config.toBuilder().apply { this.quic = quic.forHttp3Client(settings) }.build())
        return try {
            requireH3(c)
            track(Http3Connection.client(c, settings.withTransport(quic)))
        } catch (e: Throwable) {
            closeUnstarted(c)
            throw e
        }
    }

    /**
     * As [connect] with 0-RTT (ADR-0015): resumes a ticket this endpoint kept from an earlier connection to the same
     * server and returns as soon as 0-RTT keys exist. Requests with `allowEarlyData` (safe methods without a body) then
     * go out in 0-RTT; every other request waits for the handshake. [earlyData] must not be [EarlyDataState.Disabled].
     * Early requests can be replayed by an attacker (RFC 9846 section 8). A connection error that ends HTTP/3 before this
     * returns is thrown as [Http3Exception], like [connect]'s; with 0-RTT accepted that includes H3_SETTINGS_ERROR when the
     * server's SETTINGS are not compatible with the ones stored with the ticket (RFC 9114 section 7.2.4.2).
     */
    @ExperimentalKuicksilverApi
    public suspend fun connectEarly(
        remote: InetSocketAddress,
        tls: TlsConfig,
        quic: QuicConfig = QuicConfig.Default,
        settings: Http3Settings = Http3Settings.Default,
        earlyData: EarlyDataState = EarlyDataState.Allowed,
    ): Http3Connection {
        require(H3 in tls.alpn) { "the TLS configuration must offer ALPN \"h3\"" }
        require(earlyData != EarlyDataState.Disabled) { "connectEarly needs earlyData Allowed or Required" }
        return connectEarly(
            remote,
            QuicClientConfig
                .Builder(tls)
                .apply {
                    this.quic = quic
                    this.earlyData = earlyData
                }.build(),
            settings,
        )
    }

    /**
     * [connectEarly] with a whole QUIC client configuration, as the [QuicClientConfig] form of [connect]; the 0-RTT mode is
     * the configuration's `earlyData`, which must not be [EarlyDataState.Disabled] (IllegalArgumentException).
     */
    @ExperimentalKuicksilverApi
    public suspend fun connectEarly(
        remote: InetSocketAddress,
        config: QuicClientConfig,
        settings: Http3Settings = Http3Settings.Default,
    ): Http3Connection {
        require(H3 in config.tls.alpn) { "the TLS configuration must offer ALPN \"h3\"" }
        val quic = config.quic
        requireCriticalStreams(quic)
        require(config.earlyData != EarlyDataState.Disabled) {
            "connectEarly needs a QuicClientConfig with earlyData Allowed or Required"
        }
        val c = endpoint.connectEarly(remote, config.toBuilder().apply { this.quic = quic.forHttp3Client(settings) }.build())
        return try {
            if (c.isHandshakeComplete) requireH3(c)
            track(Http3Connection.client(earlyTransportForTest?.invoke(c) ?: c, settings.withTransport(quic))).also { h ->
                // 0-RTT: the protocol is settled by the handshake (a resumed session offers its own, a rejected 0-RTT may end elsewhere)
                if (!c.isHandshakeComplete) {
                    h.session.scope.launch {
                        try {
                            c.awaitHandshake()
                        } catch (_: QuicException) {
                            return@launch
                        }
                        if (c.negotiatedAlpn != H3) h.session.fail(Http3ErrorCode.GENERAL_PROTOCOL_ERROR, notH3(c.negotiatedAlpn))
                    }
                }
            }
        } catch (e: Throwable) {
            closeUnstarted(c)
            throw e
        }
    }

    /**
     * A client offering more than `h3` may end on another of its protocols (RFC 7301): HTTP/3 must not be spoken there. The
     * TLS layer already refuses a handshake without ALPN (RFC 9001 section 8.1, `no_application_protocol`).
     */
    private suspend fun requireH3(c: QuicConnection) {
        if (c.negotiatedAlpn == H3) return
        val message = notH3(c.negotiatedAlpn)
        c.close(Http3ErrorCode.GENERAL_PROTOCOL_ERROR, message)
        throw Http3Exception.Protocol(Http3ErrorCode.GENERAL_PROTOCOL_ERROR, Initiator.Local, null, message)
    }

    private fun notH3(alpn: String?): String = "the server chose ALPN \"$alpn\", not \"$H3\""

    /**
     * Switches the server's connection IDs to another QUIC-LB configuration (draft-ietf-quic-load-balancers-21, experimental):
     * [QuicEndpoint.updateLoadBalancer] of the endpoint [bind] made, which must have been given `QuicEndpointConfig.loadBalancer`.
     */
    @ExperimentalKuicksilverApi
    public suspend fun updateLoadBalancer(config: io.kuicksilver.quic.QuicLbConfig?): Unit = endpoint.updateLoadBalancer(config)

    /** What [updateLoadBalancer] would throw for [config], changing nothing. */
    @io.kuicksilver.annotations.InternalKuicksilverApi
    @ExperimentalKuicksilverApi
    public suspend fun checkLoadBalancer(config: io.kuicksilver.quic.QuicLbConfig?): Unit = endpoint.checkLoadBalancer(config)

    /**
     * The next server connection that negotiated `h3`. Never waits on a client once its QUIC handshake is done: HTTP/3 starts
     * in the background ([Http3Connection.server]), so one client cannot hold back the ones behind it.
     */
    public suspend fun accept(): Http3Connection {
        while (true) {
            val c = endpoint.accept()
            if (c.negotiatedAlpn != H3) {
                c.close(Http3ErrorCode.NO_ERROR, "ALPN h3 required")
                continue
            }
            try {
                return track(Http3Connection.start(c, Http3Role.Server, serverSettings, host = serverHost)).also(::endAtItsLifetime)
            } catch (e: Throwable) {
                closeUnstarted(c) // nobody else has it, also when it is this call that was cancelled
                if (e is CancellationException) throw e
            }
        }
    }

    /**
     * Closes [c], on which HTTP/3 did not start, with H3_NO_ERROR (RFC 9114 section 8.1): QUIC's own `close()` sends code 0,
     * which is no HTTP/3 code. No effect on a connection the failed start closed with its error. Runs to its end also for a
     * caller that was cancelled.
     */
    private suspend fun closeUnstarted(c: QuicConnection) {
        withContext(NonCancellable) { runCatching { c.close(Http3ErrorCode.NO_ERROR, "") } }
    }

    /**
     * Closes the endpoint and every connection on it with H3_NO_ERROR, at once: each is told in the packet that closes it, by
     * a GOAWAY, which of its requests were taken (RFC 9114 sections 3.3 and 5.3), and none of them gets time to finish.
     * [shutdown] is the graceful way. Asynchronous: the CONNECTION_CLOSE frames go out on the endpoint loop after it returns.
     */
    override fun close() {
        @OptIn(InternalKuicksilverApi::class)
        endpoint.closeWith(Http3ErrorCode.NO_ERROR, "endpoint closed")
    }

    /**
     * [close], then waits until every connection is closed and the UDP socket released (`QuicEndpoint.closeAndJoin`): the
     * port can be bound again as soon as this returns.
     */
    @ExperimentalKuicksilverApi
    public suspend fun closeAndJoin() {
        close()
        endpoint.closeAndJoin()
    }

    /** The QUIC endpoint's counters (`QuicEndpoint.stats`): admission, handshakes, 0-RTT, datagrams, failures. */
    public val stats: EndpointStats get() = endpoint.stats

    /**
     * Graceful shutdown (RFC 9114 section 5.2: "Servers SHOULD send a GOAWAY frame when the closing of a connection is known
     * in advance"): every live connection of this endpoint gets GOAWAY ([Http3Connection.goAway]), and so does one that a
     * concurrent [accept] still returns, so clients send no new requests and finish the ones in flight, and a client's
     * connections issue no more. Meanwhile the QUIC endpoint shuts down (`QuicEndpoint.shutdown`): new clients are refused
     * at once, live connections get [grace] to finish, then the rest close with [code] (H3_NO_ERROR by default).
     * [Http3Connection.goAway] called by the application too changes nothing.
     */
    @ExperimentalKuicksilverApi
    public suspend fun shutdown(
        grace: Duration,
        code: Long = Http3ErrorCode.NO_ERROR,
        reason: String = "shutdown",
    ) {
        lock
            .withLock {
                stopping = true
                live.toList()
            }.forEach { tell(it) }
        endpoint.shutdown(grace, code, reason)
    }

    /** The ALPN token and the factory. */
    public companion object {
        /** The ALPN token of HTTP/3. */
        public const val H3: String = "h3"

        /**
         * Binds [local]; with `config.server` set the endpoint accepts HTTP/3 connections using [settings]. The server's
         * `QuicConfig.defaultStreamErrorCode`, when left at 0, becomes H3_REQUEST_REJECTED (RFC 9114 section 4.1.1): it is the
         * code of a request stream given up before the server saw it. A server connection older than the configuration's
         * `maxConnectionLifetime` gets GOAWAY (RFC 9114 section 5.2), so its requests in flight finish and clients send new
         * ones on another connection; what still runs on it as long again after that, at most 5 minutes, is cut by the
         * transport's close with NO_ERROR.
         */
        public suspend fun bind(
            local: InetSocketAddress,
            config: QuicEndpointConfig = QuicEndpointConfig.Default,
            settings: Http3Settings = Http3Settings.Default,
        ): Http3Endpoint = bind(local, config, settings, allowFewerBidiStreams = false)

        /**
         * Test seam: [bind], and with [allowFewerBidiStreams] a server that grants fewer than the 100 request streams of
         * section 6.1, so a test can exhaust a client's stream credit with a few requests. Per call, never global: the Ktor
         * server engine passes its own `allowFewerBidiStreamsForTest`, which only that engine's tests set.
         */
        @InternalKuicksilverApi
        public suspend fun bind(
            local: InetSocketAddress,
            config: QuicEndpointConfig,
            settings: Http3Settings,
            allowFewerBidiStreams: Boolean,
        ): Http3Endpoint {
            config.server?.let {
                require(H3 in it.tls.alpn) { "the server TLS configuration must offer ALPN \"h3\"" }
                requireCriticalStreams(it.quic)
                if (!allowFewerBidiStreams) requireRequestStreams(it.quic)
            }
            val server = config.server?.let { settings.withTransport(it.quic) } ?: settings
            val lifetime = if (config.server != null) config.maxConnectionLifetime else null
            return Http3Endpoint(QuicEndpoint.bind(local, config.forHttp3Server(server)), server, lifetime)
        }

        /**
         * The server side of an HTTP/3 endpoint. A 0-RTT server binds its SETTINGS into its tickets (RFC 9114 section 7.2.4.2):
         * changed SETTINGS refuse early data. A request stream the QUIC layer gives up before the server saw it (its acceptor was
         * cancelled) is reset with the QuicConfig `expert { cancelErrorCode }`: QUIC's default 0 is no HTTP/3 code (a client reads it as
         * H3_NO_ERROR, section 9), so it becomes H3_REQUEST_REJECTED, which says the request was not processed and may be
         * retried (sections 4.1.1 and 8.1). A code set explicitly is kept. Every stream the HTTP/3 layer handled is reset with a
         * code of its own, never this default. A `maxConnectionLifetime` becomes the transport's [transportLifetime].
         */
        @OptIn(ExperimentalKuicksilverApi::class)
        internal fun QuicEndpointConfig.forHttp3Server(settings: Http3Settings): QuicEndpointConfig {
            val s = server ?: return this
            val quic = s.quic.forWebTransport(settings).orCancelCode(Http3ErrorCode.REQUEST_REJECTED)
            if (!s.acceptEarlyData && quic === s.quic && maxConnectionLifetime == null) return this
            val cut = maxConnectionLifetime?.let(::transportLifetime)
            return toBuilder()
                .apply {
                    maxConnectionLifetime = cut
                    server =
                        QuicServerConfig
                            .Builder(s.tls)
                            .apply {
                                this.quic = quic
                                newTokenLifetime = s.newTokenLifetime
                                newTokenReplayCapacity = s.newTokenReplayCapacity
                                preferredAddress = s.preferredAddress
                                if (s.acceptEarlyData) {
                                    acceptEarlyData = true
                                    earlyDataContext = settings.earlyDataContext()
                                }
                            }.build()
                }.build()
        }

        /**
         * When the transport ends a connection whose GOAWAY went out at [lifetime], whatever still runs on it (a long
         * response, a WebSocket or WebTransport session): as much later again, at most 5 minutes.
         */
        private fun transportLifetime(lifetime: Duration): Duration = lifetime + minOf(lifetime, 5.minutes)

        /**
         * The client side: WebTransport's needs, and H3_REQUEST_CANCELLED for a request stream the QUIC layer gives up by
         * itself (its open cancelled as the stream was handed back): "Client SHOULD use the error code H3_REQUEST_CANCELLED
         * to cancel requests" (RFC 9114 section 4.1.1).
         */
        internal fun QuicConfig.forHttp3Client(settings: Http3Settings): QuicConfig =
            forWebTransport(settings).orCancelCode(Http3ErrorCode.REQUEST_CANCELLED)

        /** [code] as the `expert { cancelErrorCode }` when none was set (0, which is no HTTP/3 code). */
        @OptIn(ExperimentalKuicksilverApi::class)
        private fun QuicConfig.orCancelCode(code: Long): QuicConfig =
            if (defaultStreamErrorCode == 0L) toBuilder().apply { expert { cancelErrorCode = code } }.build() else this

        /**
         * draft-ietf-webtrans-http3-17 section 3.1: "both the client and the server enable the extension by sending an empty
         * reset_stream_at transport parameter", so WebTransport turns the QuicConfig `expert { resetStreamAt }` on; without it no session
         * of draft-14 or later could be opened or accepted, and our streams could not be reset as section 4.4 requires.
         */
        @OptIn(ExperimentalKuicksilverApi::class)
        internal fun QuicConfig.forWebTransport(settings: Http3Settings): QuicConfig {
            settings.requireWebTransportFits(this)
            return if (settings.webTransport && !resetStreamAt) toBuilder().apply { expert { resetStreamAt = true } }.build() else this
        }

        /** Test hook: the transport [connectEarly]'s HTTP/3 session runs on, in place of the QUIC connection it made. */
        @kotlin.concurrent.Volatile
        internal var earlyTransportForTest: ((QuicConnection) -> QuicConnection)? = null

        /** Test hook: binds a server that breaks section 6.2 (its peer's critical streams), to test the peer's side of it. */
        @kotlin.concurrent.Volatile
        internal var allowFewerUniStreamsForTest = false

        /** Test hook: an endpoint that gives a stream less than the 1024 bytes of section 6.2, to test a peer's side of it. */
        @kotlin.concurrent.Volatile
        internal var allowSmallerStreamWindowForTest = false

        /** RFC 9114 section 6.1: the fewest request streams a server permits at a time. */
        internal const val MIN_REQUEST_STREAMS: Long = 100

        /** RFC 9114 section 6.2: the least flow-control credit we give each unidirectional stream. */
        internal const val MIN_UNI_STREAM_CREDIT: Long = 1024

        /**
         * RFC 9114 section 6.2: our transport parameters "MUST allow the peer to create at least three unidirectional
         * streams" (its control and QPACK streams), and "SHOULD also provide at least 1,024 bytes of flow-control credit to
         * each unidirectional stream" (`initial_max_stream_data_uni`, the QuicConfig `flowControl { initialStreamWindow }`).
         * A configuration that grants less is refused, never raised quietly.
         */
        private fun requireCriticalStreams(q: QuicConfig) {
            require(q.maxUniStreams >= 3 || allowFewerUniStreamsForTest) {
                "HTTP/3 needs QuicConfig expert { maxUniStreams } >= 3 (RFC 9114 section 6.2: the peer opens its control and QPACK " +
                    "streams), not ${q.maxUniStreams}"
            }
            require(q.initialStreamWindow >= MIN_UNI_STREAM_CREDIT || allowSmallerStreamWindowForTest) {
                "HTTP/3 needs QuicConfig flowControl { initialStreamWindow } >= 1024 (RFC 9114 section 6.2: at least 1,024 bytes " +
                    "of flow-control credit SHOULD go to each unidirectional stream), not ${q.initialStreamWindow}"
            }
        }

        /**
         * RFC 9114 section 6.1: "So as to not unnecessarily limit parallelism, at least 100 request streams SHOULD be
         * permitted at a time." A server configuration that permits fewer is refused; a client's limit is left alone (the
         * server opens no bidirectional streams).
         */
        private fun requireRequestStreams(q: QuicConfig) {
            require(q.maxBidiStreams >= MIN_REQUEST_STREAMS) {
                "an HTTP/3 server needs QuicConfig maxBidiStreams >= 100 (RFC 9114 section 6.1: at least 100 request streams " +
                    "SHOULD be permitted at a time), not ${q.maxBidiStreams}"
            }
        }

        @OptIn(ExperimentalKuicksilverApi::class)
        private fun Http3Settings.withTransport(q: QuicConfig): Http3Settings =
            if (h3Datagram &&
                q.maxDatagramFrameSize == 0L
            ) {
                // WebTransport sessions carry HTTP datagrams: refused, never quietly turned off with them
                require(!webTransport) { "Http3Settings.webTransport needs QUIC datagrams: QuicConfig datagrams { maxFrameSize } is null" }
                toBuilder().apply { h3Datagram = false }.build()
            } else {
                this
            }
    }
}
