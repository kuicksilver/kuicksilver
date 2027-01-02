// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class, ExperimentalKuicksilverApi::class, ExperimentalAtomicApi::class)

package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.annotations.KuicksilverDsl
import io.kuicksilver.annotations.SecuritySensitive
import io.kuicksilver.quic.core.ServerEarlyData
import io.kuicksilver.tls.ClientAuth
import io.kuicksilver.tls.EarlyDataState
import io.kuicksilver.tls.KslQuicCrypto
import io.kuicksilver.tls.QuicCrypto
import io.kuicksilver.tls.TlsConfig
import io.kuicksilver.tls.TlsRole
import kotlinx.coroutines.CoroutineDispatcher
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours

/**
 * Client side of a connection: TLS plus transport settings. [Builder.build] throws `TlsException.Config` for a TLS config QUIC cannot use
 * (TLS 1.2, empty ALPN, a cipher suite other than AES-GCM or ChaCha20-Poly1305; RFC 9001 section 4); build one with `quicClientConfig(tls) { }`
 * and copy one with [toBuilder]. Its readers are internal API (ADR-0026, principle 10).
 *
 * @property tls The client's TLS settings: the server name to verify, trust, ALPN.
 * @property quic The transport settings of the connection.
 */
public class QuicClientConfig private constructor(
    @property:InternalKuicksilverApi
    public val tls: TlsConfig,
    @property:InternalKuicksilverApi
    public val quic: QuicConfig,
    /** Whether this client resumes and sends 0-RTT (ADR-0015); see [Builder.earlyData]. */
    @property:InternalKuicksilverApi
    public val earlyData: EarlyDataState,
    /** Where the endpoint keeps NEW_TOKEN tokens for this client's next connections, or null; see [Builder.tokenStore]. */
    @property:InternalKuicksilverApi
    public val tokenStore: QuicTokenStore?,
) {
    /** A builder pre-filled with these values, to change some of them: `config.toBuilder().apply { quic = other }.build()`. */
    public fun toBuilder(): Builder =
        Builder(tls).also {
            it.quic = quic
            it.earlyData = earlyData
            it.tokenStore = tokenStore
        }

    /**
     * The mutable side of [QuicClientConfig].
     *
     * @property tls The client TLS settings; [build] checks them against RFC 9001 section 4.
     */
    @KuicksilverDsl
    public class Builder(
        public val tls: TlsConfig,
    ) {
        /** Default [QuicConfig.Default]; the transport settings of the connection. */
        public var quic: QuicConfig = QuicConfig.Default

        /**
         * Default [EarlyDataState.Disabled]. Otherwise the endpoint keeps the server's session tickets (per endpoint, single
         * use) and `QuicEndpoint.connectEarly` sends what the application writes before the handshake completes in 0-RTT.
         * 0-RTT data can be replayed by an attacker (RFC 9846 section 8): send early only what is safe to execute twice.
         */
        @ExperimentalKuicksilverApi
        @SecuritySensitive
        public var earlyData: EarlyDataState = EarlyDataState.Disabled

        /**
         * Default null: no tokens are kept. Otherwise the endpoint stores the address-validation tokens the server sends in
         * NEW_TOKEN frames (RFC 9000 section 8.1.3) under the server name and port, and takes one before each later connection
         * to that server to send in its Initials: a server that asks unvalidated clients for a Retry then lets this one in
         * without the extra round trip. Off by default because a token links the connections that present it to the one it
         * came from, across networks (see [QuicTokenStore] on privacy). [MemoryTokenStore] keeps them in memory.
         */
        @ExperimentalKuicksilverApi
        @SecuritySensitive
        public var tokenStore: QuicTokenStore? = null

        /** A [QuicClientConfig]; IllegalArgumentException for a server [tls][QuicClientConfig.Builder.tls], `TlsException.Config` for one QUIC cannot use. */
        public fun build(): QuicClientConfig {
            require(tls.role == TlsRole.Client) { "client config needs a client TlsConfig" }
            tls.checkQuicCompatible()
            return QuicClientConfig(tls, quic, earlyData, tokenStore)
        }
    }

    /** This configuration with [quic] replaced (the endpoint applying its connection ID length and qlog sink). */
    internal fun withQuic(quic: QuicConfig): QuicClientConfig =
        if (quic ===
            this.quic
        ) {
            this
        } else {
            QuicClientConfig(tls, quic, earlyData, tokenStore)
        }
}

/**
 * Server side of an endpoint: TLS identity plus transport settings. [Builder.build] rejects a TLS config QUIC cannot use, like
 * [QuicClientConfig]; build one with `quicServerConfig(tls) { }` and copy one with [toBuilder]. Its readers are internal API
 * (ADR-0026, principle 10).
 *
 * @property tls The server's TLS identity (certificate chain and key), ALPN and client authentication.
 * @property quic The transport settings of every connection the server accepts.
 */
public class QuicServerConfig private constructor(
    @property:InternalKuicksilverApi
    public val tls: TlsConfig,
    @property:InternalKuicksilverApi
    public val quic: QuicConfig,
    /** Whether the server accepts 0-RTT (ADR-0015); see [Builder.acceptEarlyData]. */
    @property:InternalKuicksilverApi
    public val acceptEarlyData: Boolean,
    private val earlyDataContext: ByteArray?,
    /** How long a NEW_TOKEN token this server issues stays valid, or null when it issues none; see [Builder.newTokenLifetime]. */
    @property:InternalKuicksilverApi
    public val newTokenLifetime: Duration?,
    /** NEW_TOKEN tokens the server's replay register holds per lifetime; see [Builder.newTokenReplayCapacity]. */
    @property:InternalKuicksilverApi
    public val newTokenReplayCapacity: Int,
    /** Where this server asks clients to move after the handshake, or null; see [Builder.preferredAddress]. */
    @property:InternalKuicksilverApi
    public val preferredAddress: PreferredAddress?,
) {
    /** A builder pre-filled with these values, to change some of them: `config.toBuilder().apply { quic = other }.build()`. */
    public fun toBuilder(): Builder =
        Builder(tls).also {
            it.quic = quic
            it.acceptEarlyData = acceptEarlyData
            it.earlyDataContext = earlyDataContext?.copyOf()
            it.newTokenLifetime = newTokenLifetime
            it.newTokenReplayCapacity = newTokenReplayCapacity
            it.preferredAddress = preferredAddress
        }

    private val early = AtomicReference<ServerEarlyData?>(null)

    /**
     * The 0-RTT setup shared by every loop of the endpoints built from this config: the configuration digest and the process's
     * replay register ([ProcessReplayRegister], shared with every other endpoint of the process; keyed with [random] of the
     * first loop that asks, a CSPRNG in production). With explicit ticket keys an earlier process may have accepted what this
     * one's register does not know, so early data waits for the register's window to pass ([ProcessReplayRegister.start]);
     * the generated keys are new in each process.
     */
    internal fun earlySetup(random: Random): ServerEarlyData? {
        if (!acceptEarlyData) return null
        early.load()?.let { return it }
        val made =
            ServerEarlyData.of(
                quic,
                tls.alpn,
                earlyDataContext,
                ProcessReplayRegister.get(random),
                ProcessReplayRegister::now,
                ProcessReplayRegister::wallMillis,
                if (tls.sessionTickets.explicitKeys) ProcessReplayRegister.start else null,
            )
        return if (early.compareAndSet(null, made)) made else early.load()
    }

    /**
     * The mutable side of [QuicServerConfig].
     *
     * @property tls The server TLS settings; [build] checks them against RFC 9001 section 4.
     */
    @KuicksilverDsl
    public class Builder(
        public val tls: TlsConfig,
    ) {
        /** Default [QuicConfig.Default]; the endpoint applies its own connection ID length and qlog sink to it. */
        public var quic: QuicConfig = QuicConfig.Default

        /**
         * Default false. True issues session tickets that allow 0-RTT and accepts early data (RFC 9001 section 4.6): fresh
         * (OpenSSL's ±10 s ticket-age check), once per ticket (the server's replay register) and only for the configuration
         * that issued the ticket. With explicit ticket keys (`SessionTicketConfig(keys = ...)`) none is accepted in the
         * first 20 s after the process's first such endpoint started (RFC 9846 section 8.2). A connection whose 0-RTT is
         * accepted reaches `accept()` at once, before the handshake completes: early data can still be a replay, so the
         * application acts on anything not safe to repeat only after `QuicConnection.awaitHandshake()`. Not with client
         * certificates. A Ktor server sets it from `http3 { earlyData { enabled } }`.
         */
        @ExperimentalKuicksilverApi
        @SecuritySensitive
        public var acceptEarlyData: Boolean = false

        /**
         * Application settings a 0-RTT client relies on (HTTP/3 SETTINGS, RFC 9114 section 7.2.4.2), bound into tickets with
         * the ALPN and the transport limits: a ticket from another configuration gets no early data. At most 256 bytes. For
         * an application protocol of one's own over QUIC; `Http3Endpoint` sets it from its SETTINGS itself.
         */
        @ExperimentalKuicksilverApi
        public var earlyDataContext: ByteArray? = null

        /**
         * Default 24 hours; null issues none. Once a connection's handshake is confirmed the server sends the client one NEW_TOKEN
         * token (RFC 9000 section 8.1.3), and another after the client moved to a new IP address (at most four per connection). A
         * client that presents one on its next connection from the same IP address, within this lifetime and for the first time,
         * counts as validated ([ConnectionAttempt.addressValidated]): no Retry under [ConnectionAdmission.AlwaysRetry] and no
         * anti-amplification limit on the first flight. A token that does not validate is treated as absent, never refused.
         * Tokens are sealed with keys that live only in this process (rotated hourly); at most 7 days.
         */
        @ExperimentalKuicksilverApi
        @SecuritySensitive
        public var newTokenLifetime: Duration? = 24.hours

        /**
         * Default 1,048,576 (1..16,777,216). A NEW_TOKEN token validates one connection: the server remembers each one it accepted
         * for at least [newTokenLifetime] in a register that holds up to this many per lifetime: it starts at 128 KiB with the
         * first token shown and doubles as it fills, up to about 32 bytes per token (32 MiB at the default, rounded up to a power
         * of two per stripe). Past that, a returning
         * client's token is treated as absent (it may get a Retry) until older entries age out: never a second use. All loops of
         * the endpoint share it.
         */
        @ExperimentalKuicksilverApi
        public var newTokenReplayCapacity: Int = 1 shl 20

        /**
         * Default null. Otherwise the endpoint also listens on these addresses (a socket per family; every loop of a group shares the
         * port, as for the main one) and advertises them in `preferred_address` with its sequence-1 connection ID (RFC 9000 sections 9.6
         * and 18.2). A client that follows (`migration { followPreferredAddress }` of its QuicConfig) validates the new path after the handshake and moves
         * there; the server moves too once the client's address is validated on the preferred socket, and the original path closes.
         * Only connections live there: a new Initial on a preferred socket is dropped. A move to it is taken even with
         * `migration { allow = false }`, from the client's current address only.
         */
        @ExperimentalKuicksilverApi
        public var preferredAddress: PreferredAddress? = null

        /** A [QuicServerConfig]; IllegalArgumentException for a client [tls][QuicServerConfig.Builder.tls], `TlsException.Config` for one QUIC cannot use. */
        public fun build(): QuicServerConfig {
            require(tls.role == TlsRole.Server) { "server config needs a server TlsConfig" }
            tls.checkQuicCompatible()
            require(!acceptEarlyData || tls.clientAuth == ClientAuth.None) { "acceptEarlyData cannot be combined with client certificates" }
            require((earlyDataContext?.size ?: 0) <= 256) { "earlyDataContext is at most 256 bytes" }
            newTokenLifetime?.let {
                require(
                    it.isPositive() && it <= 7.days,
                ) { "newTokenLifetime must be positive and at most 7 days, or null" }
            }
            require(newTokenReplayCapacity in 1..(1 shl 24)) { "newTokenReplayCapacity must be 1..16777216" }
            return QuicServerConfig(
                tls,
                quic,
                acceptEarlyData,
                earlyDataContext?.copyOf(),
                newTokenLifetime,
                newTokenReplayCapacity,
                preferredAddress,
            )
        }
    }

    /** This configuration with [quic] replaced (the endpoint applying its connection ID length and qlog sink); 0-RTT state is not shared with this one. */
    internal fun withQuic(quic: QuicConfig): QuicServerConfig =
        if (quic === this.quic) {
            this
        } else {
            QuicServerConfig(tls, quic, acceptEarlyData, earlyDataContext, newTokenLifetime, newTokenReplayCapacity, preferredAddress)
        }
}

/** An endpoint: optionally a server, the crypto provider, and the admission limits (docs/guide/quic.md, "Admission and endpoint limits"). */
public class QuicEndpointConfig private constructor(
    /** The server side; null makes a client-only endpoint, which admits no incoming connection. */
    @property:InternalKuicksilverApi
    public val server: QuicServerConfig?,
    /**
     * The TLS and packet-protection provider of every connection and of the endpoint's Retry and reset keys; [KslQuicCrypto] (OpenSSL) by
     * default.
     */
    @property:InternalKuicksilverApi
    public val crypto: QuicCrypto,
    /**
     * A new client is refused beyond this many connections, counted over the whole endpoint: every one of its
     * [loops][QuicEndpointConfig.loops], client connections included. The refusal is the one of a full
     * [accept queue][QuicEndpointConfig.acceptQueue]: a stateless CONNECTION_REFUSED (RFC 9000 section 5.2.2). The last
     * places (a quarter, at most 256) go only to clients whose address a token proved: another one gets a Retry first.
     */
    @property:InternalKuicksilverApi
    public val maxConnections: Int,
    /**
     * Handshaken connections waiting for `accept()` (shared by all [loops][QuicEndpointConfig.loops]), never more. While this many wait, a new client
     * Initial is answered statelessly with an Initial CONNECTION_CLOSE carrying CONNECTION_REFUSED (0x02), under the
     * stateless rate limits, so the client fails at once instead of at its handshake timeout and no TLS handshake is spent
     * on it; a handshake admitted earlier that completes while this many wait is closed with CONNECTION_REFUSED instead of
     * joining the queue. Handshakes in flight are not counted (unvalidated, possibly spoofed Initials must not lock real
     * clients out); they are bounded by [maxConnections][QuicEndpointConfig.maxConnections], [maxConnectionsPerIp][QuicEndpointConfig.maxConnectionsPerIp] and the [ConnectionAdmission] policy.
     */
    @property:InternalKuicksilverApi
    public val acceptQueue: Int,
    /**
     * The single-threaded dispatcher of the endpoint loop; null means a one-thread view of `Dispatchers.IO` (on
     * Kotlin/Native, of `Dispatchers.Default`). While datagrams keep coming, the loop reads the ones already queued at the socket on this dispatcher's thread. On its own
     * dispatcher (null here) it also waits there for the next ones, at most 1 ms at a time and never past its next timer (not
     * on Windows); on a dispatcher supplied here it never waits, as other work shares the thread (a UI, or a second endpoint
     * whose datagram it would be waiting for). The loop uses a supplied dispatcher through `limitedParallelism(1)`, so its
     * tasks never run two at a time on a dispatcher with several threads either; one that cannot be limited
     * (`Dispatchers.Unconfined`) is refused at bind with an IllegalArgumentException.
     */
    @property:InternalKuicksilverApi
    public val dispatcher: CoroutineDispatcher?,
    /** How the loop opens its socket; null means [DatagramIo.open]. */
    @property:InternalKuicksilverApi
    public val io: (suspend (InetSocketAddress) -> DatagramIo)?,
    /** Length of every connection ID this endpoint issues; short headers are parsed with it, and every connection's QuicConfig gets it. */
    @property:InternalKuicksilverApi
    public val connectionIdLength: Int,
    /** Decides per new client Initial: create, Retry, drop or refuse; the default asks for a Retry above 256 handshakes in flight or 8 MiB of handshake buffers. */
    @property:InternalKuicksilverApi
    public val admission: ConnectionAdmission,
    /** Initials waiting for [admission][QuicEndpointConfig.Builder.admission] after one receive batch; more are dropped (1024 by default). */
    @property:InternalKuicksilverApi
    public val initialQueueCap: Int,
    /**
     * Connections one client IP may hold at once on the whole endpoint (over all [loops][QuicEndpointConfig.loops], wherever a connection lives), ports
     * ignored; null disables the limit. The excess is refused as beyond [maxConnections][QuicEndpointConfig.maxConnections],
     * and the last places are kept for proven addresses the same way.
     */
    @property:InternalKuicksilverApi
    public val maxConnectionsPerIp: Int?,
    /** A server connection older than this is closed with NO_ERROR, whatever its activity; null means no limit. */
    @property:InternalKuicksilverApi
    public val maxConnectionLifetime: Duration?,
    /** Drop Initials whose source port is 53, 123, 1900, 5353 or 11211: a reflection attempt, never a real client (threat-model 3.1). */
    @property:InternalKuicksilverApi
    public val rejectInitialFromReflectivePorts: Boolean,
    /** Stateless answers (Retry, Version Negotiation, Stateless Reset, INVALID_TOKEN close) per client address per second (RFC 9000 section 8: amplification); Stateless Resets are counted apart. */
    @property:InternalKuicksilverApi
    public val statelessPerAddressPerSecond: Int,
    /** Stateless answers per second over all addresses (like msquic `MaxBindingStatelessOperations`); Stateless Resets are counted apart. */
    @property:InternalKuicksilverApi
    public val statelessTotalPerSecond: Int,
    /**
     * Endpoint loops sharing the port, each on its own thread (docs/guide/quic.md, "Several loops on one port"); more than one
     * needs a server. Where the accelerated socket is granted SO_REUSEPORT (Linux, Android) each loop has its own socket and the
     * kernel balances the flows; elsewhere (Apple, Windows, a caller-supplied [io]) the loops share one socket, whose receiver
     * hands each datagram to the loop its connection ID names. One connection lives on one loop either way. Without the
     * accelerated transport (and no [io]) `bind` throws `UnsupportedOperationException`.
     */
    @property:InternalKuicksilverApi
    public val loops: Int,
    /** Where the endpoint's diagnostics go (docs/guide/quic.md, "Observability"); see [Builder.Observability.logger]. */
    @property:InternalKuicksilverApi
    public val logger: KuicksilverLogger,
    /** Hears every connection's lifecycle on the endpoint loop; null (the default) for none. */
    @property:InternalKuicksilverApi
    public val listener: ConnectionListener?,
    /** Receives a qlog trace per connection of the endpoint; see [Builder.Observability.qlog]. */
    @property:InternalKuicksilverApi
    public val qlog: QlogSink?,
    /**
     * The QUIC-LB configuration of the server's connection IDs (draft-ietf-quic-load-balancers-21, experimental; docs/guide/quic.md,
     * "Behind a load balancer"), or null for the endpoint's own format. Change it on a running endpoint with
     * [QuicEndpoint.updateLoadBalancer].
     */
    @property:InternalKuicksilverApi
    public val loadBalancer: QuicLbConfig?,
    /**
     * The client session tickets (0-RTT, resumption) this endpoint takes and stores, owned by the caller: several endpoints
     * of one client (the Ktor engine's, one per local address) share them, and closing an endpoint leaves them to their
     * owner, who closes them. Null: the endpoint keeps its own, closed with it.
     */
    @property:InternalKuicksilverApi
    public val sessionCache: io.kuicksilver.tls.SessionCache?,
    /**
     * Whether a bind on `0.0.0.0` takes IPv4 alone, as a server connector's host does (an AF_INET socket), instead of the
     * dual-stack socket a client needs there to reach both families. It changes no other address, and nothing where the
     * caller opens the socket ([io]).
     */
    @property:InternalKuicksilverApi
    public val wildcardIpv4Only: Boolean,
) {
    /**
     * The mutable side of [QuicEndpointConfig] behind `quicEndpointConfig { }`: the server, the connection ID length, the
     * loops and the admission limits at the top, [observability], [runtime] and [expert] (experimental) in blocks. [build]
     * validates the values together.
     */
    @KuicksilverDsl
    public class Builder {
        /** Default null: a client-only endpoint, which admits no incoming connection. */
        public var server: QuicServerConfig? = null

        /**
         * Default 8 bytes (4..20): the length of every connection ID this endpoint issues, the one place for it. Short headers
         * are parsed with it, and every connection's QuicConfig gets it; with a [loadBalancer] it must equal the QUIC-LB
         * configuration's.
         */
        public var connectionIdLength: Int = 8

        /**
         * Default 1 (1..255): endpoint loops sharing the port, each on its own thread (docs/guide/quic.md, "Several loops on
         * one port"); more than one needs a [server] and no `runtime { dispatcher }`. Where the accelerated socket is granted
         * SO_REUSEPORT (Linux, Android) each loop has its own socket and the kernel balances the flows; elsewhere (Apple,
         * Windows, a caller-supplied `runtime { io }`) the loops share one socket, whose receiver hands each datagram to the
         * loop its connection ID names. One connection lives on one loop either way. Without the accelerated transport (and
         * no `io`) `bind` throws `UnsupportedOperationException`.
         */
        public var loops: Int = 1

        /**
         * Default 10 000, at least 1: a new client is refused beyond this many connections, counted over the whole endpoint:
         * every one of its [loops], client connections included. The refusal is the one of a full [acceptQueue]: a stateless
         * CONNECTION_REFUSED (RFC 9000 section 5.2.2), so the client fails at once. The last places (a quarter of the limit,
         * at least one, at most 256) go only to clients whose address a Retry or NEW_TOKEN token proved: a client without one
         * gets a Retry first, whatever the [admission] policy allows, so handshakes in flight from unproven addresses never
         * fill the limit.
         */
        @SecuritySensitive
        public var maxConnections: Int = 10_000

        /**
         * Default 256, at least 1; null disables the limit: connections one client IP may hold at once on the whole endpoint
         * (over all [loops], wherever a connection lives), ports ignored. The excess is refused as beyond [maxConnections], and the
         * last places are kept for proven addresses the same way.
         * Behind NAT or kube-proxy many clients share one address: set null there. A TCP server's own limit defaults to none, since a
         * proxy usually stands in front of TCP; QUIC Initials come unvalidated and cost more state, so this one is on.
         */
        @SecuritySensitive
        public var maxConnectionsPerIp: Int? = 256

        /**
         * Default 128, at least 1: handshaken connections waiting for `accept()` (shared by all [loops]), never more. While
         * this many wait, a new client Initial is answered statelessly with an Initial CONNECTION_CLOSE carrying
         * CONNECTION_REFUSED (0x02), under the stateless rate limits, so the client fails at once instead of at its
         * handshake timeout and no TLS handshake is spent on it; a handshake admitted earlier that completes while this many
         * wait is closed with CONNECTION_REFUSED instead of joining the queue. Handshakes in flight are not counted
         * (unvalidated, possibly spoofed Initials must not lock real clients out); they are bounded by [maxConnections],
         * [maxConnectionsPerIp] and the [admission] policy.
         */
        public var acceptQueue: Int = 128

        /**
         * Default null (no limit); positive otherwise: a server connection older than this is closed with NO_ERROR, whatever
         * its activity. An `Http3Endpoint` sends GOAWAY at this age first and closes later.
         */
        public var maxConnectionLifetime: Duration? = null

        /**
         * Default `ConnectionAdmission.default()`: decides per new client Initial whether to create, Retry, drop or refuse;
         * the default asks for a Retry above 256 handshakes in flight or 8 MiB of their buffers.
         */
        @SecuritySensitive
        public var admission: ConnectionAdmission = ConnectionAdmission.default()

        /**
         * Default null: the endpoint's own connection ID format. Otherwise the QUIC-LB configuration of the server's
         * connection IDs (draft-ietf-quic-load-balancers-21, experimental; docs/guide/quic.md, "Behind a load balancer"),
         * changed on a running endpoint with [QuicEndpoint.updateLoadBalancer]. It needs a [server], a [connectionIdLength]
         * equal to its [QuicLbConfig.connectionIdLength] and at least 8 (unroutable IDs "SHOULD be of at least length 8",
         * draft section 3.2), and a key when the server also has a `preferredAddress` (section 9: plaintext IDs only in the
         * server's Initial).
         */
        @ExperimentalKuicksilverApi
        public var loadBalancer: QuicLbConfig? = null

        /** Where the endpoint's diagnostics, qlog traces and connection events go. */
        public val observability: Observability = Observability()

        /** Sets the [observability] options. */
        public fun observability(block: Observability.() -> Unit) {
            observability.block()
        }

        /** The dispatcher of the endpoint loop, and the socket and crypto providers tests and ports replace. */
        public val runtime: Runtime = Runtime()

        /** Sets the [runtime] options. */
        public fun runtime(block: Runtime.() -> Unit) {
            runtime.block()
        }

        /** Admission internals few servers need; experimental. */
        @ExperimentalKuicksilverApi
        public val expert: Expert = Expert()

        /** Sets the [expert] options. */
        @ExperimentalKuicksilverApi
        public fun expert(block: Expert.() -> Unit) {
            expert.block()
        }

        /** Default null: the endpoint's own tickets. See `QuicEndpointConfig.sessionCache`. */
        @InternalKuicksilverApi
        public var sessionCache: io.kuicksilver.tls.SessionCache? = null

        /** Default false: `0.0.0.0` is a dual-stack socket. See `QuicEndpointConfig.wildcardIpv4Only`. */
        @InternalKuicksilverApi
        public var wildcardIpv4Only: Boolean = false

        /** The observability options of a [Builder]: one place for the logger, qlog and the connection listener. */
        @KuicksilverDsl
        public class Observability internal constructor() {
            /**
             * Default [KuicksilverLogger.Default] (the platform's logger, warnings and up): where the endpoint's diagnostics go
             * (docs/guide/quic.md, "Observability").
             */
            public var logger: KuicksilverLogger = KuicksilverLogger.Default

            /**
             * Default null (no qlog): receives a qlog trace per connection of the endpoint (docs/guide/quic.md, "qlog"). A
             * failing sink disables tracing for that connection only; the sink gets each connection's ID and can keep them apart.
             */
            public var qlog: QlogSink? = null

            /** Default null: hears every connection's lifecycle on the endpoint loop. */
            @ExperimentalKuicksilverApi
            public var connectionListener: ConnectionListener? = null
        }

        /** The runtime options of a [Builder]. */
        @KuicksilverDsl
        public class Runtime internal constructor() {
            /**
             * Default null (a one-thread view of `Dispatchers.IO`, on Kotlin/Native of `Dispatchers.Default`); must stay null
             * with more than one of `loops`: the
             * single-threaded dispatcher of the endpoint loop. While datagrams keep coming, the loop reads the ones already
             * queued at the socket on this dispatcher's thread. On its own dispatcher (null here) it also waits there for the
             * next ones, at most 1 ms at a time and never past its next timer (not on Windows); on a dispatcher supplied here it
             * never waits, as other work shares the thread (a UI, or a second endpoint whose datagram it would be waiting for).
             * The loop uses a supplied dispatcher through `limitedParallelism(1)`, so its tasks never run two at a time on a
             * dispatcher with several threads either; one that cannot be limited (`Dispatchers.Unconfined`) is refused at
             * bind with an IllegalArgumentException.
             */
            public var dispatcher: CoroutineDispatcher? = null

            /** Default null ([DatagramIo.open]): how the loop opens its socket; `kuicksilver-testing`'s `MemoryNetwork.open` runs the endpoint in memory. */
            @ExperimentalKuicksilverApi
            public var io: (suspend (InetSocketAddress) -> DatagramIo)? = null

            /**
             * Default [KslQuicCrypto] (OpenSSL): the TLS and packet-protection provider of every connection and of the
             * endpoint's Retry and reset keys.
             */
            @ExperimentalKuicksilverApi
            public var crypto: QuicCrypto = KslQuicCrypto
        }

        /** The expert options of a [Builder]: admission internals; experimental. */
        @ExperimentalKuicksilverApi
        @KuicksilverDsl
        public class Expert internal constructor() {
            /** Default 1024, at least 1: Initials waiting for `admission` after one receive batch; more are dropped. */
            public var initialAdmissionQueue: Int = 1024

            /**
             * Default true: drop Initials whose source port is 53, 123, 1900, 5353 or 11211: a reflection attempt, never a real
             * client (threat-model 3.1). False only weakens the default.
             */
            @DelicateKuicksilverApi
            @SecuritySensitive
            public var rejectInitialFromReflectivePorts: Boolean = true

            /**
             * Default 8 per second, at least 1: stateless answers (Retry, Version Negotiation, Stateless Reset, INVALID_TOKEN
             * close) per client address per second (RFC 9000 section 8: amplification). Stateless Resets are counted apart
             * from the others, under the same limit.
             */
            @SecuritySensitive
            public var statelessPerAddressPerSecond: Int = 8

            /**
             * Default 1000 per second, at least 1: stateless answers per second over all addresses (like msquic
             * `MaxBindingStatelessOperations`). Stateless Resets are counted apart from the others, under the same limit.
             */
            @SecuritySensitive
            public var statelessTotalPerSecond: Int = 1000
        }

        /**
         * An immutable [QuicEndpointConfig]; IllegalArgumentException for a value out of range or a combination that cannot work
         * (a load balancer whose connection ID length differs, loops without a server).
         */
        @OptIn(DelicateKuicksilverApi::class)
        public fun build(): QuicEndpointConfig {
            require(maxConnections >= 1) { "maxConnections must be positive" }
            require(acceptQueue >= 1) { "acceptQueue must be positive" }
            require(connectionIdLength in 4..20) { "connectionIdLength must be 4..20" }
            require(expert.initialAdmissionQueue >= 1) { "expert { initialAdmissionQueue } must be positive" }
            require((maxConnectionsPerIp ?: 1) >= 1) { "maxConnectionsPerIp must be positive or null (off)" }
            require(maxConnectionLifetime?.isPositive() != false) { "maxConnectionLifetime must be positive or null" }
            require(expert.statelessPerAddressPerSecond >= 1 && expert.statelessTotalPerSecond >= 1) {
                "expert { statelessPerAddressPerSecond } and { statelessTotalPerSecond } must be positive"
            }
            require(loops in 1..255) { "loops must be 1..255 (the routing byte)" }
            require(loops == 1 || server != null) { "loops > 1 needs a server" }
            require(loops == 1 || runtime.dispatcher == null) { "loops > 1 cannot share one runtime { dispatcher }" }
            loadBalancer?.let { lb ->
                require(server != null) { "loadBalancer needs a server" }
                require(lb.connectionIdLength == connectionIdLength) {
                    "loadBalancer connection IDs are ${lb.connectionIdLength} bytes (1 + serverId + nonceLength); the endpoint's connectionIdLength is $connectionIdLength"
                }
                require(connectionIdLength >= 8) {
                    "connectionIdLength must be at least 8 with a loadBalancer (draft-ietf-quic-load-balancers-21 section 3.2)"
                }
                require(lb.encrypted || server!!.preferredAddress == null) {
                    "a preferredAddress needs an encrypted loadBalancer configuration (draft-ietf-quic-load-balancers-21 section 9)"
                }
            }
            val qlog = observability.qlog
            return QuicEndpointConfig(
                server?.let { it.withQuic(it.quic.withEndpoint(connectionIdLength, qlog)) },
                runtime.crypto,
                maxConnections,
                acceptQueue,
                runtime.dispatcher,
                runtime.io,
                connectionIdLength,
                admission,
                expert.initialAdmissionQueue,
                maxConnectionsPerIp,
                maxConnectionLifetime,
                expert.rejectInitialFromReflectivePorts,
                expert.statelessPerAddressPerSecond,
                expert.statelessTotalPerSecond,
                loops,
                observability.logger,
                observability.connectionListener,
                qlog,
                loadBalancer,
                sessionCache,
                wildcardIpv4Only,
            )
        }
    }

    /**
     * A builder pre-filled with these values, to change some of them (as `Http3Endpoint` does, binding its SETTINGS into
     * 0-RTT tickets): `config.toBuilder().apply { maxConnections = 50_000 }.build()`.
     */
    @OptIn(DelicateKuicksilverApi::class)
    public fun toBuilder(): Builder =
        Builder().also {
            it.server = server
            it.connectionIdLength = connectionIdLength
            it.loops = loops
            it.maxConnections = maxConnections
            it.maxConnectionsPerIp = maxConnectionsPerIp
            it.acceptQueue = acceptQueue
            it.maxConnectionLifetime = maxConnectionLifetime
            it.admission = admission
            it.loadBalancer = loadBalancer
            it.observability.logger = logger
            it.observability.qlog = qlog
            it.observability.connectionListener = listener
            it.runtime.dispatcher = dispatcher
            it.runtime.io = io
            it.runtime.crypto = crypto
            it.expert.initialAdmissionQueue = initialQueueCap
            it.expert.rejectInitialFromReflectivePorts = rejectInitialFromReflectivePorts
            it.expert.statelessPerAddressPerSecond = statelessPerAddressPerSecond
            it.expert.statelessTotalPerSecond = statelessTotalPerSecond
            it.sessionCache = sessionCache
            it.wildcardIpv4Only = wildcardIpv4Only
        }

    /** Holds [Default]. */
    public companion object { /** A client-only endpoint with every default. */
        public val Default: QuicEndpointConfig = Builder().build()
    }
}
