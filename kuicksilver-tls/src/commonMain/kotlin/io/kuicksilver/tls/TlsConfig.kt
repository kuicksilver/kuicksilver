// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.tls

import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.annotations.KuicksilverDsl
import io.kuicksilver.annotations.SecuritySensitive
import io.kuicksilver.native.Ksl
import io.kuicksilver.native.KslConst
import io.kuicksilver.native.KslException
import io.kuicksilver.native.KslLoader
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds

/** The side of the handshake a [TlsConfig] is for; fixed when the builder is created, since the rules of the two differ. */
public enum class TlsRole {
    /** Initiates the handshake and verifies the server against [TlsConfig.trust] and its reference identifier. */
    Client,

    /** Answers the handshake with [TlsConfig.identity] (or the [TlsConfig.sniSelector] choice) and may ask for a client certificate. */
    Server,
}

/**
 * Versions offered: QUIC is always TLS 1.3; over TCP a [TlsConfig] defaults to 1.3 and accepts 1.2 only when asked (RFC 9325
 * profile). The Ktor client engine asks by default (its `tls { versions }`), the Ktor server's connectors do not.
 */
public enum class TlsVersions {
    /**
     * TLS 1.3 only (RFC 9846): the default of [TlsConfig] and of the Ktor server, and the only value QUIC accepts (RFC 9001
     * section 4.2).
     */
    Tls13,

    /**
     * TLS 1.3, or TLS 1.2 (RFC 5246, obsoleted by RFC 9846) with a peer that lacks 1.3, under the RFC 9325 profile as narrowed
     * by RFC 10015: ECDHE with AEAD suites only and Extended Master Secret (RFC 7627; renamed Extended Main Secret by RFC 9846
     * appendix D) required: a peer without it is refused, as RFC 7627 section 5.2 allows (SHOULD) for an endpoint that does not
     * interoperate with legacy peers. TCP only; it lets any peer without 1.3 downgrade the connection to 1.2.
     */
    Tls12And13,
}

/** Whether a server asks for a client certificate (RFC 9846 section 4.4.2); a client configuration refuses anything but [None]. */
public enum class ClientAuth {
    /** No CertificateRequest is sent and clients stay anonymous at the TLS level: the default. */
    None,

    /** A certificate is requested; a client without one is accepted, a presented one must pass [TlsConfig.trust]. */
    Optional,

    /** A certificate is requested and the handshake fails unless the client presents one that passes [TlsConfig.trust]. */
    Required,
}

/**
 * TLS 1.3 cipher suites in preference order. QUIC takes only the three of [Default]: CCM_8 is forbidden there (RFC 9001 section
 * 5.3) and QUIC packet protection here has no AES-CCM.
 */
public class CipherSuites(
    suites: List<String>,
) {
    /**
     * The IANA suite names (RFC 9846 appendix B.4), most preferred first; never empty. They configure TLS 1.3 only: with
     * [TlsVersions.Tls12And13] the TLS 1.2 suites are the fixed ECDHE + AEAD list of the RFC 9325 profile.
     */
    public val suites: List<String> = suites.toList()

    init {
        require(suites.isNotEmpty()) { "at least one cipher suite" }
    }

    internal val openSslList: String get() = suites.joinToString(":")

    /** The suite names this stack supports and the default order. */
    public companion object {
        /** `TLS_AES_128_GCM_SHA256`, mandatory to implement in TLS 1.3 (RFC 9846 section 9.1). */
        public const val AES_128_GCM: String = "TLS_AES_128_GCM_SHA256"

        /** `TLS_AES_256_GCM_SHA384`. */
        public const val AES_256_GCM: String = "TLS_AES_256_GCM_SHA384"

        /** `TLS_CHACHA20_POLY1305_SHA256`, fast on CPUs without AES instructions. */
        public const val CHACHA20_POLY1305: String = "TLS_CHACHA20_POLY1305_SHA256"

        /** AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 in this order: OpenSSL's TLS 1.3 default, valid for TCP and QUIC. */
        public val Default: CipherSuites = CipherSuites(listOf(AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305))
    }
}

/**
 * Server-side session tickets: a current key and previous keys; rotation at most weekly, lifetime at most half of it.
 * Invalid values throw [TlsException.Config] on construction. A TLS-over-TCP server always issues tickets with these keys and
 * lifetime; a QUIC server issues tickets only when it accepts 0-RTT (`QuicServerConfig.earlyData`), and then with these keys
 * and lifetime too. Clients ignore it.
 *
 * The keys never live on the Kotlin heap (threat model 3.7): generated keys are made and rotated inside the native library,
 * and explicit `keys` are copied there on construction, after which every array in the list is zeroed.
 *
 * @param keys explicit 80-byte entries (name 16 | AES-256 32 | HMAC-SHA256 32, at most 64), first encrypts, for servers in
 *   several processes that must resume each other's tickets; null (the default) = keys generated in this process. The arrays
 *   are zeroed when the constructor returns, also when it throws; keep the source of the keys (a secret store), not the arrays.
 *   So an array serves once: give one `SessionTicketConfig` object to every server and connector that shares the keys (a
 *   `tls { }` block used for two connectors must not build one inside), or a fresh copy of the bytes to each. An entry with
 *   16 zero bytes in a row at its name or in its keys (offsets 0, 16, 32, 48, 64) is an array used before, or filled in part, and is refused.
 *   The names must differ: a ticket finds its key by name, so a list with one name twice is refused too.
 *   Explicit keys are not rotated by the library: construct a new configuration with the new key first and the old one after.
 *   Servers in several processes first all get the new key as the last one, then all as the first one, so that every ticket opens
 *   everywhere in between (docs/guide/deployment.md, "Several servers behind one name").
 *   Each distinct set stays in native memory for the life of the process (at most 1024 distinct sets).
 *   A QUIC server with explicit keys accepts no 0-RTT in its first 20 seconds (RFC 9846 section 8.2): what an earlier
 *   process with the same keys accepted is not in its replay register. Its clients resume in 1-RTT meanwhile.
 * @property rotateEvery how often the process-wide generated keys rotate (default 1 day, positive, at most 7 days); the previous key
 *   still decrypts until the next rotation. The generated keys are one set per process, shared by every server that uses them:
 *   configurations with different periods rotate the same keys, so the shortest period in use sets the pace (a ticket then
 *   resumes for at least one such period). Explicit `keys` are not rotated by the library. A longer period lets one stolen
 *   ticket key decrypt more resumed sessions (RFC 9846 section 4.7.1).
 * @property ticketLifetime how long an issued ticket resumes (default 12 hours, at least 1 second, at most [rotateEvery][SessionTicketConfig.rotateEvery] / 2,
 *   whole seconds);
 *   a longer lifetime widens the window in which resumptions can be linked to one client.
 */
@OptIn(InternalKuicksilverApi::class)
public class SessionTicketConfig(
    keys: List<ByteArray>? = null,
    public val rotateEvery: Duration = 1.days,
    public val ticketLifetime: Duration = 12.hours,
) {
    /** The `ksl` id of the explicit keys, 0 for the generated ones. */
    internal val keysId: Int

    /** Whether the keys were given (`keys`), so another process, or an earlier run of this one, may hold them too. */
    @InternalKuicksilverApi
    public val explicitKeys: Boolean get() = keysId != 0

    init {
        try {
            if (!rotateEvery.isPositive()) throw TlsException.Config("rotateEvery must be positive")
            if (rotateEvery > 7.days) throw TlsException.Config("rotateEvery must be at most 7 days")
            if (ticketLifetime < 1.seconds) throw TlsException.Config("ticketLifetime must be at least 1 second")
            if (ticketLifetime > rotateEvery / 2) throw TlsException.Config("ticketLifetime must be at most rotateEvery / 2")
            if (keys != null && (keys.isEmpty() || keys.size > 64 || keys.any { it.size != 80 })) {
                throw TlsException.Config("ticket keys are 1..64 entries of 80 bytes")
            }
            keys?.forEachIndexed { i, key ->
                if (hasZeroBlock(key)) {
                    throw TlsException.Config(
                        "ticket key ${i + 1} of ${keys.size} has 16 zero bytes where its name or key bytes belong: the array was " +
                            "already given to a SessionTicketConfig, which wipes it, or was not filled. Give the same " +
                            "SessionTicketConfig object to every server, or read the key from your secret store again",
                    )
                }
            }
            keys?.forEachIndexed { i, key ->
                val twin = (0 until i).firstOrNull { sameName(keys[it], key) } ?: return@forEachIndexed
                throw TlsException.Config(
                    "ticket keys ${twin + 1} and ${i + 1} have the same name (their first 16 bytes): a ticket finds its key by name, " +
                        "so the second would never decrypt; make every key of 80 new random bytes",
                )
            }
            keysId =
                if (keys == null) {
                    0
                } else {
                    KslLoader.ensureLoaded()
                    try {
                        Ksl.ticketKeysRegister(keys)
                    } catch (e: KslException.Internal) {
                        throw TlsException.Config("ticket keys refused: ${e.message}")
                    }
                }
        } finally {
            keys?.forEach { it.fill(0) }
        }
    }

    /** Holds [Default]. */
    public companion object {
        /** One of the 16-byte blocks of [key] (its name, the halves of its two keys) is all zeros, which no random key has. */
        private fun hasZeroBlock(key: ByteArray): Boolean =
            (0 until key.size / 16).any { b -> (b * 16 until b * 16 + 16).all { key[it] == 0.toByte() } }

        private fun sameName(
            a: ByteArray,
            b: ByteArray,
        ): Boolean = (0 until 16).all { a[it] == b[it] }

        /** Generated keys rotated daily, 12-hour tickets: the right choice unless several server processes must share keys. */
        public val Default: SessionTicketConfig = SessionTicketConfig()
    }
}

/** Immutable TLS configuration (docs/guide/tls.md, Configuration); build it with [tlsConfig] or [Builder]. */
public class TlsConfig private constructor(
    /** Which side of the handshake this configuration drives. */
    public val role: TlsRole,
    /** ALPN protocol IDs in preference order (RFC 7301); empty means no ALPN extension. See [Builder.alpn]. */
    public val alpn: List<String>,
    /** A client's SNI and reference identifier, as configured (not normalized); see [Builder.serverName]. */
    public val serverName: String?,
    /** The TLS versions offered and accepted; see [Builder.versions]. */
    public val versions: TlsVersions,
    /** The TLS 1.3 cipher suites in preference order; see [Builder.cipherSuites]. */
    public val cipherSuites: CipherSuites,
    /** The certificate chain and key this side presents, if any; see [Builder.identity]. */
    public val identity: TlsIdentity?,
    /** How the peer's certificate is trusted (ADR-0011); see [Builder.trust]. */
    public val trust: TrustConfig,
    /** Whether a server asks for a client certificate; see [Builder.clientAuth]. */
    public val clientAuth: ClientAuth,
    /** A server's per-connection identity choice from the ClientHello (TCP and QUIC); see [Builder.sniSelector]. */
    public val sniSelector: (suspend (ClientHelloInfo) -> ServerTlsOverride?)?,
    /** Session ticket keys and lifetimes of a server (TCP, and QUIC with 0-RTT); see [Builder.sessionTickets]. */
    public val sessionTickets: SessionTicketConfig,
    /** Where TLS secrets are written for debugging, null (the default) for nowhere; see [Builder.keylog]. */
    @OptIn(DelicateKuicksilverApi::class) public val keylog: KeylogSink?,
    /** The deadline of a TLS-over-TCP handshake; see [Builder.handshakeTimeout]. */
    public val handshakeTimeout: Duration,
    /** Whether every verification failure is sent as `handshake_failure`; see [Builder.Expert.genericAlerts]. */
    public val genericAlerts: Boolean,
    /** A client's treatment of the stapled OCSP response; see [Builder.revocation]. */
    @property:ExperimentalKuicksilverApi public val revocation: RevocationPolicy,
    /** The OCSP response a server staples; see [Builder.ocspStapling]. */
    @property:ExperimentalKuicksilverApi public val ocspStapling: OcspStapling?,
    /** The protocol a TLS-over-TCP client without ALPN speaks, null for none; see [Builder.Expert.alpnFallback]. */
    @property:ExperimentalKuicksilverApi public val alpnFallback: String? = null,
    /** The key-exchange groups and a client's key shares; see [Builder.keyExchangeGroups]. */
    @property:ExperimentalKuicksilverApi public val keyExchangeGroups: KeyExchangeGroups = KeyExchangeGroups.Default,
    /** Whether TLS certificate compression (RFC 8879) is offered and used; see [Builder.certificateCompression]. */
    public val certificateCompression: Boolean = true,
    /** Client: the Encrypted Client Hello configurations offered; see [Builder.Ech.configList]. */
    @property:ExperimentalKuicksilverApi public val echConfigList: EchConfigList? = null,
    /** Client: GREASE ECH where no configuration is offered; see [Builder.Ech.grease]. */
    @property:ExperimentalKuicksilverApi public val echGrease: Boolean = true,
    /** Server: the Encrypted Client Hello keys; see [Builder.Ech.keys]. */
    @property:ExperimentalKuicksilverApi public val echKeys: EchServerKeys? = null,
    /** Made by [withOverride] for one sniSelector answer: its contexts are kept apart from the base configuration's ([SharedServerContexts]). */
    internal val isOverride: Boolean = false,
) {
    /** The configurations [withOverride] made for this server's selector answers, reused across handshakes (see [OverrideConfigs]). */
    internal val overrideConfigs: OverrideConfigs = OverrideConfigs()

    /** A copy with one connection's selector override applied (server side); the override passes the checks of [Builder.build]. */
    @OptIn(DelicateKuicksilverApi::class, ExperimentalKuicksilverApi::class)
    internal fun withOverride(o: ServerTlsOverride): TlsConfig {
        val overrideAlpn = o.alpn?.toList()?.also { validateAlpn(it) } // copy first: the stored list is the one validated
        checkServerAuth(o.clientAuth ?: clientAuth, o.trust ?: trust)
        val groups = o.keyExchangeGroups ?: keyExchangeGroups
        checkGroups(groups, role, versions)
        return TlsConfig(
            role,
            overrideAlpn ?: alpn,
            serverName,
            versions,
            cipherSuites,
            o.identity,
            o.trust ?: trust,
            o.clientAuth ?: clientAuth,
            null,
            sessionTickets,
            keylog,
            handshakeTimeout,
            genericAlerts,
            revocation,
            o.ocspStapling,
            alpnFallback,
            groups,
            certificateCompression,
            echConfigList,
            echGrease,
            echKeys,
            isOverride = true,
        )
    }

    /** Validates the combination for the transport it is used with; QUIC is stricter (RFC 9001 section 4.2). */
    internal fun validateFor(quic: Boolean) {
        if (quic) {
            if (versions != TlsVersions.Tls13) throw TlsException.Config("QUIC requires TLS 1.3 only")
            if (alpn.isEmpty()) throw TlsException.Config("QUIC requires a non-empty ALPN list")
            if (cipherSuites.suites.any {
                    it.contains(
                        "CCM_8",
                    )
                }
            ) {
                throw TlsException.Config("TLS_AES_128_CCM_8_SHA256 is not allowed in QUIC")
            }
            // RFC 9001 section 5.3 also allows TLS_AES_128_CCM_SHA256, but QUIC packet protection here has AES-GCM and
            // ChaCha20-Poly1305 only (and the section 6.6 limits of those): a handshake that chose CCM could not install its keys
            cipherSuites.suites.firstOrNull { it !in CipherSuites.Default.suites }?.let {
                throw TlsException.Config("$it is not supported in QUIC (AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 are)")
            }
        }
    }

    /** Throws [TlsException.Config] unless this config can drive a QUIC handshake: TLS 1.3 only, a non-empty ALPN list, only the AES-GCM and ChaCha20-Poly1305 suites (no CCM_8, RFC 9001 section 5.3; no CCM) (RFC 9001 sections 4.2, 5.3, 8.1). */
    @InternalKuicksilverApi
    public fun checkQuicCompatible(): Unit = validateFor(quic = true)

    /**
     * Mutable builder behind [tlsConfig]; every property starts at its safe default and [build] validates the combination.
     * Not thread-safe; use one builder per configuration.
     *
     * @property role the side the configuration is for, fixed at creation.
     */
    @KuicksilverDsl
    public class Builder(
        public val role: TlsRole,
    ) {
        /**
         * ALPN protocol IDs in preference order (RFC 7301), each 1..255 bytes of UTF-8 and at most 255 bytes together with one length byte each; default empty, which sends no ALPN
         * extension. QUIC needs at least one (RFC 9001 section 8.1); a server that shares none with the client's offer
         * fails the handshake with `no_application_protocol`.
         * A server over TCP selects from the list without `h3`, which identifies HTTP/3 over QUIC only (RFC 9114 section 3.1); a
         * list of `h3` alone serves nothing there, and every TCP handshake ends with `no_application_protocol`.
         */
        public var alpn: List<String> = emptyList()

        /**
         * Client: the host name sent as SNI and, unless [TrustConfig.ExpectedName] replaces it, the reference identifier the
         * certificate must match (RFC 9525); an IP literal is matched but never sent as SNI (RFC 6066 section 3). Default null;
         * a client needs it or an ExpectedName. Validated by [HostName.normalize] in [build]. Servers ignore it.
         *
         * With an [TrustConfig.ExpectedName] other than this name (an SNI override: a front or a proxy name), a session is resumed
         * only if the certificate of its full handshake also names this server name; otherwise every handshake is a full one
         * (RFC 9846 section 4.7.1: "Clients MUST only resume if the new SNI value is valid for the server certificate presented in
         * the original session").
         */
        public var serverName: String? = null

        /**
         * The versions offered; default [TlsVersions.Tls13]. [TlsVersions.Tls12And13] is for TCP peers without TLS 1.3 only (the
         * default of the Ktor client engine, which sets it on its TCP connections).
         */
        @SecuritySensitive
        public var versions: TlsVersions = TlsVersions.Tls13

        /** The TLS 1.3 cipher suites in preference order; default [CipherSuites.Default]. QUIC takes only the suites of [CipherSuites.Default]. */
        @SecuritySensitive
        public var cipherSuites: CipherSuites = CipherSuites.Default

        /**
         * The chain and private key this side presents: required for a server unless [sniSelector] supplies one per connection,
         * optional for a client (sent when the server asks for a certificate). Default null. A [TlsIdentity.InMemory], or a
         * [TlsIdentity.Reloadable] to replace the certificate at run time: each handshake then takes the identity current
         * when the ClientHello arrives.
         */
        @SecuritySensitive
        public var identity: TlsIdentity? = null

        /**
         * How the peer is trusted; default [TrustConfig.Platform], the OS trust store. A client checks the server with it; a
         * server checks client certificates with it when [clientAuth] is not [ClientAuth.None], and then v1 accepts only
         * [TrustConfig.AnchoredCa] or [TrustConfig.ReloadableCa] (a bundle that rotates at run time), optionally inside
         * [TrustConfig.Pinned] (ADR-0012); a client refuses a ReloadableCa. The host name check is never disabled.
         */
        @SecuritySensitive
        public var trust: TrustConfig = TrustConfig.Platform

        /**
         * Whether a server requests a client certificate; default [ClientAuth.None]. Anything else needs an AnchoredCa or
         * ReloadableCa [trust].
         */
        @SecuritySensitive
        public var clientAuth: ClientAuth = ClientAuth.None

        /**
         * Server, over TCP and QUIC alike: called with the ClientHello while the handshake is paused, it chooses this
         * connection's identity and settings; compare [ClientHelloInfo.serverName] with lower-case names. Null from it with SNI present ends the handshake with `unrecognized_name` (RFC
         * 6066 section 3); without SNI the default [identity] is used, and without one either the handshake ends with
         * `missing_extension` (RFC 9846 section 9.2). A session ticket resumes only under the server name and the certificate
         * it was issued under, so a ticket of one identity never resumes under another (RFC 6066 section 3, RFC 9846 section
         * 4.7.1). On QUIC the selector runs off the connection's loop; an override's [ServerTlsOverride.alpn] must still
         * suit QUIC (non-empty), and one with client certificates gets no 0-RTT and no tickets (0-RTT with client
         * certificates is not supported). An exception from it, or an override [build] would refuse, ends that handshake
         * (TCP: with the exception; QUIC: with `internal_error`). Default null.
         */
        public var sniSelector: (suspend (ClientHelloInfo) -> ServerTlsOverride?)? = null

        /**
         * Session ticket keys and lifetimes of a server; default [SessionTicketConfig.Default]. Used by TLS-over-TCP servers and by
         * QUIC servers with 0-RTT (`QuicServerConfig.earlyData`), the only QUIC servers that issue tickets; clients ignore it.
         */
        @SecuritySensitive
        public var sessionTickets: SessionTicketConfig = SessionTicketConfig.Default

        /**
         * Receives the handshake secrets as RFC 9850 key log lines, so that a capture can be decrypted; default null, and
         * keep it null in production: anyone who reads the sink can decrypt the traffic. `SSLKEYLOGFILE` is not read unless
         * the application calls [keylogFromEnvironment] and assigns its sink here.
         */
        @DelicateKuicksilverApi
        @SecuritySensitive
        public var keylog: KeylogSink? = null

        /**
         * The deadline of a TLS-over-TCP handshake ([TlsConnection], `Socket.tls`); default 10 seconds. A server counts the
         * wait for the client's ClientHello in it. When it passes the
         * handshake fails with [TlsException.Protocol]. Must be positive; [Duration.INFINITE] waits without a deadline. QUIC
         * connections use their own `QuicConfig.handshakeTimeout`.
         */
        public var handshakeTimeout: Duration = 10.seconds

        /**
         * Client: how the revocation status the server staples is treated (RFC 9325 section 7.5); default
         * [RevocationPolicy.StapledIfPresent]. Applies where `ksl` verifies the chain ([TrustConfig.AnchoredCa], and
         * [TrustConfig.Platform] on Linux Native, also inside Pinned or ExpectedName); [RevocationPolicy.RequireStapled] with any
         * other trust throws [TlsException.Config] when the configuration is used. Servers ignore it (client certificates are
         * checked against the CRLs of their [TrustConfig.AnchoredCa]).
         */
        @ExperimentalKuicksilverApi
        @SecuritySensitive
        public var revocation: RevocationPolicy = RevocationPolicy.StapledIfPresent

        /**
         * Server: the OCSP response stapled for the certificate when the client asks (RFC 6066 section 8, RFC 9325 section 7.5);
         * default null, nothing stapled. See [OcspStapling] for when a response is sent. A client configuration with one throws
         * [TlsException.Config].
         */
        @ExperimentalKuicksilverApi
        public var ocspStapling: OcspStapling? = null

        /**
         * The key-exchange groups, most preferred first, and the groups a client sends key shares for (RFC 9846 sections 4.3.7 and
         * 4.3.8); default [KeyExchangeGroups.Default]: X25519MLKEM768, X25519, P-256, X448, P-384, P-521, a client sending
         * shares for the first two. A server picks by its own order, a group the client sent a share for first; see
         * [KeyExchangeGroups] for the HelloRetryRequest and the `handshake_failure` a mismatch costs. [build] throws
         * [TlsException.Config] for a group the OpenSSL in use does not provide, for key shares on a server, and for
         * [TlsVersions.Tls12And13] with no elliptic curve in the list (TLS 1.2 has no hybrid). In TLS 1.2 the list also limits the
         * curves of the peer's ECDSA certificate (RFC 8422 section 5.1): a client without [KeyExchangeGroups.SECP256R1] refuses a
         * P-256 server certificate (`handshake_failure`), a server without it a P-256 client certificate (`illegal_parameter`).
         */
        @ExperimentalKuicksilverApi
        @SecuritySensitive
        public var keyExchangeGroups: KeyExchangeGroups = KeyExchangeGroups.Default

        /**
         * TLS certificate compression (RFC 8879), over TCP and QUIC; default true. A client offers brotli, then zlib, in its
         * ClientHello and accepts the server's chain compressed with either; a server sends its chain compressed with the first
         * of the client's algorithms it shares (compressed once per identity, when its context is built; a chain neither makes
         * smaller goes out uncompressed) and offers the same two for client certificates when it asks for one. A peer without
         * it gets and sends plain certificates. Over QUIC a smaller chain keeps more of the server's first flight inside the
         * amplification limit before the client's address is validated (RFC 9000 section 8.1). TLS 1.3 only: a TLS 1.2
         * handshake ignores it. What a peer sends is held to the certificate list bound of 100 KiB: an announced length above
         * it, data that does not decompress to exactly the announced length, or a decompression past it ends the handshake with
         * `bad_certificate` (42); an algorithm that was not offered with `illegal_parameter` (47). False: no extension, and a
         * compressed certificate from the peer is an `unexpected_message` (10). The algorithm the peer's chain came in:
         * [TlsConnection.peerCertificateCompression].
         */
        public var certificateCompression: Boolean = true

        /** Encrypted Client Hello (RFC 9849): the configurations a client offers, its GREASE, a server's keys. */
        @ExperimentalKuicksilverApi
        public val ech: Ech = Ech()

        /** Sets the [ech] options. */
        @ExperimentalKuicksilverApi
        public fun ech(block: Ech.() -> Unit) {
            ech.block()
        }

        /** Options few applications need: generic alerts and the ALPN fallback of a TLS-over-TCP server. */
        @ExperimentalKuicksilverApi
        public val expert: Expert = Expert()

        /** Sets the [expert] options. */
        @ExperimentalKuicksilverApi
        public fun expert(block: Expert.() -> Unit) {
            expert.block()
        }

        /** The Encrypted Client Hello options of a [Builder] (RFC 9849); experimental. */
        @ExperimentalKuicksilverApi
        @KuicksilverDsl
        public class Ech internal constructor() {
            /**
             * Client: the Encrypted Client Hello configurations to offer (RFC 9849), from the origin's HTTPS record (RFC 9848) or
             * given out of band; default none. With a usable list the ClientHello the path sees names the configuration's
             * `public_name`, and the real [serverName][Builder.serverName] travels encrypted; when the server rejects it the handshake fails with
             * [TlsException.EchRejected] after authenticating the `public_name`, and the caller may retry once with its
             * [TlsException.EchRejected.retryConfigs]. [build][Builder.build] throws [TlsException.Config] on a server, with [TlsVersions.Tls12And13]
             * (ECH is TLS 1.3 only, and the TLS 1.2 support of `ksl` cannot be combined with it on OpenSSL 4.1, ADR-0019), for a list
             * without a usable configuration ([EchConfigList.isUsable]), and in a build without ECH (a system OpenSSL), each with
             * its own message: a list given here is never replaced by GREASE and the real name in the clear.
             */
            public var configList: EchConfigList? = null

            /**
             * Client: send a GREASE `encrypted_client_hello` extension when no configuration is offered (RFC 9849 section 6.2.1),
             * so that clients with ECH do not stand out; default true. The server's answer to it is checked and ignored.
             */
            public var grease: Boolean = true

            /**
             * Server: the Encrypted Client Hello keys (RFC 9849 section 7.1, shared mode); default none (ECH from clients is
             * ignored, and they are told nothing). The certificate presented to a client whose ECH is rejected must be valid for the
             * keys' `public_name` (choose it with [sniSelector][Builder.sniSelector], which sees that name then), or the client cannot use the retry
             * configurations. [build][Builder.build] throws [TlsException.Config] on a client.
             */
            @SecuritySensitive
            public var keys: EchServerKeys? = null
        }

        /** The expert options of a [Builder]; experimental. */
        @ExperimentalKuicksilverApi
        @KuicksilverDsl
        public class Expert internal constructor() {
            /**
             * Send every verification failure as `handshake_failure` instead of the specific alert, except a failed stapled OCSP
             * check, which OpenSSL always ends with `bad_certificate_status_response` (113). Default false; true hides
             * from the peer why it was rejected at the cost of harder diagnosis on its side. The local [TlsException.Verify]
             * keeps the real reason either way.
             */
            public var genericAlerts: Boolean = false

            /**
             * Server, TLS over TCP: the protocol a client that sends no ALPN extension speaks (Netty's "fallback protocol"), e.g.
             * `http/1.1` for HTTP, whose `h2` "over TLS MUST use protocol negotiation in TLS" (RFC 9113 section 3.3). Default null:
             * such a client completes the handshake without ALPN, as with OpenSSL and Go's `crypto/tls`. Set, such a client
             * completes it only where the protocols in effect for its connection name it: [alpn][Builder.alpn], or the [sniSelector][Builder.sniSelector] answer's
             * [ServerTlsOverride.alpn]; otherwise the handshake ends with `no_application_protocol` (120), the alert RFC 7301
             * section 3.2 gives a server that "supports no protocols that the client advertises" and RFC 9001 section 8.1 a
             * QUIC server whose client negotiated none. The check runs at every ClientHello, a second one after HelloRetryRequest
             * included (RFC 9846 section 4.2.2 lets a client change nothing else there, and a server is not told to compare), and
             * again when the handshake completes. A present but malformed ALPN extension (RFC 7301 section 3.1: a non-empty list
             * of non-empty names) gets `decode_error` (50) instead, as without the fallback. An empty list in effect (no ALPN)
             * takes any client. QUIC ignores it: a QUIC client without ALPN is always refused (RFC 9001 section 8.1). The value is
             * 1..255 bytes of UTF-8, and not `h3`, which identifies HTTP/3 over QUIC only (RFC 9114 section 3.1).
             */
            public var alpnFallback: String? = null
        }

        /**
         * Validates the settings and returns an immutable [TlsConfig]. Throws [TlsException.Config] for an ALPN entry that is
         * empty or longer than 255 bytes (UTF-8) or a list longer than 255 bytes on the wire, a server without [identity] or [sniSelector], [clientAuth] on a client or without an
         * AnchoredCa or ReloadableCa [trust], a ReloadableCa on a client, an [alpnFallback][Expert.alpnFallback] on a client, `h3` or not 1..255 bytes, [keyExchangeGroups] this OpenSSL lacks, key shares on a server or groups without one TLS 1.2 can use under [TlsVersions.Tls12And13], an invalid [serverName] or ExpectedName, and an [ech] configuration list that cannot be offered (see there). Transport-specific rules (QUIC) are checked when
         * the configuration is used.
         */
        @OptIn(DelicateKuicksilverApi::class, ExperimentalKuicksilverApi::class)
        public fun build(): TlsConfig {
            val validAlpn = alpn.toList().also { validateAlpn(it) } // copy first: the stored list is the one validated
            val echConfigList = ech.configList
            val echKeys = ech.keys
            if (!handshakeTimeout.isPositive()) throw TlsException.Config("handshakeTimeout must be positive")
            if (role == TlsRole.Server) {
                if (identity == null && sniSelector == null) throw TlsException.Config("a server needs an identity or an sniSelector")
                checkServerAuth(clientAuth, trust)
                if (echConfigList != null) throw TlsException.Config("ech { configList } applies to clients")
            } else {
                if (echKeys != null) throw TlsException.Config("ech { keys } applies to servers")
                if (echConfigList != null && versions != TlsVersions.Tls13) {
                    throw TlsException.Config("ECH needs versions = Tls13 (RFC 9849 section 6.1; ADR-0019)")
                }
                // a list given explicitly is offered or refused here, never dropped for GREASE and the real name in the clear
                if (echConfigList?.isUsable == false) throw TlsException.Config(unusableEchMessage(echInThisBuild))
                if (clientAuth != ClientAuth.None) throw TlsException.Config("clientAuth applies to servers")
                if (ocspStapling != null) throw TlsException.Config("ocspStapling applies to servers")
                refuseReloadableOnClient(trust)
                serverName?.let { HostName.normalize(it) }
            }
            if (trust is TrustConfig.ExpectedName) HostName.normalize((trust as TrustConfig.ExpectedName).name)
            val fallback = expert.alpnFallback
            if (fallback != null) {
                if (role != TlsRole.Server) throw TlsException.Config("expert { alpnFallback } applies to servers")
                // a client without ALPN over TCP never speaks HTTP/3, which is QUIC only (RFC 9114 section 3.1)
                if (fallback == ALPN_H3) throw TlsException.Config("expert { alpnFallback } cannot be h3: HTTP/3 runs over QUIC only")
                validateAlpn(listOf(fallback))
            }
            checkGroups(keyExchangeGroups, role, versions)
            return TlsConfig(
                role,
                validAlpn,
                serverName,
                versions,
                cipherSuites,
                identity,
                trust,
                clientAuth,
                sniSelector,
                sessionTickets,
                keylog,
                handshakeTimeout,
                expert.genericAlerts,
                revocation,
                ocspStapling,
                fallback,
                keyExchangeGroups,
                certificateCompression,
                echConfigList,
                ech.grease,
                echKeys,
            )
        }
    }
}

/**
 * The checks of [TlsConfig.Builder.keyExchangeGroups] that need the role, the versions or the OpenSSL in use (the names were
 * checked by [KeyExchangeGroups]): key shares on a server, no elliptic curve for TLS 1.2, a group this OpenSSL does not provide.
 */
@OptIn(ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class)
private fun checkGroups(
    groups: KeyExchangeGroups,
    role: TlsRole,
    versions: TlsVersions,
) {
    if (role == TlsRole.Server && groups.sharesGiven) {
        throw TlsException.Config("keyShares apply to clients: a server picks from the client's key shares")
    }
    if (versions == TlsVersions.Tls12And13 && !groups.hasTls12Group) {
        throw TlsException.Config("Tls12And13 needs an elliptic curve among the key-exchange groups: TLS 1.2 has no hybrid")
    }
    if (groups == KeyExchangeGroups.Default) return // every context starts with it
    KslLoader.ensureLoaded()
    val h = Ksl.ctxNew(KslConst.CLIENT)
    try {
        Ksl.ctxSetGroups(h, groups.kslList(TlsRole.Server))
    } catch (e: KslException.Internal) {
        throw TlsException.Config("key-exchange groups refused: ${e.message}")
    } finally {
        Ksl.ctxFree(h)
    }
}

/** The longest ALPN list `ksl` takes on the wire (each name with its length byte). */
private const val ALPN_WIRE_MAX = 255

/** RFC 7301 section 3.1: each protocol name is 1..255 bytes of UTF-8 and the whole list fits [ALPN_WIRE_MAX] bytes on the wire. */
internal fun validateAlpn(alpn: List<String>) {
    var wire = 0
    for (p in alpn) {
        val n = p.encodeToByteArray().size
        if (n == 0 || n > 255) throw TlsException.Config("ALPN entries must be 1..255 bytes")
        wire += 1 + n
    }
    if (wire > ALPN_WIRE_MAX) throw TlsException.Config("the ALPN list must fit $ALPN_WIRE_MAX bytes on the wire (it takes $wire)")
}

/** Client certificates are verified against an AnchoredCa trust only (optionally inside Pinned) in v1. */
private fun checkServerAuth(
    clientAuth: ClientAuth,
    trust: TrustConfig,
) {
    if (clientAuth == ClientAuth.None) return
    val base = if (trust is TrustConfig.Pinned) trust.base else trust
    if (base !is TrustConfig.AnchoredCa && base !is TrustConfig.ReloadableCa) {
        throw TlsException.Config(
            "client certificates are verified against AnchoredCa or ReloadableCa only (optionally with Pinned) in v1",
        )
    }
}

/** A [TrustConfig.ReloadableCa] verifies client certificates on a server; a client trusts the server through AnchoredCa. */
private fun refuseReloadableOnClient(trust: TrustConfig) {
    val base = if (trust is TrustConfig.Pinned) trust.base else trust
    if (base is TrustConfig.ReloadableCa) {
        throw TlsException.Config("ReloadableCa verifies client certificates on a server; a client uses AnchoredCa")
    }
}

/** DSL entry point: `tlsConfig(TlsRole.Client) { serverName = "example.com"; alpn = listOf("h3") }`. */
public inline fun tlsConfig(
    role: TlsRole,
    block: TlsConfig.Builder.() -> Unit,
): TlsConfig = TlsConfig.Builder(role).apply(block).build()

/**
 * What a server's [TlsConfig.sniSelector] sees.
 *
 * @property serverName the host name from the client's SNI extension (RFC 6066 section 3), in lower case and without a final
 *   dot however the client wrote it, since DNS names have no case; null when it sent none. Unverified input. Compare it with
 *   lower-case names.
 * @property alpn the protocols the client offers (RFC 7301), in its preference order; empty without ALPN.
 * @property signatureSchemes the TLS SignatureScheme code points of `signature_algorithms` (RFC 9846 section 4.3.3), e.g.
 *   `0x0403` for ecdsa_secp256r1_sha256, so the selector can pick an identity whose key the client can verify.
 */
public class ClientHelloInfo internal constructor(
    public val serverName: String?,
    public val alpn: List<String>,
    public val signatureSchemes: List<Int>,
)

/**
 * What a server's selector may override for one connection. `null` from the selector with a presented SNI is fatal (`unrecognized_name`).
 *
 * @property identity the chain and key presented on this connection instead of [TlsConfig.identity].
 * @property alpn replaces [TlsConfig.alpn] for this connection; null keeps it. Over TCP the list goes without `h3`, which
 *   identifies HTTP/3 over QUIC only (RFC 9114 section 3.1): one of `h3` alone ends a TCP handshake with
 *   `no_application_protocol` (RFC 7301 section 3.2), the name being served over QUIC only, as for [TlsConfig.alpn].
 * @property clientAuth replaces [TlsConfig.clientAuth] for this connection; null keeps it.
 * @property trust replaces [TlsConfig.trust] for client certificates on this connection; null keeps it. The override passes
 *   the checks of [TlsConfig.Builder.build]: with client certificates the trust must be AnchoredCa or ReloadableCa (optionally inside Pinned)
 *   and ALPN entries are counted in bytes; a failing override aborts that connection's handshake with [TlsException.Config].
 */
public class ServerTlsOverride(
    public val identity: TlsIdentity,
    public val alpn: List<String>? = null,
    public val clientAuth: ClientAuth? = null,
    public val trust: TrustConfig? = null,
) {
    /**
     * The OCSP response stapled for [identity][ServerTlsOverride.identity] on this connection (RFC 6066 section 8); null
     * staples nothing, never the response of [TlsConfig.ocspStapling], which is for the default identity. See [OcspStapling].
     */
    @ExperimentalKuicksilverApi
    public var ocspStapling: OcspStapling? = null
        private set

    /**
     * An override whose [identity][ServerTlsOverride.identity] staples the response of
     * [ocspStapling][ServerTlsOverride.ocspStapling] (see the primary constructor for the rest).
     */
    @ExperimentalKuicksilverApi
    public constructor(
        identity: TlsIdentity,
        alpn: List<String>?,
        clientAuth: ClientAuth?,
        trust: TrustConfig?,
        ocspStapling: OcspStapling?,
    ) : this(identity, alpn, clientAuth, trust) {
        this.ocspStapling = ocspStapling
    }

    /**
     * The key-exchange groups the server picks from on this connection (its own order decides, RFC 9846 section 4.3.7); null
     * keeps [TlsConfig.keyExchangeGroups]. Applied once the selector answered, so a ClientHello without a key share for them
     * gets a HelloRetryRequest for this list's group, as under [TlsConfig.keyExchangeGroups]. An override with key shares (a
     * client's setting) aborts the handshake with [TlsException.Config], as [TlsConfig.Builder.build] refuses them.
     */
    @ExperimentalKuicksilverApi
    public var keyExchangeGroups: KeyExchangeGroups? = null
        private set

    /**
     * An override with its own [keyExchangeGroups][ServerTlsOverride.keyExchangeGroups] (see the primary constructor for the
     * rest).
     */
    @ExperimentalKuicksilverApi
    public constructor(
        identity: TlsIdentity,
        alpn: List<String>?,
        clientAuth: ClientAuth?,
        trust: TrustConfig?,
        ocspStapling: OcspStapling?,
        keyExchangeGroups: KeyExchangeGroups?,
    ) : this(identity, alpn, clientAuth, trust) {
        this.ocspStapling = ocspStapling
        this.keyExchangeGroups = keyExchangeGroups
    }
}
