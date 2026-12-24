// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.DelicateKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.server.engine.EngineConnectorConfig
import io.ktor.server.engine.EngineSSLConnectorConfig
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.CipherSuites
import io.kuicksilver.tls.ClientAuth
import io.kuicksilver.tls.KeyExchangeGroups
import io.kuicksilver.tls.SessionTicketConfig
import io.kuicksilver.tls.TlsException
import io.kuicksilver.tls.TlsIdentity
import io.kuicksilver.tls.TlsVersions
import io.kuicksilver.tls.TrustConfig
import java.security.PrivateKey

/**
 * Ktor's `sslConnector { keyStore ... }` (and `ktor.security.ssl.*`) on the JVM: the key and chain of [EngineSSLConnectorConfig.keyAlias]
 * become a [TlsIdentity]; a trust store makes client certificates required, as with Ktor's Netty and Jetty engines; its
 * `enabledProtocols` ([sslVersions]) choose the TLS versions. Ktor's connector has nothing for a stapled OCSP response or a
 * trusted gateway, so such a connector staples nothing and answers `421 Misdirected Request` for a host its certificate does
 * not name; `tls { ocspStapling }` and `kuicksilver.connector.allowMisdirectedHosts` (with an identity) are refused next to it, as
 * they apply to the connectors `tls { }` serves. Without an identity `kuicksilver.connector.allowMisdirectedHosts` is
 * accepted for the cleartext deployment port, and its exemption does not reach this connector. An application that needs
 * either uses `tlsConnector { }` in code, or serves the port with the `kuicksilver.tls` keys. The other settings of `tls { }`
 * it has nothing for (cipher suites, a selector by name, session tickets, a key log, groups, ECH keys) are refused next to it
 * when they are set, so what is fixed below at its default is never a setting that was dropped.
 */
internal actual fun platformTlsConnector(c: EngineConnectorConfig): KuicksilverTlsConnector? {
    if (c !is EngineSSLConnectorConfig) return null
    val versions = sslVersions(c.enabledProtocols) // before the key is copied into native memory
    val key =
        c.keyStore.getKey(c.keyAlias, c.privateKeyPassword()) as? PrivateKey
            ?: throw TlsException.Config("no private key under alias '${c.keyAlias}'")
    val chain =
        c.keyStore.getCertificateChain(c.keyAlias)?.map { it.encoded }
            ?: throw TlsException.Config("no certificate chain under alias '${c.keyAlias}'")
    val identity = TlsIdentity.fromDer(chain, key.encoded) // PKCS#8
    val trust =
        c.trustStore?.let { ts ->
            TrustConfig.AnchoredCa(ts.aliases().toList().mapNotNull { a -> ts.getCertificate(a)?.encoded?.let { Certificate(it) } })
        }
    return KuicksilverTlsConnector(
        c.host,
        c.port,
        emptyList(),
        null,
        false,
        ResolvedServerTls(
            identity = identity,
            clientAuth = if (trust != null) ClientAuth.Required else ClientAuth.None,
            trust = trust,
            cipherSuites = CipherSuites.Default,
            sniSelector = null,
            ocspStapling = null,
            versions = versions,
            keyExchangeGroups = KeyExchangeGroups.Default,
            echKeys = null,
            sessionTickets = SessionTicketConfig.Default,
            keylog = null,
            reloadInterval = null,
            identityFiles = null,
        ),
    )
}

/**
 * Ktor's `enabledProtocols` (`ktor.security.ssl.enabledProtocols`) as [TlsVersions]: null (Ktor's default) or `TLSv1.3` alone is
 * [TlsVersions.Tls13]; `TLSv1.2` and `TLSv1.3` together are [TlsVersions.Tls12And13]. Anything else throws
 * [TlsException.Config]: TLS 1.0 and 1.1 are never negotiated (RFC 9325 section 3.1.1: "Implementations MUST NOT negotiate TLS
 * version 1.0", "1.1"), and TLS 1.2 alone is not offered (the same section: implementations "SHOULD support TLS 1.3 and, if
 * implemented, MUST prefer to negotiate TLS 1.3 over earlier versions of TLS").
 */
internal fun sslVersions(enabled: List<String>?): TlsVersions {
    if (enabled == null) return TlsVersions.Tls13
    return when (enabled.map { it.trim() }.toSet()) {
        setOf("TLSv1.3") -> TlsVersions.Tls13

        setOf("TLSv1.2", "TLSv1.3") -> TlsVersions.Tls12And13

        else -> throw TlsException.Config(
            "enabledProtocols $enabled: the Kuicksilver engine serves [TLSv1.3] or [TLSv1.2, TLSv1.3] (no TLS 1.0 or 1.1, no TLS 1.2 without 1.3)",
        )
    }
}
