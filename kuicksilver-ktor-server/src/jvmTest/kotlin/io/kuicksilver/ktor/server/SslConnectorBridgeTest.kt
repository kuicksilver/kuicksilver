// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.DelicateKuicksilverApi::class)

package io.kuicksilver.ktor.server

import io.ktor.server.engine.embeddedServer
import io.ktor.server.engine.sslConnector
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.kuicksilver.native.KslLoader
import io.kuicksilver.tls.CipherSuites
import io.kuicksilver.tls.ClientAuth
import io.kuicksilver.tls.EchKey
import io.kuicksilver.tls.EchServerKeys
import io.kuicksilver.tls.KeyExchangeGroups
import io.kuicksilver.tls.KeylogSink
import io.kuicksilver.tls.OcspStapling
import io.kuicksilver.tls.SessionTicketConfig
import io.kuicksilver.tls.TlsException
import io.kuicksilver.tls.TlsVersions
import io.kuicksilver.tls.TrustConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.InetAddress
import java.security.KeyFactory
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.spec.PKCS8EncodedKeySpec
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours

/** Ktor's `sslConnector { keyStore }` works unchanged with the Kuicksilver engine on the JVM. */
class SslConnectorBridgeTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun keyStore(): KeyStore {
        val cert = CertificateFactory.getInstance("X.509").generateCertificate(TestCerts.server.inputStream())
        val key = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(TestCerts.serverKey))
        return KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setKeyEntry("server", key, "pw".toCharArray(), arrayOf(cert))
        }
    }

    @Test fun keyStoreTranslatesToIdentity() =
        serverTest {
            val ks = keyStore()
            val server =
                embeddedServer(Kuicksilver, configure = {
                    sslConnector(ks, "server", { "pw".toCharArray() }, { "pw".toCharArray() }) {
                        host =
                            "127.0.0.1"
                        ; port = 0
                    }
                }) {
                    routing { get("/") { call.respondText("from keystore") } }
                }
            server.startSuspend(false)
            try {
                val resp =
                    rawHttp(
                        server.engine
                            .resolvedConnectors()
                            .first()
                            .port,
                        "GET / HTTP/1.1\r\nHost: server.test\r\nConnection: close\r\n\r\n",
                    )
                assertTrue(resp.endsWith("from keystore"), resp)
            } finally {
                server.stop(100, 500)
            }
        }

    /** Ktor's `enabledProtocols` choose the TLS versions; TLS 1.0, 1.1 and TLS 1.2 without 1.3 are refused (RFC 9325 section 3.1.1). */
    @Test fun enabledProtocolsMapToVersions() {
        assertEquals(TlsVersions.Tls13, sslVersions(null))
        assertEquals(TlsVersions.Tls13, sslVersions(listOf("TLSv1.3")))
        assertEquals(TlsVersions.Tls12And13, sslVersions(listOf("TLSv1.3", "TLSv1.2")))
        for (refused in listOf(listOf("TLSv1.2"), listOf("TLSv1.1", "TLSv1.2", "TLSv1.3"), listOf("TLSv1"), emptyList())) {
            assertFailsWith<TlsException.Config>("negative: $refused") { sslVersions(refused) }
        }
    }

    /** `enabledProtocols = listOf("TLSv1.2", "TLSv1.3")` on Ktor's sslConnector serves the JDK's TLS 1.2 client; without it, not. */
    @Test fun enabledProtocolsWithTls12ServeTls12Clients() =
        serverTest {
            val ks = keyStore()
            val servers =
                listOf(listOf("TLSv1.2", "TLSv1.3"), null).map { protocols ->
                    embeddedServer(Kuicksilver, configure = {
                        http3 { enabled = false }
                        sslConnector(ks, "server", { "pw".toCharArray() }, { "pw".toCharArray() }) {
                            host = "127.0.0.1"
                            port = 0
                            enabledProtocols = protocols
                        }
                    }) { routing { get("/") { call.respondText("tls12 via keystore") } } }
                }
            servers.forEach { it.startSuspend(false) }
            try {
                val (allowed, default) =
                    servers.map {
                        it.engine
                            .resolvedConnectors()
                            .first()
                            .port
                    }
                withContext(Dispatchers.IO) {
                    tls12Handshake(allowed).use { assertEquals("TLSv1.2", it.session.protocol) }
                    val e = assertFailsWith<SSLHandshakeException> { tls12Handshake(default).close() }
                    assertContains(e.message.orEmpty(), "protocol_version")
                }
            } finally {
                servers.forEach { it.stop(100, 500) }
            }
        }

    /**
     * The settings of `tls { }` that Ktor's sslConnector has no counterpart for, each at a value of its own. [ownCertificate]
     * lists the others: they are the certificate of the ports `tls { }` serves, which the sslConnector's key store replaces.
     */
    private val notExpressed: Map<String, ServerTlsConfig.() -> Unit> =
        mapOf(
            "clientAuth" to {
                clientAuth = ClientAuth.Required
                clientTrust = TrustConfig.AnchoredCa(listOf(ServerFixtures.testCa))
            },
            "clientTrust" to { clientTrust = TrustConfig.AnchoredCa(listOf(ServerFixtures.testCa)) },
            "versions" to { versions = TlsVersions.Tls12And13 },
            "cipherSuites" to { cipherSuites = CipherSuites(listOf(CipherSuites.AES_256_GCM)) },
            "sniSelector" to { sniSelector = { null } },
            "sessionTickets" to { sessionTickets = SessionTicketConfig(ticketLifetime = 1.hours) },
            "keyExchangeGroups" to { keyExchangeGroups = KeyExchangeGroups(listOf(KeyExchangeGroups.X25519)) },
            "ocspStapling" to { ocspStapling = OcspStapling() },
            "echKeys" to { echKeys = EchServerKeys(listOf(EchKey(EchTestKeys.A))) },
            "keylog" to { keylog = KeylogSink { } },
        )

    private val ownCertificate = setOf("identity", "reloadInterval")

    /** What a start with [tls] next to an sslConnector throws, null when it starts. */
    private suspend fun startNextToSslConnector(tls: ServerTlsConfig.() -> Unit): Throwable? {
        val ks = keyStore()
        val server =
            embeddedServer(Kuicksilver, configure = {
                http3 { enabled = false }
                tls { tls() }
                sslConnector(ks, "server", { "pw".toCharArray() }, { "pw".toCharArray() }) {
                    host = "127.0.0.1"
                    port = 0
                }
            }) { }
        try {
            return runCatching { server.startSuspend(false) }.exceptionOrNull()
        } finally {
            server.stop(0, 500)
        }
    }

    /** Every setting of `tls { }` that would not apply to an sslConnector fails the start and is named, none is dropped. */
    @Test fun negative_aTlsSettingTheSslConnectorCannotExpressFailsTheStart() =
        serverTest {
            for ((option, set) in notExpressed) {
                val e = startNextToSslConnector(set)
                assertTrue(e is TlsException.Config, "tls { $option } next to an sslConnector: $e")
                assertContains(e.message.orEmpty(), option)
                assertContains(e.message.orEmpty(), "not apply to")
            }
        }

    /** Several of them at once are all named, with where each can be set. */
    @Test fun negative_everySettingThatDoesNotApplyIsNamedAtOnce() =
        serverTest {
            val e =
                startNextToSslConnector {
                    for (option in listOf("cipherSuites", "sniSelector", "sessionTickets", "keylog")) notExpressed.getValue(option)()
                }
            for (part in listOf("cipherSuites", "sniSelector", "sessionTickets", "keylog", "tlsConnector { tls { } }")) {
                assertContains(e?.message.orEmpty(), part)
            }
        }

    /** A setting written out at its default changes nothing for the sslConnector: the server starts. */
    @Test fun settingsWrittenOutAtTheirDefaultsAreAccepted() =
        serverTest {
            assertNull(
                startNextToSslConnector {
                    versions = TlsVersions.Tls13
                    cipherSuites = CipherSuites(CipherSuites.Default.suites)
                    sessionTickets = SessionTicketConfig()
                    keyExchangeGroups = KeyExchangeGroups(KeyExchangeGroups.Default.groups)
                    sniSelector = null
                    keylog = null
                },
            )
        }

    /** The two lists above name every public property of [ServerTlsConfig]: a new one has to be put into one of them. */
    @Test fun everyTlsSettingIsRefusedOrTheCertificatesOwn() {
        val properties =
            ServerTlsConfig::class.java.methods
                .filter { it.name.startsWith("set") && it.parameterCount == 1 && '$' !in it.name }
                .map {
                    it.name
                        .removePrefix("set")
                        .substringBefore('-')
                        .replaceFirstChar(Char::lowercase)
                }.toSet()
        assertEquals(properties, notExpressed.keys + ownCertificate)
    }

    private fun tls12Handshake(port: Int): SSLSocket =
        (jdkContext().socketFactory.createSocket(InetAddress.getLoopbackAddress(), port) as SSLSocket).apply {
            soTimeout = 20_000
            sslParameters = sslParameters.apply { protocols = arrayOf("TLSv1.2") }
            try {
                startHandshake()
            } catch (e: Throwable) {
                close()
                throw e
            }
        }
}
