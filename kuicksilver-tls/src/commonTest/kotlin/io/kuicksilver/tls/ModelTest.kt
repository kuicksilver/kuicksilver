// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(DelicateKuicksilverApi::class)

package io.kuicksilver.tls

import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.native.KslLoader
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class TrustConfigTest {
    private val pin = SpkiSha256(ByteArray(32) { 1 })
    private val noopVerifier = CertificateVerifier { _, _, _ -> VerifyResult.Accepted(emptyList()) }
    private val store =
        object : TofuStore {
            override suspend fun get(name: String): SpkiSha256? = null

            override suspend fun put(
                name: String,
                pin: SpkiSha256,
            ) {}
        }

    /** Byte arrays the API hands out are copies: changing one never changes a certificate's identity or a pin. */
    @Test fun handedOutBytesAreCopies() {
        io.kuicksilver.native.KslLoader
            .ensureLoaded()
        val cert = Certificate(TestCerts.server)
        val pin = cert.spkiSha256
        cert.der.fill(0)
        pin.bytes.fill(0)
        kotlin.test.assertEquals(Certificate(TestCerts.server), cert)
        kotlin.test.assertContentEquals(TestCerts.server, cert.der)
        kotlin.test.assertEquals(Certificate(TestCerts.server).spkiSha256, pin)
        kotlin.test.assertTrue(pin.bytes.any { it != 0.toByte() })
    }

    @Test fun pinnedWithTofuIsConfigError() {
        assertFailsWith<TlsException.Config> { TrustConfig.Pinned(setOf(pin), base = TrustConfig.Tofu(store)) }
    }

    @Test fun pinnedWithCustomIsConfigError() {
        assertFailsWith<TlsException.Config> { TrustConfig.Pinned(setOf(pin), base = TrustConfig.Custom(noopVerifier)) }
    }

    /** Pins check the chain a real validator built; a Custom verifier decides alone, so ExpectedName must not smuggle it under Pinned. */
    @Test fun negative_pinnedOverExpectedNameCustomIsConfigError() {
        assertFailsWith<TlsException.Config> {
            TrustConfig.Pinned(setOf(pin), base = TrustConfig.ExpectedName("proxy.internal", base = TrustConfig.Custom(noopVerifier)))
        }
        TrustConfig.Pinned(setOf(pin), base = TrustConfig.ExpectedName("proxy.internal"))
    }

    @Test fun pinnedNeedsPins() {
        assertFailsWith<IllegalArgumentException> { TrustConfig.Pinned(emptySet()) }
    }

    @Test fun expectedNameNeedsName() {
        assertFailsWith<IllegalArgumentException> { TrustConfig.ExpectedName(" ") }
    }

    @Test fun pinnedOverExpectedNameIsAllowed() {
        val t = TrustConfig.Pinned(setOf(pin), base = TrustConfig.ExpectedName("proxy.internal"))
        assertTrue(t.base is TrustConfig.ExpectedName)
    }

    /** These bases used to build fine and then fail every handshake ("unsupported ExpectedName base"); pins go outside: Pinned(base = ExpectedName(...)). */
    @Test fun expectedNameOverPinnedIsConfigError() {
        val ca = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa)))
        assertFailsWith<TlsException.Config> {
            TrustConfig.ExpectedName(
                "proxy.internal",
                base = TrustConfig.Pinned(setOf(pin), base = ca),
            )
        }
        assertFailsWith<TlsException.Config> { TrustConfig.ExpectedName("proxy.internal", base = TrustConfig.Pinned(setOf(pin))) }
        assertFailsWith<TlsException.Config> { TrustConfig.ExpectedName("proxy.internal", base = TrustConfig.Tofu(store)) }
        TrustConfig.ExpectedName("proxy.internal", base = ca)
        TrustConfig.ExpectedName("proxy.internal")
        TrustConfig.ExpectedName("proxy.internal", base = TrustConfig.Custom(noopVerifier))
    }

    @Test fun anchoredCaNeedsRoots() {
        assertFailsWith<IllegalArgumentException> { TrustConfig.AnchoredCa(emptyList()) }
    }
}

class SpkiSha256Test {
    @Test fun parseOkHttpFormatRoundTrip() {
        val p = SpkiSha256(ByteArray(32) { it.toByte() })
        assertEquals(p, SpkiSha256.parse(p.toString()))
        assertTrue(p.toString().startsWith("sha256/"))
    }

    @Test fun equalsByContent() {
        assertEquals(SpkiSha256(ByteArray(32) { 7 }), SpkiSha256(ByteArray(32) { 7 }))
        assertNotEquals(SpkiSha256(ByteArray(32) { 7 }), SpkiSha256(ByteArray(32) { 8 }))
    }

    @Test fun needs32Bytes() {
        assertFailsWith<IllegalArgumentException> { SpkiSha256(ByteArray(31)) }
    }

    @Test fun matchesOpenSslCli() {
        KslLoader.ensureLoaded()
        assertEquals(SpkiSha256(TestCerts.serverSpkiSha256), Certificate(TestCerts.server).spkiSha256)
    }
}

class HostNameTest {
    @Test fun lowercaseAndTrailingDot() {
        assertEquals("server.test", HostName.normalize("Server.TEST.").value)
    }

    @Test fun negative_nonAsciiHostRejected() {
        assertFailsWith<TlsException.Config> { HostName.normalize("bücher.example") }
    }

    @Test fun ipLiteralsDetected() {
        assertTrue(HostName.normalize("127.0.0.1").isIpLiteral)
        assertTrue(HostName.normalize("[::1]").isIpLiteral)
        assertEquals("::1", HostName.normalize("[::1]").value)
        assertFalse(HostName.normalize("a.b").isIpLiteral)
    }

    /** RFC 5952: one text per IPv6 address, so two spellings of it are one name; an IPv4-mapped one is no IPv4 address. */
    @Test fun negative_anIpv6AddressHasOneSpelling() {
        for ((given, value) in listOf(
            "2001:DB8:0:0:0:0:0:1" to "2001:db8::1",
            "[2001:0db8::0001]" to "2001:db8::1",
            "2001:db8:0:1:1:1:1:1" to "2001:db8:0:1:1:1:1:1", // section 4.2.2: one zero group is not shortened
            "2001:db8::1:1:1:1:1" to "2001:db8:0:1:1:1:1:1",
            "2001:0:0:1:0:0:0:1" to "2001:0:0:1::1", // section 4.2.3: the longest run
            "2001:db8:0:0:1:0:0:1" to "2001:db8::1:0:0:1", // the first of two equal ones
            "0:0:0:0:0:0:0:0" to "::",
            "::13.1.68.3" to "::d01:4403",
            "0:0:0:0:0:FFFF:7f00:1" to "::ffff:127.0.0.1", // section 5
            "::ffff:127.0.0.1" to "::ffff:127.0.0.1",
            "1:0:0:0:0:0:0:0" to "1::",
        )) {
            val name = HostName.normalize(given)
            assertEquals(value, name.value, given)
            assertTrue(name.isIpLiteral)
            assertEquals(name, HostName.normalize(name.value))
            assertTrue(ipLiteralBytes(given.trim('[', ']')).contentEquals(ipLiteralBytes(value)), given)
        }
        assertTrue(HostName.normalize("::ffff:127.0.0.1") != HostName.normalize("127.0.0.1"))
    }

    @Test fun wildcardNotAllowed() {
        assertFailsWith<TlsException.Config> { HostName.normalize("*.wild.test") }
    }

    @Test fun emptyRejected() {
        assertFailsWith<TlsException.Config> { HostName.normalize("") }
    }

    /**
     * A reference identifier is an IP literal by the strict grammar (an IPv4 octet without leading zeros: `inet_aton`
     * reads `010` as octal 8, so such a literal names no single address; no zone ID, which no certificate names) or a
     * DNS name of LDH labels (RFC 1123 section 2.1, RFC 5890 section 2.3.1: letters, digits and hyphens, no hyphen first
     * or last, 1 to 63 octets each, at most 253 in all, RFC 1035 section 2.3.4) whose last label is not all digits (RFC
     * 3696 section 2: no top-level domain is; such a name reads as a malformed IPv4 literal). Go refuses all of these
     * (`net.ParseIP`, `x509` `validHostname`). Before, `010.0.0.1` was an IP literal and the others DNS names.
     */
    @Test fun negative_sloppyIdentifiersRejected() {
        for (name in listOf(
            "010.0.0.1",
            "1.2.3.04",
            "1.2.3",
            "256.0.0.1",
            "1.2.3.4.5",
            "0x7f.0.0.1",
            "-a.example",
            "a-.example",
            "a.-b.example",
            "a".repeat(64) + ".example",
            ("a".repeat(63) + ".").repeat(4).dropLast(1) + "b",
            "a..b",
            ".a",
            "::1%eth0",
            "[fe80::1%25eth0]",
            "1:2:3:4:5:6:7:8:9",
            "1::2::3",
            "::g",
            "12345::1",
            "a_b.example",
            "a b.example",
            "example.123",
            "[1.2.3.4]",
            "a.0x1f",
            "a.0X",
            "0xff",
            "\u00a0a.example",
            "a.example\u2003",
            "[a.example]",
            "[]",
        )) {
            assertFailsWith<TlsException.Config>(name) { HostName.normalize(name) }
        }
    }

    /** The valid forms stay valid, at the limits too. */
    @Test fun validIdentifiersAtTheLimitsAreAccepted() {
        val name253 = ("a".repeat(63) + ".").repeat(3) + "a".repeat(61)
        assertEquals(253, name253.length)
        for (name in listOf(
            "a-b.example",
            "xn--bcher-kva.example",
            "a".repeat(63) + ".example",
            name253,
            "$name253.",
            "123abc.example",
            "1a.example",
            "example.c0m",
            "a.0xg",
            "a.x0",
            " a.example\t",
            "localhost",
            "a",
        )) {
            assertFalse(HostName.normalize(name).isIpLiteral, name)
        }
        for (name in listOf("1.2.3.4", "0.0.0.0", "255.255.255.255", "::ffff:1.2.3.4", "2001:db8::1", "[2001:DB8::1]", "1:2:3:4:5:6:7:8")) {
            assertTrue(HostName.normalize(name).isIpLiteral, name)
        }
    }
}

class CertificateTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun parsesSanAndValidity() {
        val c = Certificate(TestCerts.server)
        assertEquals(listOf("server.test", "*.wild.test"), c.dnsNames)
        assertEquals(2, c.ipAddresses.size)
        assertContentEquals(byteArrayOf(127, 0, 0, 1), c.ipAddresses[0])
        assertTrue(c.notAfterEpochSeconds - c.notBeforeEpochSeconds > 99L * 365 * 86400, "100-year validity")
        assertTrue(Certificate(TestCerts.expired).notAfterEpochSeconds < 1_000_000_000L)
    }

    @Test fun cnOnlyHasNoNames() {
        val c = Certificate(TestCerts.serverCnOnly)
        assertTrue(c.dnsNames.isEmpty() && c.ipAddresses.isEmpty())
    }

    @Test fun garbageIsConfigError() {
        assertFailsWith<TlsException.Config> { Certificate(byteArrayOf(1, 2, 3)).dnsNames }
    }
}

class TlsConfigTest {
    /** RFC 7301 section 3.1: a protocol name is 1..255 bytes, not characters; the whole list must fit ksl's 255-byte wire buffer. */
    @Test fun negative_alpnLengthCountedInBytes() {
        assertFailsWith<TlsException.Config> { tlsConfig(TlsRole.Client) { alpn = listOf("\u00e9".repeat(200)) } } // 400 bytes in UTF-8
        assertFailsWith<TlsException.Config> { tlsConfig(TlsRole.Client) { alpn = List(3) { "x".repeat(100) } } } // 303 bytes on the wire
        tlsConfig(TlsRole.Client) { alpn = listOf("\u00e9".repeat(127)) } // 254 bytes + 1 length byte
    }

    /** The list is copied before it is validated: a caller's list that changes between reads cannot slip an unchecked name in. */
    @Test fun negative_alpnValidatedCopyIsStored() {
        val shifty = ShiftyList(listOf("h3", "h2"), listOf("h3", ""))
        val config = tlsConfig(TlsRole.Client) { alpn = shifty }
        assertEquals(listOf("h3", "h2"), config.alpn)
        val mutable = mutableListOf("h3")
        val config2 = tlsConfig(TlsRole.Client) { alpn = mutable }
        mutable[0] = ""
        assertEquals(listOf("h3"), config2.alpn)
    }

    /** Shows [first] to the first iteration and [later] to every one after it. */
    private class ShiftyList(
        private val first: List<String>,
        private val later: List<String>,
    ) : AbstractList<String>() {
        private var iterations = 0
        private val current get() = if (iterations <= 1) first else later
        override val size: Int get() = current.size

        override fun get(index: Int): String = current[index]

        override fun iterator(): Iterator<String> {
            iterations++
            return current.toList().iterator()
        }
    }

    /** A selector override passes the same checks as build(): client certificates need an AnchoredCa trust, ALPN is checked in bytes. */
    @Test fun negative_overrideClientAuthNeedsAnchoredCa() {
        val id = TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())
        try {
            val base =
                tlsConfig(TlsRole.Server) {
                    alpn = listOf("http/1.1")
                    identity = id
                }
            assertFailsWith<TlsException.Config> {
                base.withOverride(ServerTlsOverride(id, clientAuth = ClientAuth.Required, trust = TrustConfig.Platform))
            }
            assertFailsWith<TlsException.Config> { base.withOverride(ServerTlsOverride(id, clientAuth = ClientAuth.Required)) }
            assertFailsWith<TlsException.Config> { base.withOverride(ServerTlsOverride(id, alpn = listOf("\u00e9".repeat(200)))) }
            base.withOverride(
                ServerTlsOverride(
                    id,
                    clientAuth = ClientAuth.Required,
                    trust = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa))),
                ),
            )
        } finally {
            id.close()
        }
    }

    @Test fun quicRequiresTls13Only() {
        val c =
            tlsConfig(TlsRole.Client) {
                versions = TlsVersions.Tls12And13
                alpn = listOf("h3")
            }
        assertFailsWith<TlsException.Config> { c.validateFor(quic = true) }
    }

    @Test fun ccm8RejectedInQuic() {
        val c =
            tlsConfig(TlsRole.Client) {
                cipherSuites = CipherSuites(listOf("TLS_AES_128_CCM_8_SHA256"))
                alpn =
                    listOf("h3")
            }
        ; assertFailsWith<TlsException.Config> { c.validateFor(quic = true) }
        c.validateFor(quic = false)
    }

    @Test fun negative_ccmRejectedInQuic() {
        // RFC 9001 section 5.3 allows TLS_AES_128_CCM_SHA256, but the QUIC packet protection here has no AES-CCM (ksl maps 0x1301-0x1303
        // only, and no CCM limits of section 6.6): a QUIC config that offered it passed and the handshake failed once the suite was
        // chosen. TCP keeps every TLS 1.3 suite OpenSSL accepts
        for (suites in listOf(listOf("TLS_AES_128_CCM_SHA256"), listOf(CipherSuites.AES_128_GCM, "TLS_AES_128_CCM_SHA256"))) {
            val c =
                tlsConfig(TlsRole.Client) {
                    cipherSuites = CipherSuites(suites)
                    alpn = listOf("h3")
                }
            assertFailsWith<TlsException.Config>("$suites") { c.validateFor(quic = true) }
            c.validateFor(quic = false)
        }
        for (suite in CipherSuites.Default.suites) {
            tlsConfig(TlsRole.Client) {
                cipherSuites = CipherSuites(listOf(suite))
                alpn = listOf("h3")
            }.validateFor(quic = true)
        }
    }

    @Test fun emptyAlpnInQuicIsConfigError() {
        assertFailsWith<TlsException.Config> { tlsConfig(TlsRole.Client) { }.validateFor(quic = true) }
    }

    @Test fun serverPauseModesRejected() {
        KslLoader.ensureLoaded()
        val id = TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.serverKey.copyOf())
        for (t in listOf(TrustConfig.Platform, TrustConfig.Custom { _, _, _ -> VerifyResult.Accepted(emptyList()) })) {
            assertFailsWith<TlsException.Config> {
                tlsConfig(TlsRole.Server) {
                    identity =
                        id
                    ; clientAuth = ClientAuth.Required
                    trust = t
                }
            }
        }
        tlsConfig(TlsRole.Server) {
            identity = id
            clientAuth = ClientAuth.Required
            trust =
                TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa)))
        }
        tlsConfig(TlsRole.Server) {
            identity = id
            clientAuth = ClientAuth.Required
            trust =
                TrustConfig.Pinned(setOf(id.chain[0].spkiSha256), base = TrustConfig.AnchoredCa(listOf(Certificate(TestCerts.testCa))))
        }
    }

    @Test fun serverNeedsIdentityOrSelector() {
        assertFailsWith<TlsException.Config> { tlsConfig(TlsRole.Server) { } }
    }

    @Test fun sessionTicketLimits() {
        assertFailsWith<TlsException.Config> { SessionTicketConfig(rotateEvery = kotlin.time.Duration.parse("8d")) }
        assertFailsWith<TlsException.Config> {
            SessionTicketConfig(rotateEvery = kotlin.time.Duration.parse("1d"), ticketLifetime = kotlin.time.Duration.parse("13h"))
        }
        assertFailsWith<TlsException.Config> { SessionTicketConfig(keys = listOf(ByteArray(10))) }
        val zero = kotlin.time.Duration.ZERO
        assertEquals(
            "rotateEvery must be positive",
            assertFailsWith<TlsException.Config> { SessionTicketConfig(rotateEvery = zero, ticketLifetime = zero) }.message,
        )
        assertEquals(
            "ticketLifetime must be at least 1 second",
            assertFailsWith<TlsException.Config> { SessionTicketConfig(ticketLifetime = kotlin.time.Duration.parse("500ms")) }.message,
        )
    }

    @Test fun negative_handshakeTimeoutMustBePositive() {
        for (bad in listOf(kotlin.time.Duration.ZERO, kotlin.time.Duration.parse("-1s"))) {
            val e = assertFailsWith<TlsException.Config>("handshakeTimeout = $bad") { tlsConfig(TlsRole.Client) { handshakeTimeout = bad } }
            assertEquals("handshakeTimeout must be positive", e.message)
        }
        val unbounded = tlsConfig(TlsRole.Client) { handshakeTimeout = kotlin.time.Duration.INFINITE }
        assertEquals(kotlin.time.Duration.INFINITE, unbounded.handshakeTimeout)
    }

    @Test fun clientServerNameIsValidated() {
        assertFailsWith<TlsException.Config> { tlsConfig(TlsRole.Client) { serverName = "bad host" } }
    }
}

class TlsIdentityTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun fromDerZeroesKeyAndKeepsChain() {
        val key = TestCerts.serverKey.copyOf()
        val id = TlsIdentity.fromDer(listOf(TestCerts.server), key)
        assertTrue(
            key.all {
                it ==
                    0.toByte()
            },
        )
        assertEquals(1, id.chain.size)
        id.close()
        assertTrue(id.isClosed)
        assertFailsWith<IllegalStateException> { id.withKey { } }
        id.close() // idempotent
    }

    @Test fun keyMismatchRejected() {
        assertFailsWith<TlsException.Config> { TlsIdentity.fromDer(listOf(TestCerts.server), TestCerts.clientKey.copyOf()) }
    }

    @Test fun emptyChainRejected() {
        assertFailsWith<TlsException.Config> { TlsIdentity.fromDer(emptyList(), TestCerts.serverKey.copyOf()) }
    }

    @Test fun fromPemRoundTrip() {
        val pem =
            TestCerts.toPem("CERTIFICATE", TestCerts.server) + TestCerts.toPem("CERTIFICATE", TestCerts.testCa)
        val key = TestCerts.toPem("PRIVATE KEY", TestCerts.serverKey).toCharArray()
        val id = TlsIdentity.fromPem(pem, key)
        assertEquals(2, id.chain.size)
        assertTrue(key.all { it == '\u0000' })
        assertFailsWith<TlsException.Config> {
            TlsIdentity.fromPem(pem, TestCerts.toPem("PRIVATE KEY", TestCerts.serverKey).toCharArray(), password = "x".toCharArray())
        }
    }
}

class AlertNameTest {
    /** RFC 9846 sections 6.2 and 11.1 add general_error (117); a received alert is reported by its RFC name. */
    /**
     * The whole AlertDescription registry (RFC 9846 section 6 and the IANA TLS Alerts registry; ech_required from
     * draft-ietf-tls-esni): every assigned code has its name, the reserved ones theirs, any other is alert_<code>.
     */
    @Test fun everyRegisteredAlertHasItsName() {
        val registry =
            mapOf(
                0 to "close_notify",
                10 to "unexpected_message",
                20 to "bad_record_mac",
                21 to "decryption_failed_RESERVED",
                22 to "record_overflow",
                30 to "decompression_failure_RESERVED",
                40 to "handshake_failure",
                41 to "no_certificate_RESERVED",
                42 to "bad_certificate",
                43 to "unsupported_certificate",
                44 to "certificate_revoked",
                45 to "certificate_expired",
                46 to "certificate_unknown",
                47 to "illegal_parameter",
                48 to "unknown_ca",
                49 to "access_denied",
                50 to "decode_error",
                51 to "decrypt_error",
                60 to "export_restriction_RESERVED",
                70 to "protocol_version",
                71 to "insufficient_security",
                80 to "internal_error",
                86 to "inappropriate_fallback",
                90 to "user_canceled",
                100 to "no_renegotiation_RESERVED",
                109 to "missing_extension",
                110 to "unsupported_extension",
                111 to "certificate_unobtainable_RESERVED",
                112 to "unrecognized_name",
                113 to "bad_certificate_status_response",
                114 to "bad_certificate_hash_value_RESERVED",
                115 to "unknown_psk_identity",
                116 to "certificate_required",
                117 to "general_error",
                120 to "no_application_protocol",
                121 to "ech_required",
            )
        for (code in 0..255) {
            assertEquals(registry[code] ?: "alert_$code", alertName(code), "alert $code")
            assertEquals(alertName(code), @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class) tlsAlertName(code))
        }
    }

    @Test fun alertNames() {
        assertEquals("general_error", alertName(117))
        assertEquals("internal_error", alertName(80))
        assertEquals("alert_255", alertName(255))
    }
}
