// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.runBlocking
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * A certificate of a chain to verify is one DER SEQUENCE (RFC 5280 section 4.1, X.690 section 10.1). One with bytes after it,
 * or with a longer outer length than DER's, is refused as [VerifyReason.BadEncoding] under every trust: no verifier (a
 * platform's, which may read only the prefix, or the application's) is asked about it. This is for chains handed to
 * `QuicTlsSession.verifyPeer` and the verifiers' own input; in a handshake OpenSSL already refuses a certificate with bytes
 * after it with `decode_error` (50) before any verifier runs.
 */
class TrailingBytesVerifyTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private val withByte = Certificate(TestCerts.server + 0.toByte())
    private val host = HostName.normalize("server.test")

    @Test fun negative_platformTrustRefusesBytesAfterACertificate(): Unit =
        runBlocking {
            var asked = 0
            val config = TcpFixtures.client { trust = TrustConfig.Platform }
            val v = Verification(config) { c, _, _, _ -> asked++.let { PlatformVerdict(VerifyResult.Accepted(c), c) } }
            for (chain in listOf(listOf(withByte), listOf(Certificate(TestCerts.server), withByte))) {
                assertEquals(VerifyReason.BadEncoding, assertIs<VerifyResult.Rejected>(v.verify(chain, host)).reason)
            }
            assertEquals(0, asked, "the platform verifier is not asked")
            assertIs<VerifyResult.Accepted>(v.verify(listOf(Certificate(TestCerts.server)), host))
        }

    @Test fun negative_applicationVerifierIsNotAskedAboutBytesAfterACertificate(): Unit =
        runBlocking {
            var asked = 0
            val config = TcpFixtures.client { trust = TrustConfig.Custom { c, _, _ -> asked++.let { VerifyResult.Accepted(c) } } }
            val r = Verification(config).verify(listOf(withByte), host)
            assertEquals(VerifyReason.BadEncoding, assertIs<VerifyResult.Rejected>(r).reason)
            assertEquals(0, asked)
        }

    /**
     * The outer header in DER's shortest form (X.690 section 10.1): the same certificate with its length in one more octet
     * (`30 83 00 hi lo`, or `30 81 len` for a short one) is refused on every platform as the JDK refuses it, not passed on.
     */
    @Test fun negative_aLongerThanMinimalOuterLengthIsRefused(): Unit =
        runBlocking {
            val der = TestCerts.server
            val n = der[1].toInt() and 0x7f
            assertTrue(der[1].toInt() and 0x80 != 0 && n in 1..3, "a certificate with a long-form length")
            val longer = Certificate(byteArrayOf(0x30, (0x80 or (n + 1)).toByte(), 0) + der.copyOfRange(2, der.size))
            val short = Certificate(byteArrayOf(0x30, 0x81.toByte(), 0x05, 0x02, 0x01, 0x00, 0x05, 0x00))
            var asked = 0
            val v =
                Verification(TcpFixtures.client { trust = TrustConfig.Platform }) { c, _, _, _ ->
                    asked++.let { PlatformVerdict(VerifyResult.Accepted(c), c) }
                }
            for (c in listOf(longer, short)) {
                assertEquals(VerifyReason.BadEncoding, assertIs<VerifyResult.Rejected>(v.verify(listOf(c), host)).reason)
            }
            assertEquals(0, asked, "the platform verifier is not asked")
        }
}
