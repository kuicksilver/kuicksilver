// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.runBlocking
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

/**
 * A presented certificate is one DER SEQUENCE (RFC 5280 section 4.1). One with bytes after it is the peer's bad certificate
 * (`bad_certificate`) under every trust, as the native layer refuses it: no verifier (a platform's, which may read only the
 * prefix, or the application's) is asked about it.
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
}
