// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.kuicksilver.native.KslLoader
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

/**
 * The JDK's `CertificateFactory` reads one certificate off a stream and leaves what follows: the JVM (and Android) platform
 * verifier refuses a certificate with bytes after it as the peer's bad encoding itself, not the prefix it would have read.
 */
class JvmTrustTrailingBytesTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun negative_jdkVerifierRefusesBytesAfterACertificate() {
        val tm = JvmTrust.defaultTrustManager()
        for (extra in listOf(byteArrayOf(0), TestCerts.testCa)) {
            val chain = listOf(Certificate(TestCerts.server + extra))
            assertEquals(
                VerifyReason.BadEncoding,
                assertIs<VerifyResult.Rejected>(JvmTrust.evaluateWith(tm, chain, TlsRole.Client).result).reason,
            )
            val offline = JvmTrust.offline(tm, chain, TlsRole.Client, baseMayFetch = false)
            if (offline != null) assertEquals(VerifyReason.BadEncoding, assertIs<VerifyResult.Rejected>(offline.result).reason)
        }
    }
}
