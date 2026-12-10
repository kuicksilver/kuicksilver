// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.runBlocking
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertIs

/** SecTrust through the pipeline: our test CA is not in the system keychain, so the platform must reject it as an unknown issuer. */
class AppleTrustTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun platformRejectsUnknownCa() {
        val r =
            runBlocking {
                PlatformVerifier.verify(
                    listOf(Certificate(TestCerts.server), Certificate(TestCerts.testCa)),
                    HostName.normalize("server.test"),
                    TlsRole.Client,
                )
            }
        val rej = assertIs<VerifyResult.Rejected>(r)
        kotlin.test.assertTrue(rej.reason is VerifyReason.UnknownIssuer, "reason: ${rej.reason}")
    }

    /**
     * A chain with a certificate Security.framework does not parse is refused as badly encoded, and what was made for
     * the certificates that did parse is released: nothing of a refused chain stays behind.
     */
    @Test fun negative_aChainWithAnUnparsedCertificateReleasesTheOthers() {
        val released = ArrayList<Int>()
        PlatformVerifier.releasedForTest = { released += it }
        try {
            val unparsed = Certificate(byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x00))
            repeat(3) {
                val r =
                    runBlocking {
                        PlatformVerifier.verify(
                            listOf(Certificate(TestCerts.server), unparsed, Certificate(TestCerts.testCa)),
                            HostName.normalize("server.test"),
                            TlsRole.Client,
                        )
                    }
                assertIs<VerifyReason.BadEncoding>(assertIs<VerifyResult.Rejected>(r).reason)
            }
            kotlin.test.assertEquals(listOf(2, 2, 2), released, "the two certificates that parsed, each time")
        } finally {
            PlatformVerifier.releasedForTest = null
        }
    }

    /** The control: an evaluation that ran releases everything it made, once. */
    @Test fun anEvaluationReleasesWhatItMadeOnce() {
        val released = ArrayList<Int>()
        PlatformVerifier.releasedForTest = { released += it }
        try {
            runBlocking {
                PlatformVerifier.verify(listOf(Certificate(TestCerts.server)), HostName.normalize("server.test"), TlsRole.Client)
            }
            // the certificate, the array, the host name, the policy and the trust
            kotlin.test.assertEquals(listOf(5), released)
        } finally {
            PlatformVerifier.releasedForTest = null
        }
    }

    @Test fun platformPauseThroughTheQuicSessionFailsWithAlert48() {
        val p = Pump(KslQuicCrypto.newSession(Fixtures.client(TrustConfig.Platform)), KslQuicCrypto.newSession(Fixtures.server()))
        p.c.setTransportParameters(Fixtures.tp)
        p.s.setTransportParameters(Fixtures.tp)
        try {
            val (rc, _) =
                p.run { want ->
                    runBlocking { p.c.verifyPeer(want.chain) }
                }
            val f = assertIs<DriveResult.Failed>(rc)
            kotlin.test.assertEquals(48, f.alert)
        } finally {
            p.close()
        }
    }
}
