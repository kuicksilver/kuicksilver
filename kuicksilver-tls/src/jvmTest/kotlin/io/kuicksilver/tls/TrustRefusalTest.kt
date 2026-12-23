// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import java.security.cert.CertPathValidator
import java.security.cert.CertPathValidatorException
import java.security.cert.CertPathValidatorException.BasicReason
import java.security.cert.CertificateException
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateFactory
import java.security.cert.CertificateNotYetValidException
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs

/**
 * [trustRefusalReason], shared by the JVM and Android verifiers: the reason of a trust manager's refusal, and with it the
 * alert (RFC 9846 section 6.2, "certificate_expired: A certificate has expired or is not currently valid"). The Android
 * shapes are those of Conscrypt's `TrustManagerImpl` (Android 15 and 16 sources), which wraps the path validator's exception
 * as `CertificateException("Chain validation failed", e)` and a refused intermediate's as "Unacceptable certificate: <subject>".
 */
class TrustRefusalTest {
    private val cf = CertificateFactory.getInstance("X.509")

    private fun x509(der: ByteArray) = cf.generateCertificate(der.inputStream()) as X509Certificate

    /** What the PKIX validator throws about [leaf] under the test CA, as Conscrypt's trust manager passes it on. */
    private fun chainValidationFailed(leaf: ByteArray): CertificateException {
        val params = PKIXParameters(setOf(TrustAnchor(x509(TestCerts.testCa), null))).apply { isRevocationEnabled = false }
        val e =
            assertFailsWith<CertPathValidatorException> {
                CertPathValidator.getInstance("PKIX").validate(cf.generateCertPath(listOf(x509(leaf))), params)
            }
        return CertificateException("Chain validation failed", e)
    }

    private fun wrapped(reason: CertPathValidatorException.Reason) =
        CertificateException("Chain validation failed", CertPathValidatorException("no", null, null, -1, reason))

    @Test fun negative_anExpiredLeafIsExpiredWithItsAlert() {
        val r = trustRefusalReason(chainValidationFailed(TestCerts.expired))
        assertEquals(VerifyReason.Expired, r)
        assertEquals(45, r.alertCode)
    }

    @Test fun negative_aLeafNotValidYetIsNotYetValidWithItsAlert() {
        val r = trustRefusalReason(chainValidationFailed(TestCerts.notYetValid))
        assertEquals(VerifyReason.NotYetValid, r)
        assertEquals(45, r.alertCode)
    }

    @Test fun negative_anExpiredIntermediateIsExpired() {
        val outer = "Unacceptable certificate: CN=x"
        assertEquals(VerifyReason.Expired, trustRefusalReason(CertificateException(outer, CertificateExpiredException("NotAfter: x"))))
        assertEquals(
            VerifyReason.NotYetValid,
            trustRefusalReason(CertificateException(outer, CertificateNotYetValidException("NotBefore: x"))),
        )
    }

    @Test fun theDateExceptionsThemselves() {
        assertEquals(VerifyReason.Expired, trustRefusalReason(CertificateExpiredException()))
        assertEquals(VerifyReason.NotYetValid, trustRefusalReason(CertificateNotYetValidException()))
    }

    @Test fun theValidatorsOtherReasons() {
        assertEquals(VerifyReason.Revoked, trustRefusalReason(wrapped(BasicReason.REVOKED)))
        assertEquals(VerifyReason.UnknownRevocationStatus, trustRefusalReason(wrapped(BasicReason.UNDETERMINED_REVOCATION_STATUS)))
        assertEquals(VerifyReason.BadSignature, trustRefusalReason(wrapped(BasicReason.INVALID_SIGNATURE)))
        assertEquals(VerifyReason.UnknownIssuer, trustRefusalReason(wrapped(BasicReason.UNSPECIFIED)))
        // "Trust anchor for certification path not found.": Conscrypt wraps it without a message of its own
        val noAnchor = CertPathValidatorException("Trust anchor for certification path not found.", null, null, -1)
        assertEquals(VerifyReason.UnknownIssuer, trustRefusalReason(CertificateException(noAnchor)))
    }

    /** The first validator's verdict decides: a date below it may be another certificate's (an OCSP responder's). */
    @Test fun aDateBelowTheValidatorsVerdictIsNotThePeers() {
        val responder = CertPathValidatorException("the responder's certificate", CertificateExpiredException())
        assertEquals(VerifyReason.UnknownIssuer, trustRefusalReason(CertificateException("Chain validation failed", responder)))
    }

    /** What has no type of its own is known by its message. */
    @Test fun thePlatformsPolicyRefusals() {
        assertIs<VerifyReason.PinMismatch>(trustRefusalReason(CertificateException("Pin verification failed")))
        assertEquals(VerifyReason.Revoked, trustRefusalReason(CertificateException("Certificate blocklisted by public key: [...]")))
        assertEquals(VerifyReason.Revoked, trustRefusalReason(CertificateException("Certificate blacklisted by public key: [...]")))
        assertEquals(
            VerifyReason.CertificateTransparency,
            trustRefusalReason(CertificateException("Certificate chain does not conform to required transparency policy.")),
        )
        assertEquals(VerifyReason.UnknownIssuer, trustRefusalReason(CertificateException()))
    }

    /** The certificate's own text in a message never chooses the reason. */
    @Test fun negative_theSubjectInAMessageChoosesNoReason() {
        for (cn in listOf("expired", "blocklisted", "transparency", "Pin verification failed")) {
            val e = CertificateException("Unacceptable certificate: CN=$cn", CertificateException("RSA modulus is < 1024 bits"))
            assertEquals(VerifyReason.UnknownIssuer, trustRefusalReason(e), cn)
        }
    }

    @Test fun aCycleOfCausesEnds() {
        val a = CertificateException("a")
        val b = CertificateException("b", a)
        a.initCause(b)
        assertEquals(VerifyReason.UnknownIssuer, trustRefusalReason(a))
    }
}
