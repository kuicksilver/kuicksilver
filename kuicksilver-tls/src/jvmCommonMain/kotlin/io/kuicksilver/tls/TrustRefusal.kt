// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import java.security.cert.CertPathValidatorException
import java.security.cert.CertPathValidatorException.BasicReason
import java.security.cert.CertificateException
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException

/**
 * Why a trust manager (the JDK's, Android's, an application's) refused a chain, for the application and for the alert (RFC
 * 9846 section 6.2). Trust managers wrap: the JDK's `ValidatorException` and Android's "Chain validation failed" have the
 * path validator's exception as their cause, Android's "Unacceptable certificate: ..." an intermediate's date exception. So
 * the causes are walked from the outside to the first that says why by its type: a date exception, or the path validator's,
 * whose reason decides alone, since a date below it may be another certificate's (an OCSP responder's). The refusals of
 * Android's own policies (the Network Security Config's pins, the key blocklist, Certificate Transparency) have only a
 * message.
 */
internal fun trustRefusalReason(e: CertificateException): VerifyReason {
    for (cause in generateSequence<Throwable>(e) { it.cause }.take(MAX_CAUSES)) {
        when (cause) {
            is CertificateExpiredException -> return VerifyReason.Expired
            is CertificateNotYetValidException -> return VerifyReason.NotYetValid
            is CertPathValidatorException -> return pathReason(cause.reason) ?: break
        }
    }
    // before the colon: what follows is the certificate's own text, a subject the peer chose
    val message = e.message.orEmpty().substringBefore(':')
    return when {
        message.contains("Pin verification failed") -> VerifyReason.PinMismatch(emptyList())

        message.contains("blocklisted", ignoreCase = true) || message.contains("blacklisted", ignoreCase = true) -> VerifyReason.Revoked

        // the platform CT policy (Android 16+, NSC <certificateTransparency>)
        message.contains("transparency", ignoreCase = true) -> VerifyReason.CertificateTransparency

        else -> VerifyReason.UnknownIssuer
    }
}

private fun pathReason(reason: CertPathValidatorException.Reason?): VerifyReason? =
    when (reason) {
        BasicReason.EXPIRED -> VerifyReason.Expired
        BasicReason.NOT_YET_VALID -> VerifyReason.NotYetValid
        BasicReason.REVOKED -> VerifyReason.Revoked
        BasicReason.UNDETERMINED_REVOCATION_STATUS -> VerifyReason.UnknownRevocationStatus
        BasicReason.INVALID_SIGNATURE -> VerifyReason.BadSignature
        else -> null
    }

/** Causes looked at: far more than any trust manager nests, and an end for a chain of causes that loops. */
private const val MAX_CAUSES = 16
