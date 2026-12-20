// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import java.security.cert.CertificateEncodingException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * The JDK's (or Android's) reading of [c], exactly: `generateCertificate` reads one certificate off the stream and leaves what
 * follows, so a certificate with bytes after it (or in another encoding than its DER) would be verified as the prefix the JDK
 * read. Throws [CertificateEncodingException] (a `CertificateException`) then, as for one it cannot parse.
 */
internal fun CertificateFactory.x509Exactly(c: Certificate): X509Certificate {
    val x = generateCertificate(c.encoded.inputStream()) as X509Certificate
    if (!x.encoded.contentEquals(c.encoded)) throw CertificateEncodingException("not exactly one DER certificate")
    return x
}
