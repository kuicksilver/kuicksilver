// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.cert.CertPathBuilder
import java.security.cert.CertPathValidator
import java.security.cert.CertPathValidatorException
import java.security.cert.CertStore
import java.security.cert.CertificateEncodingException
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.CollectionCertStoreParameters
import java.security.cert.PKIXBuilderParameters
import java.security.cert.PKIXCertPathBuilderResult
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509CertSelector
import java.security.cert.X509Certificate
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

internal actual val platformTrustViaOpenSsl: Boolean = false

/**
 * JVM: the default `X509TrustManager` (honours `javax.net.ssl.trustStore`); it never checks the host name, `ksl` does.
 * `offline` (a name an accepted Encrypted Client Hello hid, RFC 9849 section 10.7): the same anchors, checked by this
 * connection's own path validation over the presented certificates, which makes no network request ([JvmTrust.offline]).
 */
internal actual object PlatformVerifier {
    actual suspend fun evaluate(
        chain: List<Certificate>,
        host: HostName,
        role: TlsRole,
        offline: Boolean,
    ): PlatformVerdict = JvmTrust.evaluate(JvmTrust.defaultTrustManager(), chain, role, offline)
}

internal object JvmTrust {
    /**
     * [evaluateWith] under [base], or [offline] under its anchors when [offline] is set. [baseMayFetch]: asking [base]
     * could make a network request ([mayFetch]; tests say it for a manager they built).
     */
    fun evaluate(
        base: X509TrustManager,
        chain: List<Certificate>,
        role: TlsRole,
        offline: Boolean,
        baseMayFetch: Boolean = mayFetch(base),
    ): PlatformVerdict = (if (offline) offline(base, chain, role, baseMayFetch) else null) ?: evaluateWith(base, chain, role)

    /**
     * Whether asking [base] about a complete path could make a network request. The JDK's own manager does when the
     * process turned revocation checking on (`com.sun.net.ssl.checkRevocation`, with it `ocsp.enable`) or lets the path
     * builder fetch issuers (`com.sun.security.enableAIAcaIssuers`). A manager that is not the JDK's (a security
     * provider replaced the default one) is taken not to: what it adds is the application's trust policy, which a hidden
     * name must not switch off, and what it fetches is that provider's to configure.
     */
    fun mayFetch(base: X509TrustManager): Boolean =
        base.javaClass.name.startsWith("sun.security.ssl.") &&
            (
                System.getProperty("com.sun.net.ssl.checkRevocation").toBoolean() ||
                    System.getProperty("com.sun.security.enableAIAcaIssuers").toBoolean() ||
                    java.security.Security
                        .getProperty("ocsp.enable")
                        .toBoolean()
            )

    /**
     * The verdict of [base]'s anchors (its accepted issuers: the default manager's trust store) on [chain], reached without
     * a network request (RFC 9849 section 10.7: "clients SHOULD take steps to minimize or protect such requests during
     * certificate validation"): the path is built here from the presented certificates alone ([PathSearch]), each issuer
     * found by name and signature, up to one of the anchors, and checked with the JDK's PKIX `CertPathValidator` (validity,
     * signatures, basic constraints, name constraints, the `jdk.certpath.disabledAlgorithms` constraints), with revocation
     * checking off; the leaf's extended key usage must allow the role. Neither the JDK's trust manager nor its
     * `CertPathBuilder` is used: the builder fetches a missing intermediate from the AIA extension when the process set
     * `com.sun.security.enableAIAcaIssuers`, a process-wide switch, and the manager checks revocation (and fetches) when it
     * set `com.sun.net.ssl.checkRevocation`. A chain that needs an intermediate the peer did not send is refused here
     * (`UnknownIssuer`). Null (the caller asks [base]) when the default algorithm is not PKIX (`SunX509` checks no
     * revocation and fetches nothing anyway).
     *
     * Staying offline must not make the trust decision weaker (section 10.7 asks to "minimize or protect such requests",
     * not for less checking): the manager checks more than the path's validity (the JDK's end-entity checks: the leaf's
     * key usage, the TLS variant of the algorithm constraints, `jdk.security.caDistrustPolicies`; a provider's manager:
     * its own policy). So unless asking it could make a request ([baseMayFetch]), [base] also decides, on exactly the
     * path built here, and its refusal stands. Where it could (the process turned revocation checking or AIA fetching
     * on), those extra checks are not made for a hidden name: docs/spec/rfc/9849.md, section 10.7.
     */
    fun offline(
        base: X509TrustManager,
        chain: List<Certificate>,
        role: TlsRole,
        baseMayFetch: Boolean = mayFetch(base),
        work: Work = Work(),
    ): PlatformVerdict? {
        if (TrustManagerFactory.getDefaultAlgorithm() != "PKIX") return null
        val rejected = { r: VerifyReason -> PlatformVerdict(VerifyResult.Rejected(r), null) }
        val anchors = anchorsOf(base)
        val cf = CertificateFactory.getInstance("X.509")
        val x509 =
            try {
                chain.map { cf.x509Exactly(it) }
            } catch (_: CertificateEncodingException) {
                return rejected(VerifyReason.BadEncoding) // bytes after a certificate: the peer's bad certificate, as evaluateWith says
            } catch (_: CertificateException) {
                return rejected(VerifyReason.UnknownIssuer)
            }
        if (x509.isEmpty()) return rejected(VerifyReason.UnknownIssuer)
        val authType = if (x509[0].publicKey.algorithm == "EC") "ECDHE_ECDSA" else "ECDHE_RSA"

        // null: the path passes
        fun refusal(
            path: List<X509Certificate>,
            anchor: TrustAnchor,
        ): VerifyReason? {
            try {
                val params = PKIXParameters(setOf(anchor))
                params.isRevocationEnabled = false
                CertPathValidator.getInstance("PKIX").validate(cf.generateCertPath(path), params)
            } catch (e: CertPathValidatorException) {
                return trustRefusalReason(CertificateException(e))
            } catch (_: GeneralSecurityException) {
                return VerifyReason.UnknownIssuer
            }
            if (!ekuAllows(x509[0], role)) return VerifyReason.UnknownIssuer
            if (baseMayFetch) return null
            return try {
                val asked = path.toTypedArray()
                if (role == TlsRole.Client) base.checkServerTrusted(asked, authType) else base.checkClientTrusted(asked, authType)
                null
            } catch (e: CertificateException) {
                trustRefusalReason(e)
            }
        }
        val search = PathSearch(x509, anchors, work, ::refusal)
        val found = search.find() ?: return rejected(search.firstRefusal ?: VerifyReason.UnknownIssuer)
        val built = found.map { Certificate(it.encoded) }
        return PlatformVerdict(VerifyResult.Accepted(built), built)
    }

    /**
     * What one [offline] verification may cost, whatever certificates the peer sent: one for each issuer whose signature is
     * tried, and a path's length for each complete path that is checked. The peer chooses how many certificates name each
     * other, and without a bound the paths through them grow with their factorial. Go's `crypto/x509` stops at 100
     * signatures too.
     */
    internal class Work(
        var left: Int = MAX_OFFLINE_WORK,
    ) {
        fun take(n: Int): Boolean {
            if (left < n) return false
            left -= n
            return true
        }
    }

    /**
     * The first path from the leaf (the first of [presented]) through the others to one of [anchors] that [refusal] does not
     * refuse. RFC 9846 section 4.5.1: "all implementations SHOULD be prepared to handle potentially extraneous certificates
     * and arbitrary orderings": a server may send an old and a new certificate of one intermediate key, or cross-certificates,
     * so an issuer that leads nowhere, or to a path that does not pass, gives way to the next (depth first, anchors before
     * presented certificates, those in the order sent), as the JDK's own path builder does.
     */
    private class PathSearch(
        presented: List<X509Certificate>,
        private val anchors: Set<TrustAnchor>,
        private val work: Work,
        private val refusal: (List<X509Certificate>, TrustAnchor) -> VerifyReason?,
    ) {
        /** Why the first complete path did not pass; null when there was none. */
        var firstRefusal: VerifyReason? = null
            private set

        private val path = arrayListOf(presented[0])
        private val issuers = presented.drop(1).distinct()

        /** The path, leaf first and its anchor last, or null. */
        fun find(): List<X509Certificate>? {
            val current = path.last()
            for (anchor in anchors) {
                if (!issued(anchor.trustedCert, current)) continue
                if (!work.take(path.size)) return null
                val refused = refusal(path.toList(), anchor) ?: return path + anchor.trustedCert
                if (firstRefusal == null) firstRefusal = refused
            }
            if (path.size >= MAX_OFFLINE_PATH) return null
            for (issuer in issuers) {
                if (issuer in path || !issued(issuer, current)) continue
                path += issuer
                find()?.let { return it }
                path.removeAt(path.lastIndex)
            }
            return null
        }

        private fun issued(
            issuer: X509Certificate,
            cert: X509Certificate,
        ): Boolean = issuer.subjectX500Principal == cert.issuerX500Principal && work.take(1) && signedBy(cert, issuer)
    }

    private const val MAX_OFFLINE_PATH = 10

    private const val MAX_OFFLINE_WORK = 100

    private fun signedBy(
        cert: X509Certificate,
        issuer: X509Certificate,
    ): Boolean =
        try {
            cert.verify(issuer.publicKey)
            true
        } catch (_: GeneralSecurityException) {
            false
        }

    /** The leaf's extended key usage allows [role]'s peer: none listed, `anyExtendedKeyUsage`, or serverAuth / clientAuth. */
    private fun ekuAllows(
        leaf: X509Certificate,
        role: TlsRole,
    ): Boolean {
        val eku =
            try {
                leaf.extendedKeyUsage
            } catch (_: java.security.cert.CertificateParsingException) {
                return false
            } ?: return true
        return "2.5.29.37.0" in eku || (if (role == TlsRole.Client) "1.3.6.1.5.5.7.3.1" else "1.3.6.1.5.5.7.3.2") in eku
    }

    fun defaultTrustManager(): X509TrustManager {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(null as KeyStore?)
        return tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
    }

    fun verifyWith(
        tm: X509TrustManager,
        chain: List<Certificate>,
        role: TlsRole,
    ): VerifyResult = evaluateWith(tm, chain, role).result

    /** [verifyWith], with the path the decision rests on ([validatedPath]) on a yes. */
    fun evaluateWith(
        tm: X509TrustManager,
        chain: List<Certificate>,
        role: TlsRole,
    ): PlatformVerdict {
        val cf = CertificateFactory.getInstance("X.509")
        // a certificate OpenSSL parsed and the JDK does not is the peer's bad certificate, not a failure of ours
        val x509 =
            try {
                chain.map { cf.x509Exactly(it) }.toTypedArray()
            } catch (_: CertificateException) {
                return PlatformVerdict(VerifyResult.Rejected(VerifyReason.BadEncoding), null)
            }
        if (x509.isEmpty()) return PlatformVerdict(VerifyResult.Rejected(VerifyReason.NoCertificate), null)
        val authType = if (x509[0].publicKey.algorithm == "EC") "ECDHE_ECDSA" else "ECDHE_RSA"
        return try {
            if (role == TlsRole.Client) tm.checkServerTrusted(x509, authType) else tm.checkClientTrusted(x509, authType)
            val built = validatedPath(tm, x509)
            PlatformVerdict(VerifyResult.Accepted(built ?: listOf(Certificate(x509[0].encoded))), built)
        } catch (e: CertificateException) {
            PlatformVerdict(VerifyResult.Rejected(trustRefusalReason(e)), null)
        }
    }

    /**
     * The chain the trust decision rests on, leaf first and its trust anchor last. `X509TrustManager` does not hand out the
     * path it validated (`sun.security.validator.Validator` returns it, but only inside the JDK), so it is built again with the
     * JDK's PKIX `CertPathBuilder` (the builder the JDK's own `PKIXValidator` uses when the presented chain is not a straight
     * path), from the leaf through the presented certificates to one of the manager's accepted issuers, the same anchors, with
     * the JDK's algorithm constraints. Unrelated certificates a peer appends never appear in it (pins must not match them, the
     * security level does not hold on them). Null when the path cannot be rebuilt (e.g. a custom manager without issuers):
     * pins then see the leaf alone, and the security level holds on the presented chain ([platformLevel]).
     */
    private fun validatedPath(
        tm: X509TrustManager,
        presented: Array<X509Certificate>,
    ): List<Certificate>? {
        val anchors = anchorsOf(tm)
        if (anchors.isEmpty()) return null
        return try {
            val params = PKIXBuilderParameters(anchors, X509CertSelector().apply { certificate = presented[0] })
            params.isRevocationEnabled = false
            params.addCertStore(CertStore.getInstance("Collection", CollectionCertStoreParameters(presented.toList())))
            val result = CertPathBuilder.getInstance("PKIX").build(params) as PKIXCertPathBuilderResult
            result.certPath.certificates.map { Certificate((it as X509Certificate).encoded) } +
                Certificate(result.trustAnchor.trustedCert.encoded)
        } catch (_: GeneralSecurityException) {
            // CertPathBuilderException, and InvalidAlgorithmParameterException or the like from the parameters
            null
        }
    }

    /** The trust anchors of [tm], kept for the last manager asked (the default one is made per handshake, its issuers are not). */
    private fun anchorsOf(tm: X509TrustManager): Set<TrustAnchor> {
        val issuers = tm.acceptedIssuers.toList()
        lastAnchors?.let { (key, anchors) -> if (key == issuers) return anchors }
        return issuers.map { TrustAnchor(it, null) }.toSet().also { lastAnchors = issuers to it }
    }

    @Volatile private var lastAnchors: Pair<List<X509Certificate>, Set<TrustAnchor>>? = null
}

/** Migration from `https { trustManager = ... }`: the given manager decides trust; the name is still checked by the shared matcher. */
public fun TrustConfig.Companion.fromTrustManager(trustManager: X509TrustManager): TrustConfig =
    @OptIn(io.kuicksilver.annotations.DelicateKuicksilverApi::class)
    TrustConfig.Custom {
        chain,
        _,
        role,
        ->
        // a manager blocks its thread, perhaps on the network (revocation): as the platform's verifier
        detached { JvmTrust.verifyWith(trustManager, chain, role) }
    }
