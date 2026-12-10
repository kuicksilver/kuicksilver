// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import java.security.cert.CertificateFactory
import java.security.cert.PKIXBuilderParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import javax.net.ssl.CertPathTrustManagerParameters
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * RFC 9849 section 10.7 on the JVM: the platform verifier asked to stay offline (a name an accepted ECH hid) checks the chain
 * under the same anchors with a PKIX manager of its own that makes no revocation request, even where the process turned
 * revocation checking on. The leaf's CRL and OCSP URLs point at a port nothing listens on: a manager that checks revocation
 * must try them and cannot decide; the offline one accepts without looking.
 */
class OfflineTrustJvmTest {
    private companion object {
        /** The caIssuers URI of [OfflineTrustCerts.LEAF]: nothing listens on port 1. */
        const val AIA_URI = "http://127.0.0.1:1/ca.cer"
    }

    private fun x509(pem: String): X509Certificate =
        CertificateFactory.getInstance("X.509").generateCertificate(
            Certificate
                .parsePem(pem)
                .single()
                .encoded
                .inputStream(),
        )
            as X509Certificate

    /** What the default manager is when the process sets `com.sun.net.ssl.checkRevocation`: PKIX with revocation on. */
    private fun revocationChecking(): X509TrustManager {
        val params = PKIXBuilderParameters(setOf(TrustAnchor(x509(OfflineTrustCerts.CA), null)), null)
        params.isRevocationEnabled = true
        val tmf = TrustManagerFactory.getInstance("PKIX")
        tmf.init(CertPathTrustManagerParameters(params))
        return tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
    }

    private val chain = Certificate.parsePem(OfflineTrustCerts.LEAF)

    @Test fun offlineMakesNoRevocationRequest() {
        val base = revocationChecking()
        val online = JvmTrust.evaluate(base, chain, TlsRole.Client, offline = false).result
        assertEquals(
            VerifyReason.UnknownRevocationStatus,
            assertIs<VerifyResult.Rejected>(online).reason,
            "the online manager tried the URLs",
        )
        // as the process's switch says of the default manager (JvmTrust.mayFetch): this one was built with revocation on
        val offline = JvmTrust.evaluate(base, chain, TlsRole.Client, offline = true, baseMayFetch = true).result
        assertIs<VerifyResult.Accepted>(offline, "the offline manager decided without them")
    }

    /**
     * The JDK's path builder fetches a missing intermediate from the AIA extension when the process set
     * `com.sun.security.enableAIAcaIssuers`, a process-wide switch: offline, the path is built from the presented
     * certificates alone and checked with a CertPathValidator, which fetches nothing. A child JVM with the switch on: the
     * online check (the control) opens the leaf's caIssuers URL, the offline one opens nothing.
     *
     * Newer JDK updates (17.0.19 and 25.0.2 here, not 21.0.5) also filter the caIssuers URIs through
     * `com.sun.security.allowedAIALocations`, deny-all by default, so the switch alone no longer fetches there; the child is
     * started with the leaf's URI allowed (older JDKs ignore the property), for the offline probe too: it must open nothing
     * even where the process allowed the fetch.
     */
    @Test fun offlineFetchesNoIntermediateWithAiaOn() {
        fun probe(offline: Boolean): List<String> {
            val javaBin = java.io.File(System.getProperty("java.home"), "bin/java").path
            val p =
                ProcessBuilder(
                    javaBin,
                    "-Dcom.sun.security.enableAIAcaIssuers=true",
                    "-Dcom.sun.security.allowedAIALocations=$AIA_URI",
                    "-cp",
                    System.getProperty("java.class.path"),
                    "io.kuicksilver.tls.OfflineAiaProbeKt",
                    offline.toString(),
                ).redirectErrorStream(true).start()
            val out = p.inputStream.bufferedReader().readLines()
            check(p.waitFor(60, java.util.concurrent.TimeUnit.SECONDS)) { "the probe did not end" }
            check(out.any { it.startsWith("done ") }) { "the probe failed: $out" }
            return out
        }
        val online = probe(offline = false)
        assertTrue(online.any { it == "fetched $AIA_URI" }, "control: online fetches the issuer: $online")
        val offline = probe(offline = true)
        assertTrue(offline.none { it.startsWith("fetched") }, "offline fetches nothing: $offline")
        assertTrue(offline.any { it == "done Rejected" }, "an issuer not among the anchors is still refused: $offline")
    }

    /** A PKIX manager under the test CA that checks no revocation and fetches nothing: the default one of a plain process. */
    private fun plain(): X509TrustManager {
        val params = PKIXBuilderParameters(setOf(TrustAnchor(x509(OfflineTrustCerts.CA), null)), null)
        params.isRevocationEnabled = false
        val tmf = TrustManagerFactory.getInstance("PKIX")
        tmf.init(CertPathTrustManagerParameters(params))
        return tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
    }

    /**
     * Staying offline is no weaker trust decision: the manager still decides, on the path built here, wherever asking it
     * makes no network request. What it checks beyond the path's validity (the JDK's end-entity checks, among them
     * `jdk.security.caDistrustPolicies`; a provider's manager: its own policy) used to be skipped for a hidden name.
     */
    @Test fun negative_offlineStillAsksTheManagerForItsOwnChecks() {
        val pkix = plain()
        val asked = ArrayList<List<X509Certificate>>()
        val policy =
            object : X509TrustManager {
                override fun checkClientTrusted(
                    chain: Array<X509Certificate>,
                    authType: String,
                ) = throw java.security.cert.CertificateException("not asked for a server")

                override fun checkServerTrusted(
                    chain: Array<X509Certificate>,
                    authType: String,
                ) {
                    asked += chain.toList()
                    throw java.security.cert.CertificateException("refused by the manager's own policy")
                }

                override fun getAcceptedIssuers(): Array<X509Certificate> = pkix.acceptedIssuers
            }
        val r = JvmTrust.evaluate(policy, chain, TlsRole.Client, offline = true).result
        assertIs<VerifyResult.Rejected>(r, "the manager's refusal stands")
        assertEquals(1, asked.size, "asked once")
        assertEquals(x509(OfflineTrustCerts.LEAF), asked[0][0], "about the path built from the presented chain")
    }

    /** The process's switches decide whether the JDK's manager is asked; another provider's manager always is. */
    @Test fun theJdkManagerMayFetchOnlyWhenTheProcessSaysSo() {
        val jdk = plain()
        val keys = listOf("com.sun.net.ssl.checkRevocation", "com.sun.security.enableAIAcaIssuers")
        val before = keys.map { System.getProperty(it) }
        try {
            keys.forEach { System.clearProperty(it) }
            assertEquals(false, JvmTrust.mayFetch(jdk))
            for (k in keys) {
                System.setProperty(k, "true")
                assertEquals(true, JvmTrust.mayFetch(jdk), k)
                val foreign =
                    object : X509TrustManager by jdk {
                    }
                assertEquals(false, JvmTrust.mayFetch(foreign), "a manager that is not the JDK's decides itself")
                System.clearProperty(k)
            }
        } finally {
            keys.zip(before).forEach { (k, v) -> if (v == null) System.clearProperty(k) else System.setProperty(k, v) }
        }
    }

    @Test fun offlineAcceptsWhatTheManagerAccepts() {
        val v = JvmTrust.evaluate(plain(), chain, TlsRole.Client, offline = true)
        assertIs<VerifyResult.Accepted>(v.result)
        assertEquals(
            x509(OfflineTrustCerts.CA).encoded.toList(),
            v.builtPath!!
                .last()
                .encoded
                .toList(),
            "the path ends at the anchor",
        )
    }

    @Test fun offlineKeepsTheAnchors() {
        val other =
            TrustManagerFactory.getInstance("PKIX").let { tmf ->
                tmf.init(null as java.security.KeyStore?)
                tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
            }
        // the system anchors do not include the test CA: offline does not widen trust
        assertIs<VerifyResult.Rejected>(JvmTrust.evaluate(other, chain, TlsRole.Client, offline = true).result)
    }
}
