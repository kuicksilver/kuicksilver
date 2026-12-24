// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import kotlinx.coroutines.runBlocking
import java.io.IOException
import java.net.HttpURLConnection
import java.net.Proxy
import java.net.ProxySelector
import java.net.SocketAddress
import java.net.URI
import java.net.URL
import java.util.Collections
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

/**
 * RFC 9849 section 10.7 on a device: the Android platform verifier, asked to stay offline (a name an accepted ECH hid),
 * opens no URL while it decides. The leaf carries an OCSP URL, a CRL distribution point and an AIA caIssuers URL
 * (http://127.0.0.1:1/...). Its CA is trusted by this test APK's network security configuration (res/xml), so the path is
 * complete and the verifier goes on to everything it checks of a trusted chain, where a revocation check has its place; the
 * chain is accepted. Every http URL a process opens goes through the default ProxySelector, which this test records; the
 * last step opens one itself and finds it recorded.
 */
class AndroidOfflineTrustTest {
    @Test fun offlineVerificationOpensNoUrl(): Unit =
        runBlocking {
            val opened = Collections.synchronizedList(ArrayList<URI>())
            val previous = ProxySelector.getDefault()
            ProxySelector.setDefault(
                object : ProxySelector() {
                    override fun select(uri: URI): List<Proxy> {
                        opened += uri
                        return listOf(Proxy.NO_PROXY)
                    }

                    override fun connectFailed(
                        uri: URI,
                        sa: SocketAddress,
                        ioe: IOException,
                    ) {}
                },
            )
            try {
                for (offline in listOf(true, false)) {
                    val verdict =
                        PlatformVerifier.evaluate(
                            Certificate.parsePem(LEAF),
                            HostName.normalize("server.test"),
                            TlsRole.Client,
                            offline,
                        )
                    assertIs<VerifyResult.Accepted>(verdict.result, "offline=$offline")
                }
                assertEquals(emptyList(), opened.toList(), "the platform verifier opened URLs")
                // the control: a URL like the certificate's, opened, is recorded (nothing listens there). Android 15 hands
                // the selector the origin without the path, so only the origin is compared.
                runCatching { (URL(CONTROL).openConnection() as HttpURLConnection).connect() }
                assertEquals(setOf(URI(CONTROL).resolve("/")), opened.map { it.resolve("/") }.toSet(), "an opened URL is recorded")
            } finally {
                ProxySelector.setDefault(previous)
            }
        }

    private companion object {
        // OfflineTrustCerts.LEAF (tools/certs/gen-offline-trust-certs.sh): server.test, OCSP, CRL and caIssuers at 127.0.0.1:1
        const val LEAF: String = OfflineTrustLeaf.PEM

        const val CONTROL = "http://127.0.0.1:1/control"
    }
}
