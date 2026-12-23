// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.kuicksilver.native.KslLoader
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.security.KeyFactory
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.spec.PKCS8EncodedKeySpec
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * [fromPkcs12] and [fromKeyStore] leave the caller's password as it is: a server that renews its certificate from a file
 * reads the next bundle with the same array, and one key store holds several aliases.
 */
class TlsIdentityKeyStoreJvmTest {
    private val secret = "a password"

    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun keyStore(vararg aliases: Pair<String, Pair<ByteArray, ByteArray>>): KeyStore {
        val ks = KeyStore.getInstance("PKCS12").apply { load(null, null) }
        val cf = CertificateFactory.getInstance("X.509")
        for ((alias, identity) in aliases) {
            val (cert, key) = identity
            val private = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(key))
            ks.setKeyEntry(alias, private, secret.toCharArray(), arrayOf(cf.generateCertificate(cert.inputStream())))
        }
        return ks
    }

    private val server = TestCerts.server to TestCerts.serverKey
    private val other = TestCerts.serverOtherKey to TestCerts.serverOtherKeyKey

    private fun bundle(identity: Pair<ByteArray, ByteArray>): ByteArray =
        ByteArrayOutputStream().also { keyStore("server" to identity).store(it, secret.toCharArray()) }.toByteArray()

    private fun leafOf(identity: TlsIdentity.InMemory): Certificate = identity.use { it.chain.first() }

    @Test fun aRenewedBundleLoadsWithTheSamePassword() {
        val password = secret.toCharArray()
        assertEquals(Certificate(TestCerts.server).spkiSha256, leafOf(TlsIdentity.fromPkcs12(bundle(server), password)).spkiSha256)
        assertEquals(Certificate(TestCerts.serverOtherKey).spkiSha256, leafOf(TlsIdentity.fromPkcs12(bundle(other), password)).spkiSha256)
        assertEquals(secret, String(password))
    }

    @Test fun twoAliasesOfOneKeyStoreLoadWithTheSamePassword() {
        val ks = keyStore("a" to server, "b" to other)
        val password = secret.toCharArray()
        assertEquals(Certificate(TestCerts.server).spkiSha256, leafOf(TlsIdentity.fromKeyStore(ks, "a", password)).spkiSha256)
        assertEquals(Certificate(TestCerts.serverOtherKey).spkiSha256, leafOf(TlsIdentity.fromKeyStore(ks, "b", password)).spkiSha256)
        assertEquals(secret, String(password))
    }

    /** The same on every failure: the next attempt (the file replaced meanwhile) finds the password. */
    @Test fun negative_aFailedImportLeavesThePasswordToo() {
        val password = secret.toCharArray()
        assertFailsWith<IOException> { TlsIdentity.fromPkcs12(ByteArray(10), password) }
        val empty = ByteArrayOutputStream().also { keyStore().store(it, secret.toCharArray()) }.toByteArray()
        assertFailsWith<TlsException.Config> { TlsIdentity.fromPkcs12(empty, password) }
        assertFailsWith<TlsException.Config> { TlsIdentity.fromKeyStore(keyStore("a" to server), "none", password) }
        assertEquals(secret, String(password))
        leafOf(TlsIdentity.fromPkcs12(bundle(server), password))
    }
}
