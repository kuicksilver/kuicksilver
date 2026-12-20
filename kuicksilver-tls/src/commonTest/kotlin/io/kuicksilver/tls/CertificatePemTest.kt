// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.kuicksilver.native.KslLoader
import kotlin.io.encoding.Base64
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class CertificatePemTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun pem(
        type: String,
        der: ByteArray,
        eol: String = "\n",
    ): String = "-----BEGIN $type-----$eol" + Base64.encode(der).chunked(64).joinToString(eol) + "$eol-----END $type-----$eol"

    @Test fun parsePemReturnsBlocksInOrder() {
        val parsed = Certificate.parsePem(pem("CERTIFICATE", TestCerts.server) + pem("CERTIFICATE", TestCerts.testCa))
        assertEquals(2, parsed.size)
        assertContentEquals(TestCerts.server, parsed[0].der)
        assertContentEquals(TestCerts.testCa, parsed[1].der)
    }

    @Test fun parsePemSkipsOtherBlocksAndCrlf() {
        val text =
            "subject=CN = server.test\r\n" + pem("CERTIFICATE", TestCerts.server, "\r\n") + "# comment\r\n" +
                pem("PRIVATE KEY", TestCerts.serverKey, "\r\n") + pem("CERTIFICATE", TestCerts.testCa, "\r\n")
        val parsed = Certificate.parsePem(text)
        assertEquals(listOf(Certificate(TestCerts.server), Certificate(TestCerts.testCa)), parsed)
    }

    @Test fun parsePemWithoutCertificatesFails() {
        assertFailsWith<TlsException.Config> { Certificate.parsePem("") }
        assertFailsWith<TlsException.Config> { Certificate.parsePem(pem("PRIVATE KEY", TestCerts.serverKey)) }
    }

    /**
     * A certificate is one DER SEQUENCE (RFC 5280 section 4.1): a block with bytes after it fails [Certificate.parsePem] with
     * [TlsException.Config] naming the block, not later as a native error when a context takes the list.
     */
    @Test fun negative_parsePemRejectsBytesAfterTheCertificate() {
        val good = pem("CERTIFICATE", TestCerts.testCa)
        for (extra in listOf(byteArrayOf(0), byteArrayOf(0, 0), TestCerts.server)) {
            val e = assertFailsWith<TlsException.Config> { Certificate.parsePem(good + pem("CERTIFICATE", TestCerts.server + extra)) }
            val n = if (extra.size == 1) "1 byte" else "${extra.size} bytes"
            assertTrue(e.message!!.startsWith("malformed certificate DER: $n after the certificate"), e.message)
            assertTrue(e.message!!.contains("CERTIFICATE block 2"), e.message)
        }
    }

    /**
     * The constructor stays lazy (a peer's chain is wrapped before it is verified), but the fields refuse bytes after the
     * certificate with [TlsException.Config], as [Certificate.parsePem] does.
     */
    @Test fun negative_certificateWithBytesAfterItFailsOnItsFields() {
        val c = Certificate(TestCerts.server + 0.toByte())
        assertEquals(
            "malformed certificate DER: 1 byte after the certificate",
            assertFailsWith<TlsException.Config> { c.dnsNames }.message,
        )
        assertFailsWith<TlsException.Config> { c.notAfterEpochSeconds }
        assertTrue(Certificate(TestCerts.server).dnsNames.isNotEmpty(), "the same certificate without the byte reads")
    }

    /** Every error of [Certificate.parsePem] about one block names it: bad base64 and an unterminated block too. */
    @Test fun negative_parsePemNamesTheBlockOfBadBase64() {
        val good = pem("CERTIFICATE", TestCerts.testCa)
        val e =
            assertFailsWith<TlsException.Config> {
                Certificate.parsePem(good + "-----BEGIN CERTIFICATE-----\nQQ=A\n-----END CERTIFICATE-----\n")
            }
        assertTrue(e.message!!.startsWith("malformed PEM: ") && e.message!!.endsWith("(CERTIFICATE block 2)"), e.message)
        val u = assertFailsWith<TlsException.Config> { Certificate.parsePem(good + "-----BEGIN CERTIFICATE-----\nMIIB\n") }
        assertTrue(u.message!!.startsWith("unterminated PEM block CERTIFICATE") && u.message!!.endsWith("(CERTIFICATE block 2)"), u.message)
    }

    @Test fun parsePemRejectsMalformedDer() {
        assertFailsWith<TlsException.Config> { Certificate.parsePem(pem("CERTIFICATE", byteArrayOf(1, 2, 3, 4, 5))) }
        // well-formed TLV, too few certificate fields: still a Config error, not IndexOutOfBounds
        assertFailsWith<TlsException.Config> { Certificate.parsePem(pem("CERTIFICATE", byteArrayOf(0x30, 4, 0x30, 2, 5, 0))) }
    }

    /**
     * A four-byte DER length past Int.MAX_VALUE (0x7fffffff, or with the top bit set: negative as an Int) must not wrap the
     * walker's bounds check: the class promises [TlsException.Config] for a certificate it cannot read, not an index error, and
     * a child whose end lands before its start would walk back over the same bytes.
     */
    @Test fun negative_derLengthPastIntMaxIsMalformed() {
        fun cert(len: ByteArray): ByteArray {
            val tbsBody = byteArrayOf(0x04, 0x00, 0x04, 0x84.toByte()) + len
            val tbs = byteArrayOf(0x30, tbsBody.size.toByte()) + tbsBody
            return byteArrayOf(0x30, tbs.size.toByte()) + tbs
        }
        for (len in listOf(byteArrayOf(0x7f, -1, -1, -1), byteArrayOf(-1, -1, -1, -100))) {
            assertFailsWith<TlsException.Config> { Certificate(cert(len)).dnsNames }
        }
    }

    @Test fun parsedRootWorksAsAnchoredCa() {
        val trust = TrustConfig.AnchoredCa(Certificate.parsePem(pem("CERTIFICATE", TestCerts.testCa)))
        assertEquals(Certificate(TestCerts.testCa), trust.roots.single())
    }
}
