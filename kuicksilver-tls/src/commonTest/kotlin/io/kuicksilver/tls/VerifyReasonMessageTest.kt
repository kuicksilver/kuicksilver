// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.kuicksilver.native.KslLoader
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class VerifyReasonMessageTest {
    private val objectReasons: Map<VerifyReason, String> =
        mapOf(
            VerifyReason.UnknownIssuer to "UnknownIssuer",
            VerifyReason.Expired to "Expired",
            VerifyReason.NotYetValid to "NotYetValid",
            VerifyReason.Revoked to "Revoked",
            VerifyReason.UnknownRevocationStatus to "UnknownRevocationStatus",
            VerifyReason.BadSignature to "BadSignature",
            VerifyReason.InvalidPurpose to "InvalidPurpose",
            VerifyReason.BadEncoding to "BadEncoding",
            VerifyReason.NoCertificate to "NoCertificate",
            VerifyReason.CertificateTransparency to "CertificateTransparency",
        )

    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test
    fun objectReasonsPrintTheirName() {
        for ((reason, name) in objectReasons) {
            assertEquals(name, reason.toString())
        }
    }

    /** The message starts with the reason, as before; what follows is for people and may change. */
    @Test
    fun verifyMessageNamesTheReason() {
        for ((reason, name) in objectReasons) {
            val e = TlsException.Verify(reason, emptyList())
            assertTrue(e.message!!.startsWith("certificate verification failed: $name"), e.message)
        }
        val custom = TlsException.Verify(VerifyReason.Custom("pinned elsewhere"), emptyList())
        assertEquals("certificate verification failed: Custom(pinned elsewhere)", custom.message)
    }

    /** UnknownIssuer names the leaf's host names and says what usually fixes it. */
    @Test
    fun unknownIssuerNamesTheLeafAndTheUsualFix() {
        val m = TlsException.Verify(VerifyReason.UnknownIssuer, listOf(Certificate(TestCerts.server))).message!!
        assertTrue(m.startsWith("certificate verification failed: UnknownIssuer ("), m)
        assertTrue("leaf for server.test, *.wild.test" in m, m)
        assertTrue("1 certificate presented" in m, m)
        assertTrue("TrustConfig.AnchoredCa" in m, m)
        assertTrue("intermediates" in m, m)
    }

    /** Expired and NotYetValid give the validity window of the leaf, and the clock hint. */
    @Test
    fun expiredGivesTheValidityWindow() {
        val m = TlsException.Verify(VerifyReason.Expired, listOf(Certificate(TestCerts.expired))).message!!
        assertTrue("leaf valid 2000-01-01T00:00:00Z to 2001-01-01T00:00:00Z" in m, m)
        assertTrue("clock" in m, m)
    }

    @Test
    fun epochSecondsAreFormattedAsUtc() {
        assertEquals("1970-01-01T00:00:00Z", utcText(0))
        assertEquals("2000-02-29T23:59:59Z", utcText(951_868_799))
        assertEquals("1969-12-31T23:59:59Z", utcText(-1))
        assertEquals("2038-01-19T03:14:08Z", utcText(2_147_483_648))
    }

    /** Names from the peer's certificate are data: a control character never reaches the log line, and a long one is cut. */
    @Test
    fun negative_peerTextIsSanitized() {
        assertEquals("a?b", printable("a\nb"))
        assertEquals(64, printable("x".repeat(500)).length)
        assertFalse(printable("evil\u001b[31m").contains('\u001b'))
    }

    /** A leaf the DER walker cannot read still gives a message: the details are left out, the reason stays. */
    @Test
    fun negative_anUnreadableLeafKeepsTheReason() {
        val m = TlsException.Verify(VerifyReason.BadEncoding, listOf(Certificate(byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x00)))).message!!
        assertTrue(m.startsWith("certificate verification failed: BadEncoding"), m)
    }
}
