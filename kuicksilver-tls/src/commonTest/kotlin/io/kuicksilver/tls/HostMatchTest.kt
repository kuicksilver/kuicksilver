// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * [matchesHost]: the RFC 9525 section 6.3 name check (RFC 9110 section 4.3.4). The server leaf names `server.test`,
 * `*.wild.test`, 127.0.0.1 and ::1.
 */
class HostMatchTest {
    private val server = Certificate(TestCerts.server)

    private fun Certificate.matches(host: String) = matchesHost(HostName.normalize(host))

    @Test fun namesAndAddressesOfTheLeaf() {
        for (h in listOf(
            "server.test",
            "SERVER.TEST",
            "server.test.",
            "a.wild.test",
            "x-1.Wild.Test.",
            "127.0.0.1",
            "::1",
            "[::1]",
            "0:0:0:0:0:0:0:1",
        )) {
            assertTrue(server.matches(h), h)
        }
    }

    @Test fun negative_namesAndAddressesTheLeafDoesNotCarry() {
        for (h in listOf(
            "other.test",
            "wild.test",
            "a.b.wild.test",
            "server.test.evil",
            "evil.server.test",
            "127.0.0.2",
            "::2",
            "::ffff:127.0.0.1",
        )) {
            assertFalse(server.matches(h), h)
        }
    }

    /**
     * RFC 3986 section 3.2.2: `dec-octet` has no leading zeros, so such a host is never the address; nor is it a DNS name
     * (its last label is all digits, RFC 3696 section 2): it is refused as a reference identifier (`HostNameTest`), never
     * matched. Before 0.3.0 it was a reg-name that matched nothing.
     */
    @Test fun negative_ipv4WithLeadingZerosIsNoAddress() {
        for (h in listOf("127.000.000.001", "127.0.0.01")) assertFailsWith<TlsException.Config>(h) { server.matches(h) }
    }

    /** RFC 9525 section 6.3: no partial wildcards (OpenSSL's NO_PARTIAL_WILDCARDS, as the client verifier). */
    @Test fun negative_partialWildcardMatchesNothing() {
        val partial = Certificate(TestCerts.serverPartialWildcard)
        for (h in listOf("f.wild.test", "fab.wild.test", "x.wild.test")) assertFalse(partial.matches(h), h)
    }

    /** An IP-ID matches iPAddress entries only: a dNSName that spells an address is not one (RFC 9525 section 6.2). */
    @Test fun negative_dnsNameSpellingAnAddressIsNoIpId() {
        assertFalse(Certificate(TestCerts.serverDnsIp).matches("127.0.0.1"))
    }

    /** RFC 9110 section 4.3.4: "A reference identity of type CN-ID MUST NOT be used". */
    @Test fun negative_commonNameIsNeverUsed() {
        assertFalse(Certificate(TestCerts.serverCnOnly).matches("cn.test")) // its subject CN
    }

    /**
     * RFC 9525 section 6.3: names are compared "using a case-insensitive ASCII comparison", so a dNSName with a character
     * outside ASCII is no DNS-ID and matches nothing.
     */
    @Test fun negative_aNameOutsideAsciiMatchesNothing() {
        assertFalse(Certificate(HostMatchCerts.kelvin).matches("key.test"))
        assertFalse(Certificate(HostMatchCerts.kelvinWildcard).matches("a.key.test"))
    }

    @Test fun asciiCaseIsIgnored() {
        assertTrue(Certificate(HostMatchCerts.upperCase).matches("upper.example.test"))
    }

    /**
     * RFC 9113 section 9.1.1: a certificate covers a further host only if it "satisfies any checks that the client would
     * perform when forming a new TLS connection for the host", so this matcher and OpenSSL's, which a handshake asks, give
     * the same answer on every certificate, those with an unusual name included (OpenSSL compares a trailing dot like any
     * other character).
     */
    @Test fun negative_matchesWhatOpenSslMatches() {
        KslLoader.ensureLoaded()
        val hosts =
            listOf(
                "key.test",
                "a.key.test",
                "dot.example.test",
                "x.example.test",
                "example.test",
                "upper.example.test",
                "server.test",
                "a.wild.test",
                "a.b.wild.test",
                "wild.test",
                "f.wild.test",
                "127.0.0.1",
                "::1",
                "::2",
            )
        val ours = Certificate(HostMatchCerts.ca)
        val leaves =
            listOf(HostMatchCerts.kelvin, HostMatchCerts.kelvinWildcard, HostMatchCerts.trailingDot)
                .plus(listOf(HostMatchCerts.wildcardTrailingDot, HostMatchCerts.upperCase))
                .map { ours to Certificate(it) } +
                listOf(TestCerts.server, TestCerts.serverPartialWildcard, TestCerts.serverCnOnly, TestCerts.serverDnsIp)
                    .map { Fixtures.testCa to Certificate(it) }
        for ((ca, leaf) in leaves) {
            for (host in hosts) {
                val config =
                    tlsConfig(TlsRole.Client) {
                        serverName = host
                        trust = TrustConfig.AnchoredCa(listOf(ca))
                    }
                val openSsl = runBlocking { config.verifyForReuse(listOf(leaf)) }
                if (openSsl is VerifyResult.Rejected) assertIs<VerifyReason.HostnameMismatch>(openSsl.reason, "${leaf.dnsNames} $host")
                assertEquals(openSsl is VerifyResult.Accepted, leaf.matches(host), "${leaf.dnsNames} for $host")
            }
        }
    }
}
