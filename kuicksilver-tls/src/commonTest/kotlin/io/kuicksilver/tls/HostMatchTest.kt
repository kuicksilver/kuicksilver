// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.tls

import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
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
}
