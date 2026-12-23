// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class)

package io.kuicksilver.http3.connectudp

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.http3.UdpProxyConfig
import io.kuicksilver.http3.UdpTargetFilter
import io.kuicksilver.http3.message.UdpHost
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** RFC 9298 section 7: which targets a proxy reaches (CWE-918). */
class UdpTargetFilterTest {
    private fun bytes(ip: String): ByteArray = UdpHost.parseIpv4(ip) ?: UdpHost.parseIpv6(ip)!!

    private fun public(ip: String) = UdpTargetFilter.PublicOnly.allows(ip, bytes(ip), 443)

    @Test fun negative_publicOnlyRefusesSpecialPurposeAddresses() {
        val refused =
            listOf(
                "0.0.0.0",
                "0.1.2.3",
                "10.0.0.1",
                "100.64.0.1",
                "100.127.255.254",
                "127.0.0.1",
                "127.255.255.255",
                "169.254.169.254",
                "172.16.0.1",
                "172.31.255.255",
                "192.0.0.1",
                "192.0.2.1",
                "192.88.99.1",
                "192.168.1.1",
                "198.18.0.1",
                "198.19.255.255",
                "198.51.100.1",
                "203.0.113.1",
                "224.0.0.251",
                "239.255.255.250",
                "240.0.0.1",
                "255.255.255.255",
                "::",
                "::1",
                "::ffff:127.0.0.1",
                "::ffff:10.0.0.1",
                "::ffff:0:0",
                "64:ff9b::7f00:1",
                "64:ff9b::a00:1",
                "64:ff9b:1::1",
                "100::1",
                "2001::1",
                "2001:db8::1",
                "2002:7f00:1::1",
                "2002:a00:1::",
                "3fff::1",
                "5f00::1",
                "fc00::1",
                "fd12:3456::1",
                "fe80::1",
                "febf::1",
                "fec0::1",
                "ff02::1",
                "ff05::1:3",
            )
        for (ip in refused) assertFalse(public(ip), "$ip passed as public")
    }

    @Test fun publicOnlyAllowsGlobalUnicast() {
        for (ip in listOf(
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.3.1",
            "223.255.255.254",
            "2606:4700::1111",
            "2a00:1450::1",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2002:808:808::1",
            "2001:200::1",
        )) {
            assertTrue(public(ip), "$ip refused")
        }
        assertFalse(UdpTargetFilter.PublicOnly.allows("x", ByteArray(5), 1))
    }

    @Test fun prefixesHostsPortsAndCombinators() {
        val lab = UdpTargetFilter.addresses("10.1.0.0/16", "2001:db8:1::/48", "192.0.2.7")
        assertTrue(lab.allows("a", bytes("10.1.255.1"), 1))
        assertTrue(lab.allows("a", bytes("::ffff:10.1.0.1"), 1)) // an IPv4-mapped address is its IPv4 address
        assertFalse(lab.allows("a", bytes("10.2.0.1"), 1))
        assertTrue(lab.allows("a", bytes("2001:db8:1:ff::1"), 1))
        assertFalse(lab.allows("a", bytes("2001:db8:2::1"), 1))
        assertTrue(lab.allows("a", bytes("192.0.2.7"), 1))
        assertFalse(lab.allows("a", bytes("192.0.2.8"), 1))
        val own = UdpTargetFilter.PublicOnly and UdpTargetFilter.excluding("198.51.100.0/24", "8.8.4.4")
        assertFalse(own.allows("a", bytes("8.8.4.4"), 1))
        assertTrue(own.allows("a", bytes("8.8.8.8"), 1))
        val dnsOnly = UdpTargetFilter.hosts("Resolver.Example.") and UdpTargetFilter.ports(53..53)
        assertTrue(dnsOnly.allows("resolver.example", bytes("8.8.8.8"), 53))
        assertFalse(dnsOnly.allows("resolver.example", bytes("8.8.8.8"), 54))
        assertFalse(dnsOnly.allows("other.example", bytes("8.8.8.8"), 53))
        val either = UdpTargetFilter.ports(443..443) or UdpTargetFilter.hosts("a.example")
        assertTrue(either.allows("a.example", bytes("8.8.8.8"), 1))
        assertTrue(either.allows("b.example", bytes("8.8.8.8"), 443))
        for (bad in listOf("10.0.0.0/33", "10.0.0.1/8", "x/8", "10.0.0.0/", "::/129", "10.0.0.0/-1", "")) {
            assertFailsWith<IllegalArgumentException>(bad) { UdpTargetFilter.addresses(bad) }
        }
    }

    /** Section 7: an excluded IPv4 address is refused in every form the packet still reaches it by. */
    @Test fun negative_anExcludedIpv4AddressIsRefusedInEveryEmbeddedForm() {
        val own = UdpTargetFilter.PublicOnly and UdpTargetFilter.excluding("8.8.4.4", "2606:4700::/32")
        for (ip in listOf("8.8.4.4", "::ffff:8.8.4.4", "64:ff9b::808:404", "2002:808:404::1", "2002:808:404:ffff::")) {
            assertFalse(own.allows("a", bytes(ip), 443), "$ip passed")
        }
        // the neighbours, and an IPv6 address that only looks similar, are not excluded
        for (ip in listOf("8.8.4.5", "64:ff9b::808:405", "2002:808:405::1", "2a00:1450::808:404")) {
            assertTrue(own.allows("a", bytes(ip), 443), "$ip refused")
        }
        // an IPv6 prefix excludes as before
        assertFalse(own.allows("a", bytes("2606:4700::1111"), 443))
        assertTrue(own.allows("a", bytes("2606:4701::1111"), 443))
        // an excluded translation prefix covers its own form, not the IPv4 address itself
        val noNat64 = UdpTargetFilter.excluding("64:ff9b::/96")
        assertFalse(noNat64.allows("a", bytes("64:ff9b::808:404"), 443))
        assertTrue(noNat64.allows("a", bytes("8.8.4.4"), 443))
        // all of IPv4 excluded: its embedded forms too, native IPv6 not
        val noV4 = UdpTargetFilter.excluding("0.0.0.0/0")
        for (ip in listOf("1.1.1.1", "64:ff9b::101:101", "2002:101:101::1")) assertFalse(noV4.allows("a", bytes(ip), 443), ip)
        assertTrue(noV4.allows("a", bytes("2a00:1450::1"), 443))
        // nothing excluded, nothing refused
        assertTrue(UdpTargetFilter.excluding().allows("a", bytes("64:ff9b::808:404"), 443))
    }

    /** An IPv4-mapped prefix names IPv4 addresses, which a proxy hands the filter in their 4 bytes. */
    @Test fun aMappedPrefixIsItsIpv4Prefix() {
        val own = UdpTargetFilter.excluding("::ffff:8.8.4.0/120")
        assertFalse(own.allows("a", bytes("8.8.4.4"), 443))
        assertFalse(own.allows("a", bytes("::ffff:8.8.4.4"), 443))
        assertTrue(own.allows("a", bytes("8.8.5.4"), 443))
        val only = UdpTargetFilter.addresses("::ffff:0:0/96")
        assertTrue(only.allows("a", bytes("8.8.4.4"), 443))
        assertFalse(only.allows("a", bytes("2a00:1450::1"), 443))
    }

    /** An allow-list stays literal: an IPv4 prefix does not let the translated forms of its addresses through. */
    @Test fun negative_anAllowedIpv4PrefixDoesNotAllowTranslatedForms() {
        val only = UdpTargetFilter.addresses("8.8.4.4")
        assertTrue(only.allows("a", bytes("::ffff:8.8.4.4"), 443))
        assertFalse(only.allows("a", bytes("64:ff9b::808:404"), 443))
        assertFalse(only.allows("a", bytes("2002:808:404::1"), 443))
    }

    @Test fun negative_configRefusesAnIdleTimeoutBelowTwoMinutesAndBadValues() {
        assertFailsWith<IllegalArgumentException> { UdpProxyConfig(idleTimeout = 119.seconds) }
        assertFailsWith<IllegalArgumentException> { UdpProxyConfig(socketOpenTimeout = kotlin.time.Duration.ZERO) }
        assertFailsWith<IllegalArgumentException> { UdpProxyConfig(linkMtu = 1279) }
        assertFailsWith<IllegalArgumentException> { UdpProxyConfig(packets = io.kuicksilver.config.RateLimit(0, 1)) }
        assertFailsWith<IllegalArgumentException> { UdpProxyConfig(proxyName = "bad name") }
        assertFailsWith<IllegalArgumentException> { UdpProxyConfig(proxyName = "1abc") }
        assertFailsWith<IllegalArgumentException> { UdpProxyConfig(pathTemplate = "/m/{target_host}{target_port}") }
        assertEquals("proxy", UdpProxyConfig().proxyName)
    }
}
