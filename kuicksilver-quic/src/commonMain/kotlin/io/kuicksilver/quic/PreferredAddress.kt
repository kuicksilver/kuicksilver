// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.quic.core.AddressClass

/**
 * A server's preferred address (RFC 9000 sections 9.6 and 18.2): where it asks clients to move after the handshake, one address
 * per family it offers. Each is bound literally (no NAT indirection: the address advertised is the address the socket binds),
 * must differ from the endpoint's own address, and may not use a reflection port (53, 123, 1900, 5353, 11211). The endpoint opens a socket on each (with every loop of a group sharing the port, as for the main
 * socket) and advertises them with its sequence-1 connection ID. A client moves only to the address of the family it already
 * uses, only after it validated the path, and only from a server whose own address is public when the preferred one is local
 * (threat-model 3.14).
 *
 * @property ipv4 The IPv4 address and port, or null when none is offered.
 * @property ipv6 The IPv6 address and port, or null when none is offered; not an IPv4-mapped address (`::ffff:0:0/96`).
 */
@ExperimentalKuicksilverApi
public class PreferredAddress internal constructor(
    public val ipv4: InetSocketAddress?,
    public val ipv6: InetSocketAddress?,
    check: Boolean,
) {
    /** A preferred address of [ipv4][PreferredAddress.ipv4] and/or [ipv6][PreferredAddress.ipv6]: IP literals with a port, not unspecified, multicast or broadcast. */
    public constructor(ipv4: InetSocketAddress?, ipv6: InetSocketAddress?) : this(ipv4, ipv6, true)

    init {
        // tests build a hostile server's addresses with check = false
        if (check) validate()
    }

    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    private fun validate() {
        require(ipv4 != null || ipv6 != null) { "a preferred address needs IPv4 or IPv6" }
        // the messages name the literal: `hostname` is a reverse DNS lookup on the JVM and Android
        ipv4?.let {
            require(AddressClass.ipBytes(it).size == 4) { "ipv4 is not an IPv4 literal: ${it.ipLiteral()}" }
            require(it.port in 1..65535) { "ipv4 needs a port" }
            require(
                !AddressClass.isReflectivePort(it.port),
            ) { "ipv4 port ${it.port} is a reflection port (DNS, NTP, SSDP, mDNS, memcached)" }
            require(!AddressClass.isUnsafeDestination(it, originLocal = true)) { "ipv4 is unspecified, multicast or broadcast" }
        }
        ipv6?.let {
            val ip = AddressClass.ipBytes(it)
            require(ip.size == 16) { "ipv6 is not an IPv6 literal: ${it.ipLiteral()}" }
            // ::ffff:0:0/96 names an IPv4 host (RFC 4291 section 2.5.5.2): its place is ipv4, and clients take it for no IPv6
            // address. The JVM already reads it as IPv4 (refused above); Kotlin/Native keeps 16 bytes
            require(!AddressClass.isV4Mapped(ip)) { "ipv6 is an IPv4-mapped address, which belongs in ipv4: ${it.ipLiteral()}" }
            require(it.port in 1..65535) { "ipv6 needs a port" }
            require(
                !AddressClass.isReflectivePort(it.port),
            ) { "ipv6 port ${it.port} is a reflection port (DNS, NTP, SSDP, mDNS, memcached)" }
            require(!AddressClass.isUnsafeDestination(it, originLocal = true)) { "ipv6 is unspecified or multicast" }
        }
    }

    /** For logs. */
    override fun toString(): String = "PreferredAddress(ipv4=$ipv4, ipv6=$ipv6)"
}
