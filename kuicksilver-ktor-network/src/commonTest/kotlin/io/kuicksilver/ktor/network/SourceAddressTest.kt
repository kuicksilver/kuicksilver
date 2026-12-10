// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The source address the system would pick for a destination, without sending anything (RFC 6724 section 6, Source(D)). */
class SourceAddressTest {
    @Test fun loopbackDestinationHasALoopbackSource() {
        assertEquals("127.0.0.1", sourceAddressFor(TcpAddress(byteArrayOf(127, 0, 0, 1), 9))?.hostText)
    }

    /**
     * Source(D) does not depend on the port, and a resolver's answers carry port 0 until a caller sets one: several
     * systems refuse a UDP connect to port 0, which must not read as "no source" (RFC 6724 section 6, Rule 1).
     */
    @Test fun portZeroDestinationHasTheSameSource() {
        assertEquals("127.0.0.1", sourceAddressFor(TcpAddress(byteArrayOf(127, 0, 0, 1), 0))?.hostText)
    }

    /** The production sort asks with its memo key (port 0): the loopback destination has a defined source there too. */
    @Test fun destinationSortFindsADefinedSourceForLoopback() {
        val asked = ArrayList<Pair<TcpAddress, TcpAddress?>>()
        val sort = DestinationSort(sourceFor = { d -> sourceAddressFor(d).also { asked += d to it } })
        val loopback = TcpAddress(byteArrayOf(127, 0, 0, 1), 443)
        val other = TcpAddress(byteArrayOf(127, 0, 0, 2), 443)
        sort.sort(listOf(loopback, other))
        assertEquals(2, asked.size)
        assertEquals("127.0.0.1", asked[0].second?.hostText, "Source(127.0.0.1) was undefined")
    }

    @Test fun ipv6LoopbackHasItselfOrNothing() {
        // a host without IPv6 has no source for ::1; one with it answers ::1
        val a = sourceAddressFor(TcpAddress(ByteArray(16).also { it[15] = 1 }, 9))
        assertTrue(a == null || a.hostText == "::1", "$a")
    }

    @Test fun answerIsOfTheDestinationsFamilyWithPortZero() {
        for (dest in listOf(
            TcpAddress(byteArrayOf(192.toByte(), 0, 2, 1), 443),
            TcpAddress(
                ByteArray(16).also {
                    it[0] = 0x20
                    it[1] = 0x01
                    it[2] =
                        0x0d
                    it[3] = 0xb8.toByte()
                    it[15] = 1
                },
                443,
            ),
        )) {
            val a = sourceAddressFor(dest) ?: continue // no route of that family on this host
            assertEquals(dest.isIpv6, a.isIpv6)
            assertEquals(0, a.port)
        }
    }
}
