// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.network

import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals

/** The loopback answer of a localhost name (RFC 6761 section 6.3) on a JDK that opens IPv4 sockets only. */
class LocalhostResolutionJvmTest {
    /**
     * Under `java.net.preferIPv4Stack` the JDK's sockets take no IPv6 address, so no name has an IPv6 answer there:
     * `localhost` is 127.0.0.1 alone, not an attempt on ::1 that the JDK refuses with an exception of its own.
     */
    @Test fun negative_localhostHasNoIpv6AnswerOnAnIpv4OnlyJdk() =
        runBlocking<Unit> {
            val property = "java.net.preferIPv4Stack"
            val before = System.getProperty(property)
            System.setProperty(property, "true")
            try {
                assertEquals(emptyList(), resolveFamily("localhost", true))
                assertEquals(listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), 0)), resolveFamily("app.localhost", false))
                assertEquals(listOf(TcpAddress(byteArrayOf(127, 0, 0, 1), 443)), resolveTcp("localhost", 443))
            } finally {
                if (before == null) System.clearProperty(property) else System.setProperty(property, before)
            }
        }
}
