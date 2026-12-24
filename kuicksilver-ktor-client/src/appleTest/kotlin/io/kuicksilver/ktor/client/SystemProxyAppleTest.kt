// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.ktor.client

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The CFNetwork answer as the Apple `System` resolver reads it; the host's own settings are not involved. */
class SystemProxyAppleTest {
    @Test fun parsesCfProxyDictionary() {
        val k = CfProxyKeys
        val answer =
            listOf(
                mapOf(k.type to k.https, k.host to "proxy.test", k.port to 3128),
                mapOf(k.type to k.none),
            )
        val entries = cfProxiesFrom(answer)
        assertEquals(listOf(CfProxy.Type.Https, CfProxy.Type.None), entries.map { it.type })
        assertEquals(ResolvedProxy.http("proxy.test", 3128), pickCfProxy(entries) {})
        assertEquals(
            ResolvedProxy.socks5("s.test", 1080),
            pickCfProxy(
                cfProxiesFrom(
                    listOf(
                        mapOf(
                            k.type to k.socks,
                            k.host to "s.test",
                            k.port to 1080,
                        ),
                    ),
                ),
            ) {},
        )
        var warned = 0
        assertNull(pickCfProxy(cfProxiesFrom(listOf(mapOf(k.type to k.pac)))) { warned++ })
        assertEquals(1, warned)
    }

    /**
     * The real system calls run and their answer crosses into Kotlin: whatever this host's settings, CFNetwork names at
     * least one way to a URL (`kCFProxyTypeNone` for a direct connection), each of a type the resolver knows. An answer that
     * did not cross is an empty list, and the resolver then ignores the system's proxies in silence.
     */
    @Test fun systemProxiesCallRuns() {
        for (entries in listOf(systemProxies("https://example.com/"), systemProxySettings("https://example.com/").entries)) {
            assertTrue(entries.isNotEmpty(), "CFNetwork's answer is empty")
            assertTrue(entries.none { it.type == CfProxy.Type.Other }, "a type the resolver does not know: ${entries.map { it.type }}")
        }
    }
}
