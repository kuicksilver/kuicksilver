// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.h1

import io.ktor.http.Url
import io.kuicksilver.ktor.client.originKeyOf
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

/**
 * The route of a TCP request (one HTTP/2 connection per origin, RFC 9113 section 9.1; one set of idle HTTP/1.1
 * connections) is keyed by the origin as every per-origin state of the client keys it ([originKeyOf]): one origin, one
 * route, however a URL spells its host.
 */
class H1RouteKeyTest {
    @Test fun negative_oneOriginOneRouteHoweverSpelled() {
        val spellings =
            listOf(
                listOf("https://Example.COM/", "https://example.com:443/a"),
                listOf("https://[::1]/", "https://[0:0::1]:443/", "https://[0:0:0:0:0:0:0:1]/"),
                listOf("http://[2001:DB8::1]:8080/", "http://[2001:db8:0::1]:8080/"),
            )
        for (same in spellings) {
            val keys = same.map { routeKeyOf(Url(it), null) }.toSet()
            assertEquals(1, keys.size, "$same: $keys")
        }
    }

    /** What keeps routes apart stays: the scheme (a WebSocket's own until h2RouteOf maps it), the port, the proxy. */
    @Test fun schemePortAndProxyKeepRoutesApart() {
        val base = routeKeyOf(Url("https://example.com/"), null)
        assertNotEquals(base, routeKeyOf(Url("http://example.com:443/"), null))
        assertNotEquals(base, routeKeyOf(Url("wss://example.com/"), null))
        assertNotEquals(base, routeKeyOf(Url("https://example.com:8443/"), null))
        assertNotEquals(base, routeKeyOf(Url("https://example.com/"), "proxy"))
        assertEquals("https://example.com:443|null", base)
        assertEquals("wss://example.com:443|null", routeKeyOf(Url("wss://EXAMPLE.com/"), null))
    }
}
