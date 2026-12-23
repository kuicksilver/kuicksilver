// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.server

import kotlin.io.encoding.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNull

/**
 * One way from HTTP/2 and HTTP/3 fields to Ktor's headers, for an ordinary call and for the synthetic upgrade of an
 * Extended CONNECT WebSocket alike: `Host` from `:authority` is `uri-host [ ":" port ]` (RFC 9110 section 7.2), the split
 * `cookie` fields one (RFC 9113 section 8.2.3, RFC 9114 section 4.2.1).
 */
class RequestHeadersTest {
    private val withUserinfo = "u:p@h.example:8443"

    /** The WebSocket upgrade's `Host` drops the userinfo as an ordinary call's does (it was copied raw from `:authority`). */
    @Test fun negative_webSocketUpgradeHostDropsUserinfo() {
        assertEquals("h.example:8443", requestHeaders(emptyList(), withUserinfo).build()["host"])
        assertEquals("h.example:8443", webSocketUpgradeHeaders(emptyList(), withUserinfo)["host"])
        assertEquals("[::1]:9", webSocketUpgradeHeaders(emptyList(), "u@[::1]:9")["host"])
    }

    /** A request's own `host` field wins over `:authority` on both paths; no authority and no field: no Host. */
    @Test fun ownHostFieldKeptAndNoneWithoutAuthority() {
        val fields = listOf("host" to "given.example")
        assertEquals(listOf("given.example"), requestHeaders(fields, "other.example").build().getAll("host"))
        assertEquals(listOf("given.example"), webSocketUpgradeHeaders(fields, "other.example").getAll("host"))
        assertNull(requestHeaders(emptyList(), null).build()["host"])
        assertNull(webSocketUpgradeHeaders(emptyList(), null)["host"])
    }

    /** Split `cookie` fields become one, joined with "; ", in order, on both paths; one cookie stays as it is. */
    @Test fun splitCookiesJoinedTheSameOnEveryPath() {
        val fields = listOf("cookie" to "a=1", "accept" to "*/*", "cookie" to "b=2", "cookie" to "c=3")
        for (h in listOf(requestHeaders(fields, "h.example").build(), webSocketUpgradeHeaders(fields, "h.example"))) {
            assertEquals(listOf("a=1; b=2; c=3"), h.getAll("cookie"))
            assertEquals(listOf("*/*"), h.getAll("accept"))
        }
        assertEquals(listOf("a=1"), webSocketUpgradeHeaders(listOf("cookie" to "a=1"), "h.example").getAll("cookie"))
    }

    /** The list fields of a WebSocket handshake a client split are one, in order (RFC 6455 sections 11.3.2 and 11.3.4). */
    @Test fun splitWebSocketListsAreJoinedForAnUpgrade() {
        val fields =
            listOf(
                "sec-websocket-extensions" to "x; a=1",
                "sec-websocket-protocol" to "superchat",
                "sec-websocket-extensions" to "permessage-deflate",
                "sec-websocket-protocol" to "chat",
                "accept" to "a/b",
                "accept" to "c/d",
            )
        val h = webSocketUpgradeHeaders(fields, "h.example")
        assertEquals(listOf("x; a=1, permessage-deflate"), h.getAll("sec-websocket-extensions"))
        assertEquals(listOf("superchat, chat"), h.getAll("sec-websocket-protocol"))
        assertEquals(listOf("a/b", "c/d"), h.getAll("accept"))
        assertNull(webSocketUpgradeHeaders(emptyList(), "h.example").getAll("sec-websocket-extensions"))
    }

    /** The upgrade fields are the engine's: one Connection, one Upgrade, one fresh 16-byte key whatever the client sent. */
    @Test fun negative_upgradeFieldsAreTheEnginesOwn() {
        val fields =
            listOf(
                "connection" to "keep-alive",
                "upgrade" to "h2c",
                "sec-websocket-key" to "AAAAAAAAAAAAAAAAAAAAAA==",
                "sec-websocket-key" to "BBBBBBBBBBBBBBBBBBBBBB==",
                "sec-websocket-version" to "13",
            )
        val h = webSocketUpgradeHeaders(fields, "h.example")
        assertEquals(listOf("Upgrade"), h.getAll("connection"))
        assertEquals(listOf("websocket"), h.getAll("upgrade"))
        val key = h.getAll("sec-websocket-key").orEmpty()
        assertEquals(1, key.size)
        assertEquals(16, Base64.decode(key[0]).size)
        assertNotEquals("AAAAAAAAAAAAAAAAAAAAAA==", key[0])
        assertEquals(listOf("13"), h.getAll("sec-websocket-version"))
        // never a key made up for a request that is no upgrade
        assertNull(requestHeaders(emptyList(), "h.example").build()["sec-websocket-key"])
    }
}
