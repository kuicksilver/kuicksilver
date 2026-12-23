// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.ktor.server.h1

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.ktor.network.http1.contentLengthOf
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * The cases of tools/vectors/http-fields.json that HTTP/1.1 shares with HTTP/2 and HTTP/3, against the HTTP/1.1 readers: the
 * authority a Host field or a target carries (RFC 3986 section 3.2), and the length of a Content-Length. The same authority
 * is valid or not whatever the protocol.
 */
class HttpFieldVectorsTest {
    /** The Host field has neither userinfo nor a required host or port (RFC 9110 section 7.2): the cases of those are left out. */
    @Test fun authorities() {
        val cases = HttpFieldVectors.AUTHORITIES.filter { !it.userinfo && !it.portRequired && (it.valid || it.input.isNotEmpty()) }
        for (c in cases) assertEquals(c.valid, isValidHostField(c.input), "authority ${c.input}")
    }

    @Test fun contentLengths() {
        for (c in HttpFieldVectors.CONTENT_LENGTHS) assertEquals(c.http1, contentLengthOf(c.values), "content-length ${c.values}")
    }
}
