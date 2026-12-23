// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalCoroutinesApi::class)

package io.kuicksilver.http2.runtime

import io.ktor.utils.io.readBuffer
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.io.readString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** The client's reading of a response's status code (RFC 9113 section 8.3.2, RFC 9110 section 15). */
class H2ResponseStatusTest {
    /**
     * RFC 9110 section 15: "A client that receives a response with an invalid status code SHOULD process the response as if
     * it had a 5xx (Server Error) status code": a 500 with its fields and content, on a stream that ends in order. A 0xx
     * is no interim response.
     */
    @Test fun aResponseWithAnInvalidStatusCodeIsA500() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer()
            for (status in listOf("600", "099")) {
                val s = client.request()
                runCurrent()
                peer.write(peer.head(s.id, listOf(":status" to status, "x" to "y")), peer.data(s.id, "abc", endStream = true))
                val head = s.response()
                assertEquals(500, head.status)
                assertEquals(status.toInt(), head.receivedStatus)
                assertEquals(listOf("x" to "y"), head.fields)
                assertEquals("abc", s.body.readBuffer().readString())
                assertTrue(s.awaitServerEnd())
                s.release()
                runCurrent()
                assertEquals(emptyList(), peer.resets(s.id))
            }
        }

    /** A value that is not three digits is no status code: the response is malformed. */
    @Test fun negative_aStatusThatIsNotThreeDigitsIsMalformed() =
        runTest {
            val (peer, client) = clientOfHandWrittenPeer()
            for (status in listOf("20", "2000", "2x0", "")) {
                val s = client.request()
                runCurrent()
                peer.write(peer.head(s.id, listOf(":status" to status), endStream = true))
                assertFailsWith<Http2Exception.MalformedMessage>(status) { s.response() }
                s.release()
            }
        }
}
