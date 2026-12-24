// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.http3.runtime

import io.ktor.utils.io.writeFully
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.frame.SettingsId
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.receivedStatus
import io.kuicksilver.http3.useScoped
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.async
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.time.Duration.Companion.seconds

/** The client's reading of a response's status code (RFC 9114 section 4.3.2, RFC 9110 section 15). */
class ResponseStatusTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * RFC 9110 section 15: "A client that receives a response with an invalid status code SHOULD process the response as if
     * it had a 5xx (Server Error) status code": a 500 with its fields and content. A 0xx is no interim response.
     */
    @Test fun aResponseWithAnInvalidStatusCodeIsA500() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val client = Http3Connection.client(c)
                val raw = RawPeer(s)
                raw.openControl()
                for (status in listOf("600", "099")) {
                    val interim = ArrayList<Int>()
                    val call =
                        async {
                            client.request(http3Request("GET", "server.test", "/") { onInformational = { code, _ -> interim += code } })
                        }
                    val st = withTimeout(5.seconds) { s.acceptBidi() }
                    st.output.writeFully(
                        raw.headers(st.id, listOf(":status" to status, "x" to "y")) + raw.data("abc".encodeToByteArray()),
                    )
                    st.output.flushAndClose()
                    val r = withTimeout(5.seconds) { call.await() }
                    assertEquals(500, r.status)
                    assertEquals(status.toInt(), r.receivedStatus)
                    assertEquals("y", r.headers["x"])
                    assertContentEquals("abc".encodeToByteArray(), withTimeout(5.seconds) { r.body.readAllBytes() })
                    assertEquals(emptyList(), interim)
                }
            }
        }

    /**
     * The same for the answer to an Extended CONNECT (RFC 9110 section 9.3.6: only a 2xx opens the tunnel): the refusal is a
     * 500 and says what the server sent, also in the copy a coroutine rethrows.
     */
    @Test fun aConnectAnsweredWithAnInvalidStatusCodeIsRejectedAsA500() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val client = Http3Connection.client(c)
                val raw = RawPeer(s)
                raw.openControl(listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L))
                for ((sent, message) in listOf(
                    "600" to "CONNECT rejected with status 500 (the server sent 600)",
                    "099" to "CONNECT rejected with status 500 (the server sent 099)",
                    "500" to "CONNECT rejected with status 500",
                )) {
                    val call = async { runCatching { client.connect(connectReq(), "unknown") } }
                    val st = withTimeout(5.seconds) { s.acceptBidi() }
                    st.output.writeFully(raw.headers(st.id, listOf(":status" to sent, "x" to "y")))
                    // the client that has the head may stop the stream before this returns
                    runCatching { st.output.flush() }
                    val e = assertIs<Http3Exception.ConnectRejected>(withTimeout(5.seconds) { call.await() }.exceptionOrNull())
                    assertEquals(500, e.status)
                    assertEquals("y", e.headers["x"])
                    assertEquals(message, e.message)
                    assertEquals(message, e.createCopy().message)
                }
            }
        }
}
