// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.giveUp
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.qpack.entrySize
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.quicConfig
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/** A request body that matches its declared length exactly. */
class BodyGapTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * RFC 9114 section 4.1.2: "A request or response that is defined as having content when it contains a Content-Length
     * header field ... is malformed if the value of the Content-Length header field does not equal the sum of the DATA frame
     * lengths received." A body of exactly the declared length is the ordinary case: every byte goes out and arrives,
     * written in one piece or in several.
     */
    @Test fun bodyOfExactlyTheDeclaredLengthIsSent() =
        h3Test {
            H3Pair.open().use { p ->
                for (body in listOf("hello", "x".repeat(70_000))) {
                    val got =
                        async {
                            val r = p.server.acceptRequest()
                            r.body
                                .readAllBytes()
                                .decodeToString()
                                .also { r.respond(200).finish() }
                        }
                    val resp =
                        p.client.request(
                            http3Request("POST", "server.test", "/") {
                                headers = Http3Headers.of("content-length" to body.length.toString())
                                this.body = ByteReadChannel(body.encodeToByteArray())
                            },
                        )
                    assertEquals(body, got.await())
                    assertEquals(200, resp.status)
                }
            }
        }

    /** The same rule for a response: a body of exactly its content-length arrives whole. */
    @Test fun responseBodyOfExactlyTheDeclaredLengthIsSent() =
        h3Test {
            H3Pair.open().use { p ->
                for (body in listOf("hello", "x".repeat(70_000))) {
                    val served =
                        async {
                            val w = p.server.acceptRequest().respond(200, Http3Headers.of("content-length" to body.length.toString()))
                            w.output.writeFully(body.encodeToByteArray())
                            w.finish()
                        }
                    val resp = p.client.request(get())
                    assertEquals(body, resp.body.readAllBytes().decodeToString())
                    served.await()
                }
            }
        }

    /**
     * RFC 9110 section 15.3.6: "a server MUST NOT generate content in a 205 response". What the server writes to one is
     * dropped, and it declares no length but 0.
     */
    @Test fun negative_a205ResponseCarriesNoContent() =
        h3Test {
            H3Pair.open().use { p ->
                val served =
                    async {
                        val w = p.server.acceptRequest().respond(205, Http3Headers.of("content-length" to "0"))
                        w.output.writeFully("not for a 205".encodeToByteArray())
                        w.finish()
                        val second = p.server.acceptRequest()
                        assertFailsWith<IllegalArgumentException> { second.respond(205, Http3Headers.of("content-length" to "13")) }
                    }
                val resp = p.client.request(get())
                assertEquals(205, resp.status)
                assertEquals(0, resp.body.readAllBytes().size)
                assertFailsWith<Http3Exception> { p.client.request(get()) }
                served.await()
            }
        }

    /**
     * RFC 9110 section 15.4.5: "A 304 response is terminated by the end of the header section; it cannot contain content or
     * trailers." What the application writes for one is dropped, never sent: the client reads an empty body.
     */
    @Test fun negative_a304ResponseCarriesNoContent() =
        h3Test {
            H3Pair.open().use { p ->
                val served =
                    async {
                        val w = p.server.acceptRequest().respond(304)
                        w.output.writeFully("not for a 304".encodeToByteArray())
                        w.finish()
                    }
                val resp = p.client.request(get())
                assertEquals(304, resp.status)
                assertEquals(0, resp.body.readAllBytes().size)
                served.await()
            }
        }

    /**
     * A response whose output was closed ends by itself, with its FIN; `finish()` after that has nothing left to do. The end
     * of the connection between the two (a client that has read it all and leaves) is no failure of the response.
     */
    @Test fun finishAfterTheContentEndedIsNoFailureOnceTheClientLeft() =
        h3Test {
            H3Pair.open().use { p ->
                val clientLeft = CompletableDeferred<Unit>()
                val served =
                    async {
                        val w = p.server.acceptRequest().respond(200)
                        w.output.writeFully("all of it".encodeToByteArray())
                        w.output.flushAndClose()
                        clientLeft.await()
                        w.finish()
                    }
                val resp = p.client.request(get())
                assertEquals("all of it", resp.body.readAllBytes().decodeToString())
                p.client.close()
                p.server.closed.await()
                clientLeft.complete(Unit)
                served.await()
            }
        }

    /** A response given up while its content waits for the client's window is cut at once, not once the client takes more. */
    @Test fun negative_aResponseGivenUpIsCutAtOnce() =
        h3Test {
            QuicPair.open().use { q ->
                val window = 4096L
                val (c, s) =
                    q.connect(
                        quicConfig {
                            flowControl {
                                initialStreamWindow = window
                                maxStreamWindow = window
                            }
                        },
                    )
                val server = Http3Connection.server(s)
                val st = rawGet(c)
                val w = server.acceptRequest().respond(200)
                w.output.writeFully(ByteArray(10_000))
                w.output.flush()
                st.receivedOffset!!.first { it == window }
                w.giveUp(CancellationException("given up"))
                withTimeout(10.seconds) { st.receivedFinalSize!!.await() } // nothing was read
                assertFailsWith<Throwable> { st.input.readAllBytes() }
                server.close()
            }
        }

    /**
     * Giving up a response that went out whole changes nothing, though the client does not have it yet: its datagrams are lost
     * until then, so a reset would take the place of the content sent again. The FIN went out with the closed output or with
     * `finish()` and trailers.
     */
    @Test fun aWholeResponseCannotBeGivenUp() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s)
                val serverAddr = s.paths.first().localAddress
                for (trailers in listOf(null, Http3Headers.of("x-end" to "1"))) {
                    val finSent = CompletableDeferred<Unit>()
                    server.session.afterResponseFinForTest = { finSent.complete(Unit) }
                    val st = rawGet(c)
                    val r = server.acceptRequest()
                    q.net.drop = { from, _, _ -> from == serverAddr }
                    val w = r.respond(200)
                    w.output.writeFully(ByteArray(1000))
                    if (trailers == null) w.output.flushAndClose() else w.finish(trailers)
                    withTimeout(10.seconds) { finSent.await() }
                    w.giveUp(CancellationException("given up"))
                    q.net.drop = null
                    assertTrue(st.input.readAllBytes().size > 1000, "trailers: $trailers")
                }
                server.session.afterResponseFinForTest = null
                server.close()
            }
        }

    private var raw: RawPeer? = null

    /** GET / on a stream of [c] that reads nothing by itself. */
    private suspend fun rawGet(c: QuicConnection): QuicStream {
        val peer = raw ?: RawPeer(c).also { it.openControl() }
        raw = peer
        val st = c.openBidi()
        st.output.writeFully(peer.headers(st.id, GET))
        st.output.flushAndClose()
        return st
    }

    /**
     * RFC 9110 section 15.2: "A client MUST be able to parse one or more 1xx responses received prior to a final response";
     * the client bounds them together by its SETTINGS_MAX_FIELD_SECTION_SIZE (RFC 9114 section 4.2.2 sizes). Interim
     * sections that add up to exactly that limit are within it.
     */
    @Test fun interimResponsesExactlyAtTheLimitAreRead() =
        h3Test {
            val perInterim = entrySize(":status", "103") + entrySize("link", "x".repeat(100))
            H3Pair.open(clientSettings = http3Settings { maxFieldSectionSize = 2 * perInterim }).use { p ->
                val served =
                    async {
                        val r = p.server.acceptRequest()
                        repeat(2) { r.sendInformational(103, Http3Headers.of("link" to "x".repeat(100))) }
                        r.respond(200).finish()
                    }
                var seen = 0
                val resp = p.client.request(http3Request("GET", "server.test", "/") { onInformational = { _, _ -> seen++ } })
                assertEquals(200, resp.status)
                assertEquals(2, seen)
                served.await()
            }
        }
}
