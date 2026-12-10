// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.engineinterop

import io.ktor.client.HttpClient
import io.ktor.client.plugins.HttpRequestTimeoutException
import io.ktor.client.plugins.timeout
import io.ktor.client.request.get
import io.ktor.client.request.head
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.prepareGet
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsBytes
import io.ktor.client.statement.bodyAsChannel
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.OutgoingContent
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readFully
import io.ktor.utils.io.toByteArray
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.TestInstance
import java.security.MessageDigest
import java.util.UUID
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/**
 * HTTP semantics between one Ktor client engine and one Ktor server engine, at least one of them Kuicksilver's, over one
 * wire protocol (cleartext HTTP/1.1, HTTP/1.1 or HTTP/2 over TLS, HTTP/3). Each subclass is one pair; every test asserts
 * what RFC 9110 (semantics), RFC 9112 (HTTP/1.1), RFC 9113 (HTTP/2) or RFC 9114 (HTTP/3) require of both ends.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
internal abstract class HttpPairSuite(
    private val serverEngine: ServerEngine,
    private val clientEngine: ClientEngine,
    private val wire: Wire,
) {
    enum class Wire(
        val version: HttpProtocolVersion,
    ) {
        H1Clear(HttpProtocolVersion.HTTP_1_1),
        H1Tls(HttpProtocolVersion.HTTP_1_1),
        H2(HttpProtocolVersion.HTTP_2_0),
        H3(HttpProtocolVersion.HTTP_3_0),
    }

    protected lateinit var server: RunningServer
    protected lateinit var client: HttpClient

    protected open fun start(): RunningServer =
        startServer(serverEngine, tls = wire != Wire.H1Clear, http2 = wire == Wire.H2, http3 = wire == Wire.H3)

    protected open fun newClient(): HttpClient = ktorClient(clientEngine, http2 = wire == Wire.H2, h3Only = wire == Wire.H3)

    @BeforeAll fun startPair() {
        server = start()
        client = newClient()
    }

    @AfterAll fun stopPair() {
        client.close()
        server.close()
    }

    private fun sha256(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b)

    /** The protocol ALPN (or the scheme) chose is the one this pair is about: HTTP/2 needs `h2` from both ends (RFC 9113 section 3.2). */
    @Test fun protocolIsNegotiated() =
        interopTest {
            val r = client.get(server.url("/hello"))
            assertEquals(HttpStatusCode.OK, r.status)
            assertEquals("hello", r.bodyAsText())
            assertEquals(wire.version, r.version, "the protocol of the response")
        }

    @Test fun postEmptyBody() =
        interopTest {
            val r = client.post(server.url("/echo")) { setBody(ByteArray(0)) }
            assertEquals(HttpStatusCode.OK, r.status)
            assertEquals("0", r.headers["x-received-length"])
            assertEquals(0, r.bodyAsBytes().size)
        }

    @Test fun postSmallBody() =
        interopTest {
            val r = client.post(server.url("/echo")) { setBody("small body".encodeToByteArray()) }
            assertEquals("small body", r.bodyAsText())
        }

    /** A 1 MiB body each way, with its length known up front (Content-Length over HTTP/1.1). */
    @Test fun post1MiB() =
        interopTest {
            val body = Random(1).nextBytes(1 shl 20)
            val r = client.post(server.url("/echo")) { setBody(body) }
            assertEquals((1 shl 20).toString(), r.headers["x-received-length"])
            assertContentEquals(sha256(body), sha256(r.bodyAsBytes()))
        }

    /** A request body of unknown length, written in pieces (chunked over HTTP/1.1, RFC 9112 section 7.1). */
    @Test fun postStreamingBody() =
        interopTest {
            val body = Random(2).nextBytes(256 * 1024)
            val r =
                client.post(server.url("/echo")) {
                    setBody(
                        object : OutgoingContent.WriteChannelContent() {
                            override suspend fun writeTo(channel: ByteWriteChannel) {
                                for (off in body.indices step 4096) {
                                    channel.writeFully(body, off, off + 4096)
                                    channel.flush()
                                }
                            }
                        },
                    )
                }
            assertEquals(body.size.toString(), r.headers["x-received-length"])
            assertContentEquals(sha256(body), sha256(r.bodyAsBytes()))
        }

    /** A response of unknown length written in 4 KiB pieces. */
    @Test fun streamingResponse() =
        interopTest {
            val r = client.get(server.url("/chunked/300000"))
            assertEquals(HttpStatusCode.OK, r.status)
            assertContentEquals(pattern(300_000), r.bodyAsBytes())
        }

    /** A response with Content-Length: the body is exactly that long. */
    @Test fun fixedLengthResponse() =
        interopTest {
            val r = client.get(server.url("/bytes/100000"))
            assertEquals("100000", r.headers[HttpHeaders.ContentLength])
            assertContentEquals(pattern(100_000), r.bodyAsBytes())
        }

    /**
     * 50 request fields and one of 2 KiB reach the application, and 100 response fields reach the client; the request's
     * field section stays below 8 KiB as RFC 9113 section 6.5.2 counts it (32 octets per field line on top), the limit
     * Netty announces. Field values keep their inner spaces, quotes, commas and semicolons, and lose the optional
     * whitespace around them (RFC 9110 section 5.5: "a field value does not include leading or trailing whitespace").
     */
    @Test fun manyAndLargeHeaders() =
        interopTest {
            val big = "b".repeat(2048)
            val r =
                client.get(server.url("/headers")) {
                    repeat(50) { header("x-h-%03d".format(it), "v$it") }
                    header("x-big", big)
                    header("x-punct", "a \"quoted, value\"; q=0.5, b")
                    header("x-ows", "  padded value\t ")
                }
            val lines = r.bodyAsText().lines()
            assertEquals(53, lines.size, "the request fields the application saw: $lines")
            assertTrue("x-big: $big" in lines)
            assertTrue("x-punct: a \"quoted, value\"; q=0.5, b" in lines, "$lines")
            assertTrue("x-ows: padded value" in lines, "$lines")
            assertTrue("x-h-049: v49" in lines)
            val many = client.get(server.url("/many-headers?n=100&size=40"))
            assertEquals(100, many.headers.names().count { it.lowercase().startsWith("x-r-") })
            assertEquals("v".repeat(40), many.headers["x-r-042"])
        }

    /** UTF-8 in the target, percent-encoded (RFC 3986 section 2.1), arrives decoded in path and query alike. */
    @Test fun percentEncodedUtf8Target() =
        interopTest {
            val r = client.get(server.url("/utf8/%D0%BF%D1%80%D0%B8%D0%B2%D0%B5%D1%82?q=%E2%9C%93%20ok"))
            assertEquals("привет|✓ ok", r.bodyAsText())
        }

    /** RFC 9110 section 15.3.5: a 204 response cannot contain content; section 15.5.5: 404 can. */
    @Test fun statusCodes() =
        interopTest {
            val noContent = client.get(server.url("/status/204"))
            assertEquals(HttpStatusCode.NoContent, noContent.status)
            assertEquals(0, noContent.bodyAsBytes().size)
            for (code in listOf(200, 201, 400, 404, 418, 500, 503)) {
                val r = client.get(server.url("/status/$code"))
                assertEquals(code, r.status.value)
                assertEquals("status $code", r.bodyAsText())
            }
            // the connection is still usable after a 204 that had no body to delimit
            assertEquals("hello", client.get(server.url("/hello")).bodyAsText())
        }

    /**
     * RFC 9110 section 9.3.2: a HEAD response is a GET response without content, and its Content-Length is the one the
     * GET would have had (section 8.6). The next request on the connection is not confused by the missing body.
     */
    @Test fun headHasNoContent() =
        interopTest {
            val r = client.head(server.url("/bytes/1000"))
            assertEquals(HttpStatusCode.OK, r.status)
            assertEquals("1000", r.headers[HttpHeaders.ContentLength])
            assertEquals(0, r.bodyAsBytes().size)
            assertContentEquals(pattern(1000), client.get(server.url("/bytes/1000")).bodyAsBytes())
        }

    /**
     * RFC 9110 section 13.1.2 and 15.4.5: a matching If-None-Match gets 304 without content, with the ETag a 200 would
     * have carried; the connection then carries the next request.
     */
    @Test fun conditionalGetIs304() =
        interopTest {
            val first = client.get(server.url("/etag"))
            assertEquals("\"v1\"", first.headers[HttpHeaders.ETag])
            val r = client.get(server.url("/etag")) { header(HttpHeaders.IfNoneMatch, "\"v1\"") }
            assertEquals(HttpStatusCode.NotModified, r.status)
            assertEquals("\"v1\"", r.headers[HttpHeaders.ETag])
            assertEquals(0, r.bodyAsBytes().size)
            assertEquals("hello", client.get(server.url("/hello")).bodyAsText())
        }

    /**
     * `Expect: 100-continue` with a body (RFC 9110 section 10.1.1): the server answers 100 or the final status, the
     * client sends the body, and the echo is complete. HTTP/2 and HTTP/3 carry the same field.
     */
    @Test fun expectContinue() =
        interopTest {
            val body = Random(3).nextBytes(64 * 1024)
            val r =
                client.post(server.url("/echo")) {
                    header(HttpHeaders.Expect, "100-continue")
                    setBody(body)
                }
            assertEquals(HttpStatusCode.OK, r.status)
            assertContentEquals(body, r.bodyAsBytes())
        }

    /**
     * Sequential requests reuse one connection (HTTP/1.1 persistence, RFC 9112 section 9.3; one HTTP/2 or HTTP/3
     * connection per origin): the server sees the same client port every time.
     */
    @Test open fun connectionReuse() =
        interopTest {
            val peers = (1..5).map { client.get(server.url("/peer")).bodyAsText() }.toSet()
            assertEquals(1, peers.size, "the client ports the server saw: $peers")
        }

    /** 32 requests at once: streams of one connection over HTTP/2 and HTTP/3, pooled connections over HTTP/1.1. */
    @Test fun concurrentRequests() =
        interopTest {
            val all =
                coroutineScope {
                    (0 until 32).map { i -> async { client.get(server.url("/bytes/${1000 + i}")).bodyAsBytes().size } }.awaitAll()
                }
            assertEquals((0 until 32).map { 1000 + it }, all)
        }

    /**
     * The client abandons a response mid-body (RFC 9113 section 8.7, RFC 9114 section 4.1.1: a stream reset; HTTP/1.1: the
     * connection closes, RFC 9112 section 9.6): the server's write fails instead of running to the end, and the client's
     * next request works.
     */
    @Test open fun cancelMidBody() =
        interopTest {
            val id = UUID.randomUUID().toString()
            val hold = server.probe.hold(id)
            client.prepareGet(server.url("/endless/$id")).execute { r ->
                val ch = r.bodyAsChannel()
                val buf = ByteArray(64 * 1024)
                var read = 0
                while (read < 256 * 1024) {
                    val n = ch.readAvailable(buf, 0, buf.size)
                    check(n > 0) { "the endless body ended after $read bytes" }
                    read += n
                }
            }
            val cause = withTimeout(20.seconds) { hold.aborted.await() }
            assertTrue(cause !is WrittenToTheEnd, "the server wrote the whole response")
            assertEquals("hello", client.get(server.url("/hello")).bodyAsText())
        }

    /**
     * A request timeout while the body is still arriving (the response stalls after its first piece) fails the call with
     * Ktor's HttpRequestTimeoutException; once the server writes on, its write sees the abort (a stream reset, or the
     * connection closed), and the client goes on.
     */
    @Test open fun requestTimeoutMidBody() =
        interopTest {
            val id = UUID.randomUUID().toString()
            val hold = server.probe.hold(id)
            val e =
                runCatching {
                    client
                        .get(
                            server.url("/stall/$id"),
                        ) { timeout { requestTimeoutMillis = 1_000 } }
                        .bodyAsText()
                }.exceptionOrNull()
            assertTrue(generateSequence(e) { it.cause }.any { it is HttpRequestTimeoutException }, "the call ended with $e")
            assertTrue(hold.entered.isCompleted, "the handler started")
            hold.release.complete(Unit)
            val cause = withTimeout(20.seconds) { hold.aborted.await() }
            assertTrue(cause !is WrittenToTheEnd, "the server wrote the whole response")
            assertEquals("hello", client.get(server.url("/hello")).bodyAsText())
        }

    /**
     * Graceful stop with a request in flight (RFC 9113 section 6.8 and RFC 9114 section 5.2: GOAWAY lets streams already
     * accepted complete; HTTP/1.1: the response in progress completes, RFC 9112 section 9.6): the stop starts once the
     * response's first piece reached the client, the rest is released only once the server is stopping, and the client
     * receives all of it.
     *
     * Ktor's Netty engine does not always finish such a response: now and then it sends nothing more and closes the
     * connection without close_notify at the end of its grace period, or resets the stream (OkHttp, the JDK's client and
     * ours all see it, about one run in thirty on a loaded host). Against Netty an attempt the server cut short that way
     * is tried again on a new server, up to [NETTY_STOP_ATTEMPTS] times, and one must complete; any other end of the call,
     * a wrong body or a hang fails at once. Every other server must complete the first attempt.
     */
    @Test open fun gracefulStopCompletesTheRequestInFlight() =
        interopTest {
            val attempts = if (serverEngine == ServerEngine.Netty) NETTY_STOP_ATTEMPTS else 1
            val cutShort = ArrayList<Throwable>()
            repeat(attempts) {
                val e = gracefulStopAttempt() ?: return@interopTest
                assertTrue(serverEngine == ServerEngine.Netty && cutShortByTheServer(e), "the call ended with $e")
                cutShort += e
            }
            throw AssertionError("Netty cut the response short in all $attempts attempts: $cutShort")
        }

    /** One graceful stop with a request in flight; null when the client received the whole response, else why not. */
    private suspend fun gracefulStopAttempt(): Throwable? {
        val s = start()
        val c = newClient()
        try {
            assertEquals("hello", c.get(s.url("/hello")).bodyAsText())
            val id = UUID.randomUUID().toString()
            val hold = s.probe.hold(id)
            val failure =
                coroutineScope {
                    // the response is in flight once its head and first piece reached the client: the stop starts only
                    // then, not as soon as the handler started (Ktor's Netty engine may not have sent any of the
                    // response yet, and an HTTP/1.1 call cut short before its head is retried on a new connection that
                    // the stopped server refuses)
                    val firstPiece = CompletableDeferred<Unit>()
                    val call =
                        async {
                            runCatching {
                                c.prepareGet(s.url("/hold/$id")).execute { r ->
                                    val ch = r.bodyAsChannel()
                                    val first = ByteArray("first;".length)
                                    ch.readFully(first)
                                    firstPiece.complete(Unit)
                                    (first + ch.toByteArray()).decodeToString()
                                }
                            }
                        }
                    hold.entered.await()
                    kotlinx.coroutines.selects.select {
                        firstPiece.onAwait {}
                        call.onAwait { r -> throw AssertionError("the call ended before the first piece arrived: $r") }
                    }
                    // Ktor's Netty and CIO engines wait out the whole grace period (Netty's quiet period): a short one
                    val stopped = TimeSource.Monotonic.markNow()
                    val stop = launch { s.stop(3_000, 6_000) }
                    s.probe.stopping.await()
                    hold.release.complete(Unit)
                    val r = call.await()
                    r.getOrNull()?.let { assertEquals("first;second", it) }
                    // ours ends once its last call has: no wait for idle clients; Ktor's Netty and CIO engines wait out
                    // the grace period (3 s). Measured from the stop's start, the bound tells the two apart with room for
                    // a loaded machine: a stop that takes tens of milliseconds against one that takes the 3 s
                    withTimeout(5.seconds) { stop.join() }
                    if (serverEngine == ServerEngine.Kuicksilver) {
                        val took = stopped.elapsedNow()
                        assertTrue(took < 2_500.milliseconds, "the stop waited $took, as for the grace period")
                    }
                    r.exceptionOrNull()
                }
            val after = runCatching { c.get(s.url("/hello")) }
            assertTrue(after.isFailure, "a request after the stop got ${after.getOrNull()?.status}")
            return failure
        } finally {
            c.close()
            s.close()
        }
    }

    /**
     * The server ended the response early: the connection closed without close_notify (our TLS reports truncation, RFC
     * 8446 section 6.1), or the server reset the stream (a reset our client made itself is never retried).
     */
    private fun cutShortByTheServer(e: Throwable): Boolean =
        generateSequence(e) { it.cause }.any {
            (it is io.kuicksilver.tls.TlsException.Protocol && "truncation" in it.message.orEmpty()) ||
                (it is io.kuicksilver.http2.runtime.Http2Exception.StreamReset && it.byPeer)
        }

    /** A server whose certificate does not chain to the client's anchors is refused: the call fails in TLS, no response. */
    @Test fun negative_untrustedServerIsRefused() =
        interopTest {
            if (wire == Wire.H1Clear) return@interopTest
            val c = ktorClient(clientEngine, http2 = wire == Wire.H2, h3Only = wire == Wire.H3, otherCa = true)
            try {
                val r = runCatching { c.get(server.url("/hello")) }
                val e = r.exceptionOrNull()
                assertNotNull(e, "got ${r.getOrNull()?.status} from a server the client does not trust")
                // a TLS failure (the JDK's, OkHttp's or ours), not some other end of the call
                assertTrue(
                    generateSequence(e) { it.cause }.any {
                        it is javax.net.ssl.SSLException || it is java.security.cert.CertificateException ||
                            it is io.kuicksilver.tls.TlsException
                    },
                    "the call failed with $e",
                )
            } finally {
                c.close()
            }
        }
}

/** How many graceful stops a Netty pair may try before one must complete (see gracefulStopCompletesTheRequestInFlight). */
private const val NETTY_STOP_ATTEMPTS = 3
