// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.h1

import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.setBody
import io.ktor.client.request.url
import io.ktor.http.ContentType
import io.ktor.http.Headers
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.content.ByteArrayContent
import io.ktor.http.content.OutgoingContent
import io.ktor.http.content.TextContent
import io.ktor.http.headersOf
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.availableForRead
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.readLineStrict
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.ktor.client.h3.H3Pool
import io.kuicksilver.ktor.client.requireSendable
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.io.readString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The Content-Length an HTTP/1.1 request goes out with when the application set the field itself (a gateway that copies the
 * fields of a request it received): `1*DIGIT` and the length of what is sent (RFC 9110 section 8.6).
 */
class H1ContentLengthTest {
    private fun request(
        lengths: List<String>,
        method: HttpMethod = HttpMethod.Post,
        body: Any? = null,
        path: String = "/",
    ): HttpRequestData =
        HttpRequestBuilder()
            .apply {
                url("http://127.0.0.1:8080$path")
                this.method = method
                body?.let { setBody(if (it is String) TextContent(it, ContentType.Text.Plain) else it) }
                for (l in lengths) headers.append(HttpHeaders.ContentLength, l)
            }.build()

    /** A streamed content of "hello" that says no length itself; [fields] are its own header fields. */
    private fun streamed(fields: Headers = Headers.Empty) =
        object : OutgoingContent.ReadChannelContent() {
            override val headers = fields

            override fun readFrom() = ByteReadChannel("hello".encodeToByteArray())
        }

    /** Bytes that say no length themselves. */
    private fun bytes() =
        object : OutgoingContent.ByteArrayContent() {
            override fun bytes() = "hello".encodeToByteArray()
        }

    private val noLengths =
        listOf("abc", "+5", "-5", "5.0", "0x5", "5, 6", "5 5", "", " ", ",", "\u0665", "99999999999999999999").map { listOf(it) } +
            listOf(listOf("5", "6"))

    /** The Content-Length lines of [r]'s head. */
    private suspend fun lengths(r: HttpRequestData): List<String> {
        val wire = ByteChannel()
        writeHeaders(r, wire, overProxy = false)
        wire.flushAndClose()
        return wire
            .readBuffer()
            .readString()
            .lines()
            .filter { it.startsWith("Content-Length:", ignoreCase = true) }
            .map { it.substringAfter(':').trim() }
    }

    /** The content-length [r] has over HTTP/2 and HTTP/3. */
    private fun h23(r: HttpRequestData): List<String> =
        H3Pool
            .headersOf(r, r.body)
            .fields
            .filter { it.first == "content-length" }
            .map { it.second }

    /**
     * RFC 9110 section 8.6: "a sender MUST NOT forward a message with a Content-Length header field value that is known to
     * be incorrect". A request without content says 0 where the method defines content ("a user agent normally sends
     * Content-Length in a POST request even when the value is 0"), and nothing where it does not.
     */
    @Test fun negative_aRequestWithoutContentNeverDeclaresAny() =
        runTest {
            for (given in listOf(listOf("12"), listOf("abc"), listOf(""), listOf("0"), emptyList())) {
                for (m in listOf(HttpMethod.Post, HttpMethod.Put, HttpMethod.Delete, HttpMethod.Patch)) {
                    assertEquals(listOf("0"), lengths(request(given, m)), "${m.value}, $given")
                }
                for (m in listOf(HttpMethod.Get, HttpMethod.Head, HttpMethod.Options)) {
                    assertEquals(emptyList(), lengths(request(given, m)), "${m.value}, $given")
                    assertTrue(h23(request(given, m)).all { it == "0" }, "HTTP/2 and HTTP/3, ${m.value}, $given")
                }
            }
        }

    /**
     * A server that frames requests by Content-Length and answers the first from its head: the next request on the same
     * connection arrives whole.
     */
    @Test fun negative_theRequestAfterOneWithoutContentArrivesWhole() =
        runTest {
            val first = request(listOf("12"), path = "/first")
            pooled(routeKeyOf(first.url, null)) {
                val lines = mutableListOf<String>()
                backgroundScope.launch {
                    while (true) {
                        lines += wire.toServer.readLineStrict() ?: break
                        var length = 0
                        while (true) {
                            val line = wire.toServer.readLineStrict() ?: break
                            if (line.isEmpty()) break
                            if (line.startsWith("Content-Length:")) length = line.substringAfter(':').trim().toInt()
                        }
                        wire.fromServer.writeStringUtf8("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                        wire.fromServer.flush()
                        if (length > 0) wire.toServer.readByteArray(length)
                    }
                }
                assertEquals(401, execute(first, coroutineContext).statusCode.value)
                val second = request(emptyList(), body = "hello", path = "/second")
                assertEquals(401, h1.execute(second, coroutineContext + call).statusCode.value)
                assertEquals(listOf("POST /first HTTP/1.1", "POST /second HTTP/1.1"), lines)
            }
        }

    /**
     * RFC 9110 section 8.6: "a sender MUST NOT forward a message with a Content-Length header field value that does not
     * match the ABNF above" (`1*DIGIT`). When only a field says the length of the content, the request's or the content's
     * own, one that is no such number, two lengths or one no body can have fails before anything is sent.
     */
    @Test fun negative_aLengthThatIsNoNumberIsRefused() =
        runTest {
            for (given in noLengths) {
                val own = Headers.build { given.forEach { append("content-length", it) } }
                for (r in listOf(request(given, body = streamed()), request(emptyList(), body = streamed(own)))) {
                    val wire = ByteChannel()
                    assertFailsWith<IllegalArgumentException>("$given") { writeHeaders(r, wire, overProxy = false) }
                    assertEquals(0, wire.availableForRead, "something was sent for $given")
                    assertFailsWith<IllegalArgumentException>("$given, HTTP/2 and HTTP/3") { h23(r) }
                    assertFailsWith<IllegalArgumentException>("$given, before any connection") { requireSendable(r) }
                }
            }
        }

    /**
     * A content whose length is known goes out with that length, whatever the fields say (a gateway that sends another text
     * than the one it received, next to the fields it received): the application's value would be "known to be incorrect"
     * (section 8.6). A wrapper's content is what is sent.
     */
    @Test fun negative_aKnownLengthIsTheOneDeclared() =
        runTest {
            val wrapped =
                object : OutgoingContent.ContentWrapper(TextContent("hello", ContentType.Text.Plain)) {
                    override val contentLength = 12L

                    override fun copy(delegate: OutgoingContent) = this
                }
            for (given in noLengths + listOf(listOf("12"), listOf("3"), listOf("0"), listOf("5"))) {
                for (body in listOf("hello", ByteArrayContent("hello".encodeToByteArray()), bytes(), wrapped)) {
                    val r = request(given, body = body)
                    requireSendable(r)
                    assertEquals(listOf("5"), lengths(r), "$given")
                    assertEquals(listOf("5"), h23(r), "$given, HTTP/2 and HTTP/3")
                }
            }
        }

    /** A length in the content's own fields goes before the request's field, over every protocol, and frames the content. */
    @Test fun negative_aLengthInTheContentsFieldsFramesIt() =
        runTest {
            val r = request(listOf("12"), body = streamed(headersOf("content-length", "5")))
            assertEquals(listOf("5"), lengths(r))
            assertEquals(listOf("5"), h23(r), "HTTP/2 and HTTP/3")
            assertEquals(null, chunkedTransferEncoding(r))
            val wire = ByteChannel()
            writeBody(r, wire, coroutineContext)
            wire.flushAndClose()
            assertEquals("hello", wire.readBuffer().readString())
            // it is held to that length, as to the request's
            val short = request(emptyList(), body = streamed(headersOf("content-length", "6")))
            assertFailsWith<IllegalStateException> { writeBody(short, ByteChannel(), coroutineContext) }
        }

    /**
     * The same decimal value repeated is that value once (section 8.6 lets a recipient "replace that invalid field value
     * with a single instance of the decimal value"), and goes out as plain digits.
     */
    @Test fun aRepeatedLengthGoesOutOnce() =
        runTest {
            for (given in listOf(listOf("5"), listOf("5, 5"), listOf("5", "5"), listOf(" 5\t"), listOf("005"))) {
                assertEquals(listOf("5"), lengths(request(given, body = streamed())), "$given")
                assertEquals(listOf("5"), h23(request(given, body = streamed())), "$given, HTTP/2 and HTTP/3")
            }
        }
}
