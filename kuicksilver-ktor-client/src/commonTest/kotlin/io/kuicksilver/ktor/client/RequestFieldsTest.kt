// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.setBody
import io.ktor.client.request.url
import io.ktor.http.ContentType
import io.ktor.http.HttpMethod
import io.ktor.http.content.OutgoingContent
import io.ktor.http.content.TextContent
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readBuffer
import io.kuicksilver.ktor.client.h1.ExpectationFailedKey
import io.kuicksilver.ktor.client.h1.writeHeaders
import io.kuicksilver.ktor.client.h3.H3Pool
import kotlinx.coroutines.test.runTest
import kotlinx.io.readString
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * The request fields the engine sends, for the same request over HTTP/1.1 (the head [writeHeaders] writes) and over
 * HTTP/2 and HTTP/3 (the field list `H3Pool.headersOf` makes for both). An application may spell a field name in any
 * case (RFC 9110 section 5.1: field names are case-insensitive), typically lower case when it copies the fields of an
 * HTTP/2 or HTTP/3 request it received.
 */
class RequestFieldsTest {
    private fun request(
        body: Any? = null,
        method: HttpMethod = HttpMethod.Post,
        block: HttpRequestBuilder.() -> Unit = {},
    ): HttpRequestData =
        HttpRequestBuilder()
            .apply {
                url("http://127.0.0.1:8080/")
                this.method = method
                body?.let { setBody(it) }
                block()
            }.build()

    /** A streamed body of 5 bytes that declares no length of its own. */
    private fun streamed() =
        object : OutgoingContent.ReadChannelContent() {
            override fun readFrom() = ByteReadChannel("hello".encodeToByteArray())
        }

    /** The field lines of the HTTP/1.1 head of [r], names in lower case. */
    private suspend fun h1(r: HttpRequestData): List<Pair<String, String>> {
        val wire = ByteChannel()
        writeHeaders(r, wire, overProxy = false)
        wire.flushAndClose()
        return wire
            .readBuffer()
            .readString()
            .substringBefore("\r\n\r\n")
            .lines()
            .drop(1)
            .map { it.substringBefore(':').lowercase() to it.substringAfter(':').trim() }
    }

    /** The regular fields of [r] over HTTP/2 and HTTP/3. */
    private fun h23(r: HttpRequestData): List<Pair<String, String>> = H3Pool.headersOf(r, r.body).fields

    private fun List<Pair<String, String>>.of(name: String) = filter { it.first == name }.map { it.second }

    /**
     * RFC 9110 section 5.3: "a sender MUST NOT generate multiple field lines with the same name in a message [...] unless
     * that field's definition allows multiple field line values to be recombined as a comma-separated list", and
     * Content-Length is no such field (section 8.6). Before, `content-length` in lower case went out next to the engine's
     * own Content-Length.
     */
    @Test fun negative_aLowerCaseContentLengthIsSentOnce() =
        runTest {
            for (name in listOf("content-length", "Content-Length", "CONTENT-LENGTH")) {
                val r = request(streamed()) { headers.append(name, "5") }
                assertEquals(listOf("5"), h1(r).of("content-length"), "HTTP/1.1, $name")
                assertEquals(listOf("5"), h23(r).of("content-length"), "HTTP/2 and HTTP/3, $name")
            }
        }

    /**
     * RFC 9112 section 6.2: "A sender MUST NOT send a Content-Length header field in any message that contains a
     * Transfer-Encoding header field." Before, both went out when the application spelled them in lower case.
     */
    @Test fun negative_aLowerCaseContentLengthNeverComesWithTransferEncoding() =
        runTest {
            for ((length, coding) in listOf("content-length" to "transfer-encoding", "Content-Length" to "Transfer-Encoding")) {
                val r =
                    request(streamed()) {
                        headers.append(length, "5")
                        headers.append(coding, "chunked")
                    }
                val head = h1(r)
                assertEquals(listOf("chunked"), head.of("transfer-encoding"), "$length: $head")
                assertEquals(emptyList(), head.of("content-length"), "$length: $head")
                // HTTP/2 and HTTP/3 have no transfer codings (RFC 9113 section 8.2.2, RFC 9114 section 4.2)
                assertEquals(emptyList(), h23(r).of("transfer-encoding"))
                assertEquals(listOf("5"), h23(r).of("content-length"))
            }
        }

    /** Content-Type is a singleton field too: the body's type and a lower-case field of the request made two. */
    @Test fun negative_aLowerCaseContentTypeIsSentOnce() =
        runTest {
            for (name in listOf("content-type", "Content-Type")) {
                val typed = request(TextContent("{}", ContentType.Application.Json)) { headers.append(name, "text/plain") }
                assertEquals(listOf("application/json"), h1(typed).of("content-type"), "HTTP/1.1, $name: the body's type")
                assertEquals(listOf("application/json"), h23(typed).of("content-type"), "HTTP/2 and HTTP/3, $name")
                val untyped = request(streamed()) { headers.append(name, "text/plain") }
                assertEquals(listOf("text/plain"), h1(untyped).of("content-type"), "HTTP/1.1, $name: the request's field")
                assertEquals(listOf("text/plain"), h23(untyped).of("content-type"), "HTTP/2 and HTTP/3, $name")
            }
        }

    /** One Expect line with a body, whatever the case of the application's field; before, `expect` came twice. */
    @Test fun negative_aLowerCaseExpectIsSentOnce() =
        runTest {
            for (name in listOf("expect", "Expect")) {
                val r = request(streamed()) { headers.append(name, "100-continue") }
                assertEquals(listOf("100-continue"), h1(r).of("expect"), "HTTP/1.1, $name")
                assertEquals(listOf("100-continue"), h23(r).of("expect"), "HTTP/2 and HTTP/3, $name")
            }
        }

    /**
     * RFC 9110 section 10.1.1: "A client MUST NOT generate a 100-continue expectation in a request that does not include
     * content." Over HTTP/1.1 the field was dropped (in its canonical spelling only); over HTTP/2 and HTTP/3 it went out.
     * The request sent again after a 417 carries none either ("SHOULD repeat that request without a 100-continue
     * expectation").
     */
    @Test fun negative_expectWithoutContentIsNotSent() =
        runTest {
            for (name in listOf("expect", "Expect")) {
                for (method in listOf(HttpMethod.Get, HttpMethod.Delete, HttpMethod.Post)) {
                    val r = request(method = method) { headers.append(name, "100-continue") }
                    assertEquals(emptyList(), h1(r).of("expect"), "HTTP/1.1, $name, ${method.value}")
                    assertEquals(emptyList(), h23(r).of("expect"), "HTTP/2 and HTTP/3, $name, ${method.value}")
                }
                val refused = request(streamed()) { headers.append(name, "100-continue") }
                refused.attributes.put(ExpectationFailedKey, Unit)
                assertEquals(emptyList(), h1(refused).of("expect"), "HTTP/1.1, $name, after a 417")
                assertEquals(emptyList(), h23(refused).of("expect"), "HTTP/2 and HTTP/3, $name, after a 417")
            }
        }
}
