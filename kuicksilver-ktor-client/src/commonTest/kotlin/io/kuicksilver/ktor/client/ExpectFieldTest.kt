// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client

import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.request.url
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpMethod
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.content.OutgoingContent
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeStringUtf8
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.ktor.client.h1.ExpectationFailedKey
import io.kuicksilver.ktor.client.h1.expectsContinue
import io.kuicksilver.ktor.client.h1.prepareFirstContact
import io.kuicksilver.ktor.client.h1.writeHeaders
import io.kuicksilver.ktor.client.h3.H3Pool
import io.kuicksilver.native.KslLoader
import kotlinx.coroutines.test.runTest
import kotlinx.io.readByteArray
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse

/**
 * The Expect field (RFC 9110 section 10.1.1): only its `100-continue` member, in any case, makes the body wait for the
 * answer and a 417 a reason to send the request again; that member goes out only with content and never on the repeat.
 * Any other expectation is the application's condition: it goes out as given, and a 417 to it is the call's answer.
 */
@OptIn(ExperimentalAtomicApi::class, InternalAPI::class, io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
class ExpectFieldTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    private fun request(
        expect: List<String>,
        body: String? = "abc",
        afterA417: Boolean = false,
        declared: String? = null,
        streamed: Boolean = false,
    ): HttpRequestData =
        HttpRequestBuilder()
            .apply {
                url("http://127.0.0.1:8080/")
                method = HttpMethod.Post
                expect.forEach { headers.append("Expect", it) }
                declared?.let { headers.append("Content-Length", it) }
                if (body != null && streamed) {
                    setBody(
                        object : OutgoingContent.WriteChannelContent() {
                            override suspend fun writeTo(channel: ByteWriteChannel) = channel.writeStringUtf8(body)
                        },
                    )
                } else if (body != null) {
                    setBody(
                        io.ktor.http.content
                            .ByteArrayContent(body.encodeToByteArray()),
                    )
                }
            }.build()
            .also { if (afterA417) it.attributes.put(ExpectationFailedKey, Unit) }

    /** The Expect lines HTTP/1.1 writes for [r]. */
    private suspend fun h1Lines(r: HttpRequestData): List<String> {
        val wire = ByteChannel()
        writeHeaders(r, wire, overProxy = false)
        wire.flushAndClose()
        return wire
            .readBuffer()
            .readByteArray()
            .decodeToString()
            .split("\r\n")
            .filter { it.startsWith("Expect:", ignoreCase = true) }
            .map { it.substringAfter(':').trim() }
    }

    /** The `expect` fields HTTP/2 and HTTP/3 send for [r]. */
    private fun hxFields(r: HttpRequestData): List<String> =
        H3Pool
            .headersOf(r)
            .fields
            .filter { it.first == "expect" }
            .map { it.second }

    private class Row(
        val name: String,
        val expect: List<String>,
        /** The body waits for the answer, and a 417 repeats the request. */
        val waits: Boolean,
        /** The field's elements as sent, on the first attempt and on the one after a 417. */
        val sent: List<String>,
        val repeated: List<String>,
        val body: String? = "abc",
    )

    private val rows =
        listOf(
            Row("the expectation", listOf("100-continue"), true, listOf("100-continue"), emptyList()),
            Row("in any case", listOf("100-Continue"), true, listOf("100-Continue"), emptyList()),
            Row("another expectation", listOf("x-guarantee"), false, listOf("x-guarantee"), listOf("x-guarantee")),
            Row("one with a value", listOf("x=\"100-continue\""), false, listOf("x=\"100-continue\""), listOf("x=\"100-continue\"")),
            Row(
                "one whose quoted value holds a comma and the name",
                listOf("x=\"a, 100-continue, \\\"b\"; p=1"),
                false,
                listOf("x=\"a, 100-continue, \\\"b\"; p=1"),
                listOf("x=\"a, 100-continue, \\\"b\"; p=1"),
            ),
            Row(
                "a quoted string that never ends",
                listOf("x=\"a, 100-continue"),
                false,
                listOf("x=\"a, 100-continue"),
                listOf("x=\"a, 100-continue"),
            ),
            Row("empty members", listOf(", 100-continue ,,"), true, listOf(", 100-continue ,,"), emptyList()),
            Row("a longer name", listOf("100-continue-x"), false, listOf("100-continue-x"), listOf("100-continue-x")),
            Row(
                "both in one line",
                listOf("x-guarantee , 100-continue"),
                true,
                listOf("x-guarantee , 100-continue"),
                listOf("x-guarantee"),
            ),
            Row(
                "both in two lines",
                listOf("x-guarantee", "100-continue"),
                true,
                listOf("x-guarantee,100-continue"),
                listOf("x-guarantee"),
            ),
            Row("the expectation without content", listOf("100-continue"), false, emptyList(), emptyList(), body = null),
            Row("the expectation with an empty content", listOf("100-continue"), false, emptyList(), emptyList(), body = ""),
            Row("another without content", listOf("x-guarantee"), false, listOf("x-guarantee"), listOf("x-guarantee"), body = null),
            Row(
                "both without content",
                listOf("100-continue, x-guarantee"),
                false,
                listOf("x-guarantee"),
                listOf("x-guarantee"),
                body = null,
            ),
        )

    @Test fun negative_onlyTheContinueExpectationIsWaitedForAndDropped() =
        runTest {
            for (row in rows) {
                val first = request(row.expect, row.body)
                val again = request(row.expect, row.body, afterA417 = true)
                assertEquals(row.waits, expectsContinue(first), "${row.name}: waits")
                assertFalse(expectsContinue(again), "${row.name}: the repeat waits for nothing")
                assertEquals(row.sent, h1Lines(first), "${row.name}: HTTP/1.1")
                assertEquals(row.sent, hxFields(first), "${row.name}: HTTP/2 and HTTP/3")
                assertEquals(row.repeated, h1Lines(again), "${row.name}: HTTP/1.1, repeated")
                assertEquals(row.repeated, hxFields(again), "${row.name}: HTTP/2 and HTTP/3, repeated")
            }
        }

    /**
     * A body of unknown length: whether it is empty shows once it was read for its Content-Length, for a server not known to
     * handle HTTP/1.1 (RFC 9112 section 6.1), or when the application declared that it is.
     */
    @Test fun negative_aStreamedBodyKnownToBeEmptyExpectsNoContinue() =
        runTest {
            for ((body, waits) in listOf("" to false, "abc" to true)) {
                val r = request(listOf("x-guarantee, 100-continue"), body, streamed = true)
                assertEquals(true, expectsContinue(r), "'$body', not read yet")
                prepareFirstContact(r, 60_000)
                assertEquals(waits, expectsContinue(r), "'$body', read")
                val sent = listOf(if (waits) "x-guarantee, 100-continue" else "x-guarantee")
                assertEquals(sent, h1Lines(r), "'$body', read: HTTP/1.1")
                assertEquals(sent, hxFields(r), "'$body', read: HTTP/2 and HTTP/3")
            }
            for ((declared, waits) in listOf("0" to false, "00" to false, "3" to true)) {
                val r = request(listOf("100-continue"), "", declared = declared, streamed = true)
                assertEquals(waits, expectsContinue(r), "declared $declared")
                assertEquals(if (waits) listOf("100-continue") else emptyList(), h1Lines(r), "declared $declared: HTTP/1.1")
                assertEquals(if (waits) listOf("100-continue") else emptyList(), hxFields(r), "declared $declared: HTTP/2 and HTTP/3")
            }
        }

    /** One call with `Expect: x-guarantee` to a server that answers every request 417 once it has the whole body. */
    private suspend fun guarantee(
        discovery: Http3Discovery?,
        url: String,
        version: HttpProtocolVersion,
    ) = testClient(discovery).use { c ->
        val r =
            c.post(url) {
                header("Expect", "x-guarantee")
                setBody("abc")
            }
        assertEquals(version, r.version)
        assertEquals(417, r.status.value, "the call's answer")
        assertEquals("no", r.bodyAsText())
        assertEquals(1, r.kuicksilverDiagnostics?.attempts, "one attempt")
    }

    @Test fun negative_h1A417ToAnotherExpectationIsTheAnswer() =
        clientTest {
            val requests = AtomicInt(0)
            tlsH1WithSilentUdp(silentUdp = false, handler = { _, input, output ->
                input.readRequestHead()
                requests.fetchAndAdd(1)
                assertEquals("abc", input.readByteArray(3).decodeToString())
                output.writeStringUtf8("HTTP/1.1 417 Expectation Failed\r\nContent-Length: 2\r\n\r\nno")
                output.flush()
                input.awaitContent() // until the client closes
            }) { port -> guarantee(null, "https://127.0.0.1:$port/", HttpProtocolVersion.HTTP_1_1) }
            assertEquals(1, requests.load(), "the request went out once")
        }

    @Test fun negative_h2A417ToAnotherExpectationIsTheAnswer() =
        clientTest {
            val requests = AtomicInt(0)
            tlsH2WithSilentUdp(onRequest = { _, r ->
                requests.fetchAndAdd(1)
                assertEquals(
                    "abc",
                    r.body
                        .readBuffer()
                        .readByteArray()
                        .decodeToString(),
                )
                r.respond(417, emptyList())
                r.sendBody(ByteReadChannel("no"))
            }) { port, _ -> guarantee(null, "https://127.0.0.1:$port/", HttpProtocolVersion.HTTP_2_0) }
            assertEquals(1, requests.load(), "the request went out once")
        }

    @Test fun negative_h3A417ToAnotherExpectationIsTheAnswer() =
        h3Test {
            val requests = AtomicInt(0)
            RawH3Server.run(onRequest = { _, r ->
                requests.fetchAndAdd(1)
                assertEquals(
                    "abc",
                    r.body
                        .readBuffer()
                        .readByteArray()
                        .decodeToString(),
                )
                val w = r.respond(417, Http3Headers.Empty)
                w.output.writeStringUtf8("no")
                w.finish()
            }) { server -> guarantee(Http3Discovery.H3Only, "https://127.0.0.1:${server.port}/", HttpProtocolVersion.HTTP_3_0) }
            assertEquals(1, requests.load(), "the request went out once")
        }
}
