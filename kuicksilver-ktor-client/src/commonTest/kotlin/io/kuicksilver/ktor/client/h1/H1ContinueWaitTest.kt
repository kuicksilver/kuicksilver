// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.h1

import io.ktor.client.plugins.timeout
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.header
import io.ktor.client.request.setBody
import io.ktor.client.request.url
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.content.OutgoingContent
import io.ktor.http.content.TextContent
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.availableForRead
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.readLineStrict
import io.ktor.utils.io.writeStringUtf8
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import kotlinx.io.readString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * How long the content of a request with `Expect: 100-continue` waits over HTTP/1.1, under virtual time: for a 100, for a
 * final response (it is then not sent), or 1 s, whatever else the server sends meanwhile. RFC 9110 section 10.1.1: "such a
 * client SHOULD NOT wait for an indefinite period before sending the content".
 */
@OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
class H1ContinueWaitTest {
    private val text = TextContent("abc", ContentType.Text.Plain)

    private fun bodies(): List<OutgoingContent> =
        listOf(
            text,
            object : OutgoingContent.WriteChannelContent() {
                override val contentLength: Long = 3

                override suspend fun writeTo(channel: ByteWriteChannel) = channel.writeStringUtf8("abc")
            },
        )

    private fun request(body: OutgoingContent): HttpRequestData =
        HttpRequestBuilder()
            .apply {
                url("http://127.0.0.1:8080/")
                method = HttpMethod.Put
                header(HttpHeaders.Expect, "100-continue")
                timeout { socketTimeoutMillis = 10_000 }
                setBody(body)
            }.build()

    /**
     * A server that reads the head, sends what [before] says, and answers 200 once it has the content; the virtual time at
     * which the content came.
     */
    private suspend fun TestScope.contentAt(
        body: OutgoingContent,
        after: String = "",
        before: suspend (suspend (String) -> Unit) -> Unit,
    ): Long {
        val started = currentTime
        var came = -1L
        pooled {
            val send: suspend (String) -> Unit = {
                wire.fromServer.writeStringUtf8(it)
                wire.fromServer.flush()
            }
            backgroundScope.launch {
                while (wire.toServer.readLineStrict()?.isNotEmpty() == true) continue
                launch { before(send) }
                assertEquals("abc", wire.toServer.readByteArray(3).decodeToString())
                came = currentTime - started
                send("${after}HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            }
            val r = execute(request(body), coroutineContext)
            assertEquals(200, r.statusCode.value)
            assertEquals("ok", (r.body as ByteReadChannel).readBuffer().readString())
            assertEquals(listOf(true), released, "a request answered in full keeps its connection")
        }.join()
        return came
    }

    /** An interim response that is no 100 answers nothing: the content still goes at 1 s. */
    @Test fun negative_anotherInterimResponseDoesNotHoldTheContent() =
        runTest {
            for (body in bodies()) {
                assertEquals(1_000, contentAt(body) { it("HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n") })
                assertEquals(1_000, contentAt(body) { it("HTTP/1.1 102 Processing\r\n\r\n") })
            }
        }

    /** Interim responses that keep coming do not start the wait again. */
    @Test fun negative_repeatedInterimResponsesDoNotExtendTheWait() =
        runTest {
            for (body in bodies()) {
                val at =
                    contentAt(body) { send ->
                        repeat(3) {
                            send("HTTP/1.1 103 Early Hints\r\n\r\n")
                            delay(300)
                        }
                    }
                assertEquals(1_000, at)
            }
        }

    /** The beginning of a head is no answer yet; the rest of it, after the content went, is read as its continuation. */
    @Test fun negative_theBeginningOfAHeadDoesNotHoldTheContent() =
        runTest {
            for (body in bodies()) {
                assertEquals(1_000, contentAt(body, after = "00 Continue\r\nX-A: b\r\n\r\n") { it("HTTP/1.1 1") })
                assertEquals(1_000, contentAt(body, after = "\n") { it("HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r") })
            }
        }

    /** A server that says nothing gets the content at 1 s, and one that says 100 gets it then, once. */
    @Test fun theContentGoesWithThe100OrAtOneSecond() =
        runTest {
            for (body in bodies()) {
                assertEquals(1_000, contentAt(body) { })
                assertEquals(0, contentAt(body) { it("HTTP/1.1 100 Continue\r\n\r\n") })
                val at =
                    contentAt(body) { send ->
                        send("HTTP/1.1 103 Early Hints\r\n\r\n")
                        delay(400)
                        send("HTTP/1.1 100 Continue\r\n\r\n")
                    }
                assertEquals(400, at)
                // the 100 comes after the content went at 1 s: skipped as any interim response
                val late =
                    contentAt(body, after = "HTTP/1.1 100 Continue\r\n\r\n") { }
                assertEquals(1_000, late)
            }
        }

    /** The 100 and the final head in one read: the 100 asked for the content, and the server reads it before it goes on. */
    @Test fun aFinalHeadBehindThe100InOneReadLeavesTheContentToBeSent() =
        runTest {
            for (body in bodies()) {
                pooled {
                    backgroundScope.launch {
                        while (wire.toServer.readLineStrict()?.isNotEmpty() == true) continue
                        wire.fromServer.writeStringUtf8(
                            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n",
                        )
                        wire.fromServer.flush()
                        wire.fromServer.writeStringUtf8(wire.toServer.readByteArray(3).decodeToString())
                        wire.fromServer.flush()
                    }
                    val r = execute(request(body), coroutineContext)
                    assertEquals(200, r.statusCode.value)
                    assertEquals("abc", (r.body as ByteReadChannel).readBuffer().readString())
                    assertEquals(0, currentTime, "it did not wait for the bound")
                }.join()
            }
        }

    /** A final response within the second is the answer: the content is never sent, and the connection closes. */
    @Test fun aFinalResponseWithinTheSecondSendsNoContent() =
        runTest {
            for (body in bodies()) {
                pooled {
                    backgroundScope.launch {
                        while (wire.toServer.readLineStrict()?.isNotEmpty() == true) continue
                        wire.fromServer.writeStringUtf8("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 401 Unauthor")
                        wire.fromServer.flush()
                        delay(900)
                        wire.fromServer.writeStringUtf8("ized\r\nContent-Length: 0\r\n\r\n")
                        wire.fromServer.flush()
                    }
                    val r = execute(request(body), coroutineContext)
                    assertEquals(401, r.statusCode.value)
                    assertEquals(0, (r.body as ByteReadChannel).readBuffer().size)
                    testScheduler.advanceTimeBy(5_000)
                    assertEquals(0, wire.toServer.availableForRead, "content was sent after the answer")
                    assertEquals(listOf(false), released)
                    assertTrue(conn.closed)
                }.join()
            }
        }

    /** A call cancelled during the wait sends no content and closes its connection, once. */
    @Test fun negative_aCallCancelledDuringTheWaitSendsNoContent() =
        runTest {
            for (interim in listOf("", "HTTP/1.1 103 Early Hints\r\n\r\n", "HTTP/1.1 1")) {
                pooled {
                    backgroundScope.launch {
                        while (wire.toServer.readLineStrict()?.isNotEmpty() == true) continue
                        wire.fromServer.writeStringUtf8(interim)
                        wire.fromServer.flush()
                    }
                    val exchange = launch { runCatching { execute(request(text), kotlin.coroutines.coroutineContext) } }
                    testScheduler.advanceTimeBy(500)
                    call.cancel()
                    exchange.join()
                    testScheduler.advanceTimeBy(5_000)
                    assertTrue(conn.closed, interim)
                    assertEquals(listOf(false), released, interim)
                }.join()
            }
        }
}
