// Copyright 2014-2026 JetBrains s.r.o and contributors. Use of this source code is governed by the Apache 2.0 license.
// Modifications Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
// Vendored from Ktor 3.6.3 ktor-server/ktor-server-test-suites/jvm/src/io/ktor/server/testing/suites/Http1SpecFramingTestSuite.kt, adapted:
// an exchange that neither ends nor closes fails instead of counting as a rejection, an empty line before a request is
// ignored, a handler may start before its body proves malformed but never gets that body (Ktor's test wants no start, which a
// server that streams bodies cannot promise), and the tests of the CONNECT and Upgrade exemptions of Netty's validator are left out. Three expectations are
// Netty's rather than the RFCs': a chunk size with 16 leading zeros and an empty element after `chunked` are valid (RFC 9112
// section 7.1, RFC 9110 section 5.6.1.2), and a Content-Length of more than 18 digits gets 413, not 400.
package io.kuicksilver.ktor.server.contract

import io.ktor.server.engine.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * Engine-agnostic tests of HTTP/1.1 message framing (RFC 9112): valid framings must be accepted and
 * malformed ones rejected, including when requests are pipelined or split across several packets.
 */
abstract class Http1SpecFramingTestSuite<TEngine : ApplicationEngine, TConfiguration : ApplicationEngine.Configuration>(
    hostFactory: ApplicationEngineFactory<TEngine, TConfiguration>,
) : EngineTestBase<TEngine, TConfiguration>(hostFactory) {
    private fun Route.specRouting() {
        post("/") {
            call.respondText("received:" + call.receiveText())
        }
        get("/") {
            call.respondText("ok")
        }
    }

    /** Writes each of [chunks] separately (with a pause between them) and reads until EOF, which every exchange here ends with. */
    private fun exchange(
        vararg chunks: String,
        readTimeout: Int = 20_000,
    ): String {
        Socket().use { socket ->
            socket.tcpNoDelay = true
            socket.soTimeout = readTimeout
            socket.connect(InetSocketAddress("127.0.0.1", port))
            try {
                val output = socket.getOutputStream()
                chunks.forEachIndexed { i, chunk ->
                    if (i > 0) Thread.sleep(5)
                    output.write(chunk.toByteArray(Charsets.ISO_8859_1))
                    output.flush()
                }
            } catch (_: IOException) {
                // the server may have already rejected and closed
            }
            val received = StringBuilder()
            val buffer = ByteArray(4096)
            try {
                while (true) {
                    val read = socket.getInputStream().read(buffer)
                    if (read == -1) break
                    received.append(String(buffer, 0, read, Charsets.ISO_8859_1))
                }
            } catch (_: SocketTimeoutException) {
                fail("neither answered in full nor closed within $readTimeout ms; read so far: '$received'")
            } catch (_: IOException) {
                // reset
            }
            return received.toString()
        }
    }

    private fun String.count(sub: String) = windowed(sub.length).count { it == sub }

    private fun head(
        headers: String,
        method: String = "POST",
        target: String = "/",
    ) = "$method $target HTTP/1.1\r\nHost: localhost\r\n$headers\r\n"

    private fun assertAccepted(
        response: String,
        expectedBody: String,
    ) {
        assertTrue(response.startsWith("HTTP/1.1 200"), response)
        assertTrue(response.contains(expectedBody), response)
    }

    private fun assertRejectedWith400(response: String) {
        assertTrue(response.isEmpty() || response.startsWith("HTTP/1.1 400"), response)
    }

    @Test
    fun pipelinedContentLengthRequests() =
        runTest {
            createAndStartServer { specRouting() }
            val request = head("Content-Length: 5\r\n") + "hello"
            val response =
                exchange(request + request + request.replace("hello", "world") + head("Connection: close\r\n", "GET"))
            assertEquals(4, response.count("HTTP/1.1 200"), response)
            assertTrue(response.contains("received:world"), response)
        }

    @Test
    fun pipelinedChunkedRequests() =
        runTest {
            createAndStartServer { specRouting() }
            val request = head("Transfer-Encoding: chunked\r\n") + "3\r\nabc\r\n0\r\n\r\n"
            val response = exchange(request + request + head("Connection: close\r\n", "GET"))
            assertEquals(3, response.count("HTTP/1.1 200"), response)
            assertEquals(2, response.count("received:abc"), response)
        }

    @Test
    fun chunkedFollowedByContentLengthRequest() =
        runTest {
            createAndStartServer { specRouting() }
            val response =
                exchange(
                    head("Transfer-Encoding: chunked\r\n") + "2\r\nab\r\n0\r\n\r\n" +
                        head("Content-Length: 2\r\nConnection: close\r\n") + "cd",
                )
            assertEquals(2, response.count("HTTP/1.1 200"), response)
            assertTrue(response.contains("received:ab") && response.contains("received:cd"), response)
        }

    @Test
    fun requestSplitByteByByte() =
        runTest {
            createAndStartServer { specRouting() }
            val raw = head("Transfer-Encoding: chunked\r\nConnection: close\r\n") + "5;a=b\r\nhello\r\n0\r\n\r\n"
            val response = exchange(*raw.map { it.toString() }.toTypedArray())
            assertAccepted(response, "received:hello")
        }

    @Test
    fun splitBodyAcrossPackets() =
        runTest {
            createAndStartServer { specRouting() }
            val response =
                exchange(
                    head("Content-Length: 10\r\nConnection: close\r\n") + "01234",
                    "56789",
                )
            assertAccepted(response, "received:0123456789")
        }

    @Test
    fun chunkedWithTrailers() =
        runTest {
            createAndStartServer { specRouting() }
            val response =
                exchange(
                    head("Transfer-Encoding: chunked\r\nConnection: close\r\n") +
                        "5\r\nhello\r\n0\r\nX-Trailer: value\r\nX-Other: 1\r\n\r\n",
                )
            assertAccepted(response, "received:hello")
        }

    @Test
    fun chunkedTrailerWithObsFoldRejected() =
        runTest {
            createAndStartServer { specRouting() }
            val response =
                exchange(
                    head("Transfer-Encoding: chunked\r\nConnection: close\r\n") +
                        "5\r\nhello\r\n0\r\nX-Trailer: a\r\n b\r\n\r\n",
                )
            assertRejectedWith400(response)
        }

    @Test
    fun chunkedTrailerBareLFRejected() =
        runTest {
            createAndStartServer { specRouting() }
            val response =
                exchange(
                    head("Transfer-Encoding: chunked\r\nConnection: close\r\n") +
                        "5\r\nhello\r\n0\r\nX-Trailer: a\n\r\n",
                )
            assertRejectedWith400(response)
        }

    @Test
    fun chunkedTrailerBareCRRejected() =
        runTest {
            createAndStartServer { specRouting() }
            val response =
                exchange(
                    head("Transfer-Encoding: chunked\r\nConnection: close\r\n") +
                        "5\r\nhello\r\n0\r\nX-Trailer: a\rb\r\n\r\n",
                )
            assertRejectedWith400(response)
        }

    @Test
    fun chunkedTrailerDoubleCRRejected() =
        runTest {
            createAndStartServer { specRouting() }
            val response =
                exchange(
                    head("Transfer-Encoding: chunked\r\nConnection: close\r\n") +
                        "5\r\nhello\r\n0\r\nX-Trailer: a\r\r\n\r\n",
                )
            assertRejectedWith400(response)
        }

    @Test
    fun chunkExtensionsVariants() =
        runTest {
            createAndStartServer { specRouting() }
            val extensions =
                listOf(
                    "5;a",
                    "5;a=b",
                    "5;a=b;c=d",
                    "5;a;b",
                    "5;a=\"quoted value\"",
                    "5;a=\"esc\\\"aped\";b=c",
                    "5;a=\"tab\there\"",
                    "5;!#\$%&'*+-.^_`|~=tok",
                )
            for (ext in extensions) {
                val response =
                    exchange(
                        head("Transfer-Encoding: chunked\r\nConnection: close\r\n") + "$ext\r\nhello\r\n0\r\n\r\n",
                    )
                assertAccepted(response, "received:hello")
            }
        }

    @Test
    fun invalidChunkExtensions() =
        runTest {
            createAndStartServer { specRouting() }
            val extensions =
                listOf(
                    "5;=value",
                    "5;a=",
                    "5;a=\"unterminated",
                    "5;a=\"x\"y",
                    "5;a=\"x\"\"y\"",
                    "5;a=\"bad\u0001char\"",
                    "5;a=\"del\u007Fchar\"",
                    "5;a=\"esc\\\u0001\"",
                    "5;a=b c",
                    "5;a=b\"",
                    "5;a b",
                    "5;a=\"x\" ",
                    "5;a=\u00e9",
                )
            for (ext in extensions) {
                val response =
                    exchange(
                        head("Transfer-Encoding: chunked\r\nConnection: close\r\n") + "$ext\r\nhello\r\n0\r\n\r\n",
                    )
                assertRejectedWith400(response)
            }
        }

    @Test
    fun chunkSizeVariants() =
        runTest {
            createAndStartServer { specRouting() }
            for ((size, body) in listOf(
                "a" to "0123456789",
                "A" to "0123456789",
                "00005" to "hello",
                "0F" to "0123456789abcde",
            )) {
                val response =
                    exchange(
                        head("Transfer-Encoding: chunked\r\nConnection: close\r\n") + "$size\r\n$body\r\n0\r\n\r\n",
                    )
                assertAccepted(response, "received:$body")
            }
            val zeros = "0".repeat(10) + "5"
            assertAccepted(
                exchange(head("Transfer-Encoding: chunked\r\nConnection: close\r\n") + "$zeros\r\nhello\r\n0\r\n\r\n"),
                "received:hello",
            )
        }

    @Test
    fun chunkSizeWithManyLeadingZerosAccepted() =
        runTest {
            createAndStartServer { specRouting() }
            val response =
                exchange(
                    head("Transfer-Encoding: chunked\r\nConnection: close\r\n") + "0".repeat(16) + "5\r\nhello\r\n0\r\n\r\n",
                )
            // RFC 9112 section 7.1: chunk-size is 1*HEXDIG, leading zeros included (the line may take 128 bytes)
            assertAccepted(response, "received:hello")
        }

    @Test
    fun emptyChunkSizeRejected() =
        runTest {
            createAndStartServer { specRouting() }
            assertRejectedWith400(
                exchange(head("Transfer-Encoding: chunked\r\nConnection: close\r\n") + "\r\nhello\r\n0\r\n\r\n"),
            )
            assertRejectedWith400(
                exchange(head("Transfer-Encoding: chunked\r\nConnection: close\r\n") + ";a=b\r\nhello\r\n0\r\n\r\n"),
            )
        }

    @Test
    fun chunkSizeBareLFRejected() =
        runTest {
            createAndStartServer { specRouting() }
            assertRejectedWith400(
                exchange(head("Transfer-Encoding: chunked\r\nConnection: close\r\n") + "5\nhello\r\n0\r\n\r\n"),
            )
        }

    @Test
    fun chunkDataTerminatorBareLFRejected() =
        runTest {
            createAndStartServer { specRouting() }
            assertRejectedWith400(
                exchange(head("Transfer-Encoding: chunked\r\nConnection: close\r\n") + "5\r\nhello\n0\r\n\r\n"),
            )
            assertRejectedWith400(
                exchange(head("Transfer-Encoding: chunked\r\nConnection: close\r\n") + "5\r\nhello\r0\r\n\r\n"),
            )
        }

    @Test
    fun transferEncodingCodingVariants() =
        runTest {
            createAndStartServer { specRouting() }
            // "chunked,": a recipient MUST parse and ignore empty list elements (RFC 9110 section 5.6.1.2)
            val accepted = listOf("chunked", "CHUNKED", "Chunked", "  chunked  ", "chunked,")
            for (value in accepted) {
                val response =
                    exchange(
                        head("Transfer-Encoding: $value\r\nConnection: close\r\n") + "5\r\nhello\r\n0\r\n\r\n",
                    )
                assertTrue(response.startsWith("HTTP/1.1 200"), "'$value' -> $response")
            }
        }

    @Test
    fun transferEncodingChunkedNotLastRejected() =
        runTest {
            createAndStartServer { specRouting() }
            for (value in listOf("chunked, identity", "chunked, gzip", "chunked, chunked", "gzip")) {
                val response =
                    exchange(
                        head("Transfer-Encoding: $value\r\nConnection: close\r\n") + "5\r\nhello\r\n0\r\n\r\n",
                    )
                assertTrue(
                    response.isEmpty() || response.startsWith("HTTP/1.1 400") || response.startsWith("HTTP/1.1 501"),
                    "$value -> $response",
                )
            }
        }

    @Test
    fun transferEncodingHeaderNameCaseInsensitive() =
        runTest {
            createAndStartServer { specRouting() }
            val response =
                exchange(
                    head("tRaNsFeR-eNcOdInG: chunked\r\nConnection: close\r\n") + "5\r\nhello\r\n0\r\n\r\n",
                )
            assertAccepted(response, "received:hello")
            assertRejectedWith400(
                exchange(head("TRANSFER-ENCODING: xchunked\r\nContent-Length: 5\r\nConnection: close\r\n") + "hello")
                    .let { if (it.startsWith("HTTP/1.1 501")) "" else it },
            )
        }

    @Test
    fun similarHeaderNamesAreIgnored() =
        runTest {
            createAndStartServer { specRouting() }
            val response =
                exchange(
                    head(
                        "Transfer-Encoding-X: bogus\r\nContent-Length-X: abc\r\nUpgrade-Insecure-Requests: 1\r\n" +
                            "Transfer: x\r\nContent: y\r\nContent-Length: 5\r\nConnection: close\r\n",
                    ) + "hello",
                )
            assertAccepted(response, "received:hello")
        }

    @Test
    fun contentLengthVariants() =
        runTest {
            createAndStartServer { specRouting() }
            for (value in listOf("5", " 5", "5 ", "  5\t", "005")) {
                val response = exchange(head("Content-Length:$value\r\nConnection: close\r\n") + "hello")
                assertAccepted(response, "received:hello")
            }
            val zero = exchange(head("Content-Length: 0\r\nConnection: close\r\n"))
            assertAccepted(zero, "received:")
        }

    @Test
    fun invalidContentLengthRejected() =
        runTest {
            createAndStartServer { specRouting() }
            val values = listOf("", " ", "abc", "5a", "-5", "+5", "5 5", "1.5", "0x5")
            for (value in values) {
                val response = exchange(head("Content-Length: $value\r\nConnection: close\r\n") + "hello")
                assertTrue(
                    response.isEmpty() || response.startsWith("HTTP/1.1 400"),
                    "Content-Length '$value' -> $response",
                )
            }
            // a valid number above every limit: RFC 9110 section 15.5.14
            val tooLarge = exchange(head("Content-Length: 99999999999999999999999\r\nConnection: close\r\n") + "hello")
            assertTrue(tooLarge.startsWith("HTTP/1.1 413"), tooLarge)
        }

    @Test
    fun bareCRInHeadRejected() =
        runTest {
            createAndStartServer { specRouting() }
            assertRejectedWith400(
                exchange("GET / HTTP/1.1\r\nHost: localhost\r\nX-A: a\rb\r\nConnection: close\r\n\r\n"),
            )
            assertRejectedWith400(
                exchange("GET /\rfoo HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
            )
        }

    @Test
    fun obsFoldAfterDifferentHeadersRejected() =
        runTest {
            createAndStartServer { specRouting() }
            assertRejectedWith400(
                exchange(head("X-Folded: a\r\n\tb\r\nConnection: close\r\n", "GET")),
            )
            assertRejectedWith400(
                exchange(head("Content-Length: 5\r\n 5\r\nConnection: close\r\n") + "hello"),
            )
        }

    @Test
    fun headerValueWithoutLeadingWhitespace() =
        runTest {
            createAndStartServer { specRouting() }
            val response =
                exchange(
                    "GET / HTTP/1.1\r\nHost:localhost\r\nX-Empty:\r\nX-Colon: a:b\r\nConnection: close\r\n\r\n",
                )
            assertAccepted(response, "ok")
        }

    @Test
    fun veryLongHeaderLineRejected() =
        runTest {
            createAndStartServer { specRouting() }
            val response =
                exchange(
                    "GET / HTTP/1.1\r\nHost: localhost\r\nX-Long: " + "a".repeat(70 * 1024) + "\r\nConnection: close\r\n\r\n",
                )
            assertTrue(response.isEmpty() || !response.startsWith("HTTP/1.1 200"), response)
        }

    @Test
    fun lowerCaseMethodAndRequestLineVariants() =
        runTest {
            createAndStartServer { specRouting() }
            assertAccepted(exchange(head("Connection: close\r\n", "GET")), "ok")
            assertAccepted(exchange(head("Connection: close\r\n", "GET", "/?q=a:b;c")), "ok")
        }

    @Test
    fun methodsSimilarToConnectAreValidated() =
        runTest {
            createAndStartServer { specRouting() }
            for (method in listOf("CONNEC", "CONNECTX", "GET")) {
                val response =
                    exchange(
                        "$method / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: xchunked\r\nConnection: close\r\n\r\n",
                    )
                assertTrue(!response.startsWith("HTTP/1.1 200"), "$method -> $response")
            }
        }

    @Test
    fun rejectedConnectionIgnoresFurtherBytes() =
        runTest {
            createAndStartServer { specRouting() }
            val response =
                exchange(
                    head("Transfer-Encoding: xchunked\r\nContent-Length: 5\r\n") + "hello",
                    "more bytes after rejection",
                    head("Connection: close\r\n", "GET"),
                )
            assertRejectedWith400(response)
            assertEquals(0, response.count("HTTP/1.1 200"), response)
        }

    @Test
    fun rejectedRequestDoesNotReachHandler() =
        runTest {
            var handled = false
            createAndStartServer {
                post("/") {
                    val body = call.receiveText()
                    handled = true
                    call.respondText("received:$body")
                }
            }
            assertRejectedWith400(
                exchange(head("Transfer-Encoding: chunked\r\nConnection: close\r\n") + "+5\r\nhello\r\n0\r\n\r\n"),
            )
            assertEquals(false, handled)
        }

    @Test
    fun smuggledRequestAfterChunkedBodyIsNotExecuted() =
        runTest {
            createAndStartServer { specRouting() }
            val smuggled = head("Connection: close\r\n", "GET", "/smuggled")
            val response =
                exchange(
                    head("Transfer-Encoding: chunked\r\nConnection: close\r\n") + "0x0\r\n\r\n" + smuggled,
                )
            assertEquals(0, response.count("HTTP/1.1 200"), response)
        }

    @Test
    fun zeroLengthBodyPipeline() =
        runTest {
            createAndStartServer { specRouting() }
            val request = head("Content-Length: 0\r\n")
            val response = exchange(request + request + head("Connection: close\r\n", "GET"))
            assertEquals(3, response.count("HTTP/1.1 200"), response)
        }

    @Test
    fun emptyLinesBeforeRequest() =
        runTest {
            createAndStartServer { specRouting() }
            // RFC 9112 section 2.2: a server SHOULD ignore at least one empty line before the request line
            assertAccepted(exchange("\r\n" + head("Connection: close\r\n", "GET")), "ok")
        }
}
