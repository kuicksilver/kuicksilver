// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.h1

import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.url
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.Url
import io.ktor.http.cio.ParserException
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ClosedReadChannelException
import io.ktor.utils.io.readBuffer
import io.ktor.utils.io.readLineStrict
import io.ktor.utils.io.writeFully
import io.ktor.utils.io.writeStringUtf8
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.io.readString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * What the HTTP/1.1 client reads as a response head, and the limits on what a server can make it hold for one: its bytes,
 * its field lines, and the interim 1xx heads before it.
 */
class H1ResponseHeadTest {
    private val get = HttpRequestBuilder().apply { url("http://127.0.0.1:8080/") }.build()

    /** Reads the request head, then writes [response] (as long as the client reads it). */
    private fun TestScope.server(
        wire: Wire,
        response: suspend (suspend (String) -> Unit) -> Unit,
    ) = backgroundScope.launch {
        while (wire.toServer.readLineStrict()?.isNotEmpty() == true) continue
        runCatching {
            response { text ->
                wire.fromServer.writeStringUtf8(text)
                wire.fromServer.flush()
            }
        }
    }

    /**
     * A response head of 4 MiB in 4 KiB fields fails the request with a ParserException naming the limit, and the
     * connection is closed. Before, all of it was buffered (twice its size as a CharArrayBuilder) and the call
     * succeeded.
     */
    @Test fun negative_hugeResponseHeadFails() =
        runTest(timeout = 20.seconds) {
            val wire = Wire()
            server(wire) { send ->
                send("HTTP/1.1 200 OK\r\n")
                repeat(1024) { send("X-Pad: " + "p".repeat(4000) + "\r\n") }
                send("Content-Length: 0\r\n\r\n")
            }
            val e = assertFailsWith<ParserException> { exchange(wire, get) }
            assertTrue(e.message!!.contains("65536"), e.message)
            assertTrue(wire.toServer.isClosedForWrite, "the connection was not closed")
        }

    /** A head just under the limit is read. */
    @Test fun headUnderTheLimitIsRead() =
        runTest(timeout = 20.seconds) {
            val wire = Wire()
            server(wire) { send ->
                send("HTTP/1.1 200 OK\r\n")
                repeat(14) { send("X-Pad: " + "p".repeat(4000) + "\r\n") }
                send("Content-Length: 0\r\nConnection: close\r\n\r\n")
            }
            assertEquals(200, exchange(wire, get).statusCode.value)
        }

    /**
     * A field line may be as long as the head's limit allows, as over HTTP/2 and HTTP/3 (a long Content-Security-Policy, a
     * long Link): in the final response, in an interim one, joined from an obs-fold, and in a proxy's answer to CONNECT.
     */
    @Test fun negative_aLongFieldLineIsRead() =
        runTest(timeout = 20.seconds) {
            for (length in listOf(8_192, 9_000, 60_000)) {
                val value = "p".repeat(length)
                val wire = Wire()
                server(wire) { send ->
                    send("HTTP/1.1 103 Early Hints\r\nLink: $value\r\n\r\n")
                    send("HTTP/1.1 200 OK\r\nContent-Security-Policy: $value\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                }
                assertEquals(value, exchange(wire, get).headers["Content-Security-Policy"], "$length")
                val folded = Wire()
                val half = "p".repeat(length / 2)
                server(folded) { send ->
                    send("HTTP/1.1 200 OK\r\nX-A: $half\r\n $half\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                }
                assertEquals("$half $half", exchange(folded, get).headers["X-A"], "$length, folded")
                val tunnel = ByteChannel()
                tunnel.writeStringUtf8("HTTP/1.1 200 ${"r".repeat(100)}\r\nX-A: $value\r\n\r\n")
                tunnel.flush()
                startTunnel(Url("https://origin.test/"), null, null, ByteChannel(), tunnel)
            }
        }

    /**
     * The fields of a response keep their order under one name, whatever the case of each line's name (RFC 9110 section
     * 5.3: "The order in which field lines with the same name are received is therefore significant").
     */
    @Test fun negative_fieldLinesOfOneNameKeepTheirOrder() =
        runTest(timeout = 20.seconds) {
            val wire = Wire()
            server(wire) { send ->
                send("HTTP/1.1 200 OK\r\n")
                for (i in 0 until 200) send("${if (i % 3 == 0) "x-a" else "X-A"}: $i\r\n${if (i % 7 == 0) "X-$i: b\r\n" else ""}")
                send("Content-Length: 0\r\nConnection: close\r\n\r\n")
            }
            val headers = exchange(wire, get).headers
            assertEquals((0 until 200).map { "$it" }, headers.getAll("X-A"))
            assertEquals("b", headers["x-7"])
        }

    /**
     * The field lines of a head are bounded in number as well as in bytes ([MAX_RESPONSE_FIELD_LINES]), the lines an
     * obs-fold adds included: in the final response, an interim one and a proxy's answer to CONNECT alike. A head at the
     * bound is read.
     */
    @Test fun negative_theFieldLinesOfAHeadAreBounded() =
        runTest(timeout = 20.seconds) {
            for (line in listOf("a:\n", "X-A: b\r\n", " x\n")) {
                for (status in listOf("200 OK", "103 Early Hints")) {
                    val wire = Wire()
                    server(wire) { send -> send("HTTP/1.1 $status\nX-B: c\n" + line.repeat(MAX_LINES) + "\n") }
                    val e = assertFailsWith<ParserException>("$status, $line") { exchange(wire, get) }
                    assertTrue(e.message!!.contains("$MAX_LINES field lines"), e.message)
                    assertTrue(wire.toServer.isClosedForWrite, "the connection was not closed")
                }
                val tunnel = ByteChannel()
                tunnel.writeStringUtf8("HTTP/1.1 200 OK\nX-B: c\n" + line.repeat(MAX_LINES) + "\n")
                tunnel.flush()
                assertFailsWith<ParserException>(line) { startTunnel(Url("https://origin.test/"), null, null, ByteChannel(), tunnel) }
            }
            val wire = Wire()
            server(wire) { send ->
                send("HTTP/1.1 200 OK\nContent-Length: 0\nConnection: close\n" + "a:\n".repeat(MAX_LINES - 3) + " x\n\n")
            }
            val values = exchange(wire, get).headers.getAll("a")!!
            assertEquals(MAX_LINES - 3, values.size)
            assertEquals("x", values.last().trim())
        }

    /**
     * A server that streams interim 103 heads without end fails the request once they add up to more than
     * [MAX_INTERIM_HEAD_BYTES]: a bound by bytes, not by count, so any number of 1xx heads that a final response follows
     * is parsed (RFC 9110 section 15.2 MUST). Before, they were skipped without end, and then a sixth one failed.
     */
    @Test fun negative_endlessInterimResponsesFail() =
        runTest(timeout = 20.seconds) {
            val wire = Wire()
            server(wire) { send ->
                while (true) send("HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n")
            }
            val e = assertFailsWith<ParserException> { exchange(wire, get) }
            assertTrue(e.message!!.contains("interim") && e.message!!.contains("$MAX_INTERIM_HEAD_BYTES"), e.message)
            assertTrue(wire.toServer.isClosedForWrite, "the connection was not closed")
        }

    /**
     * A 100 Continue and many 103 Early Hints before the final response are skipped, however many there are (RFC 9110
     * section 15.2: a client MUST be able to parse one or more 1xx responses); before, a sixth one failed the request.
     */
    @Test fun manyInterimResponsesAreSkipped() =
        runTest(timeout = 20.seconds) {
            val wire = Wire()
            server(wire) { send ->
                send("HTTP/1.1 100 Continue\r\n\r\n")
                repeat(200) { send("HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n") }
                send("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            }
            assertEquals(204, exchange(wire, get).statusCode.value)
        }

    /**
     * A response head cut before its empty line is incomplete (RFC 9112 section 8: the client MUST record it as such): the
     * request fails with a ClosedReadChannelException, which keeps the stale-connection retry of an idempotent request.
     * Before, the fields read so far were dropped and the call succeeded with a 200 without fields and an empty body.
     */
    @Test fun negative_headCutBeforeTheEmptyLineFails() =
        runTest(timeout = 20.seconds) {
            val wire = Wire()
            server(wire) { send ->
                send("HTTP/1.1 200 OK\r\nContent-Length: 100\r\nLocation: /x\r\n")
                wire.fromServer.flushAndClose()
            }
            val e = assertFailsWith<ClosedReadChannelException> { exchange(wire, get) }
            // the server's end, by type, under the EOFException it always was
            assertTrue(
                generateSequence<Throwable>(e) { it.cause }.any { it is io.kuicksilver.io.ConnectionEndedException.PeerClosed },
                "$e",
            )
        }

    /** The proxy's CONNECT response cut before its empty line fails the tunnel the same way (RFC 9112 section 8). */
    @Test fun negative_connectHeadCutBeforeTheEmptyLineFails() =
        runTest(timeout = 20.seconds) {
            val input = ByteChannel()
            input.writeStringUtf8("HTTP/1.1 200 Connection established\r\nX-A: 1\r\n")
            input.flushAndClose()
            assertFailsWith<ClosedReadChannelException> { startTunnel(Url("https://origin.test/"), null, null, ByteChannel(), input) }
        }

    /**
     * NUL in a field value is invalid and dangerous (RFC 9110 section 5.5: reject or replace it); the client rejects it and
     * every other control character but HTAB (0x01-0x08, 0x0A-0x1F, 0x7F), in field lines and the reason phrase alike.
     * Before, `a<NUL>b` reached the application.
     */
    @Test fun negative_nulInFieldValueFails() =
        runTest(timeout = 20.seconds) {
            for (head in listOf("X-A: a\u0000b", "X-A: a\u0001b", "X-A: a\u007fb", "X-A: a\u001bb")) {
                val wire = Wire()
                server(wire) { send -> send("HTTP/1.1 200 OK\r\n$head\r\nContent-Length: 0\r\n\r\n") }
                assertFailsWith<ParserException>(head) { exchange(wire, get) }
            }
            val wire = Wire()
            server(wire) { send -> send("HTTP/1.1 200 O\u0000K\r\nContent-Length: 0\r\n\r\n") }
            assertFailsWith<ParserException> { exchange(wire, get) }
        }

    /**
     * `field-name = token` (RFC 9110 section 5.1), followed by the colon with no whitespace (RFC 9112 section 5.1): a name
     * with obs-text, a delimiter, a control character or whitespace before the colon, an empty name and a line without a
     * colon fail the response, as Go's net/http and llhttp hold. Before, Ktor's parser passed bytes above 0x7F in a name.
     */
    @Test fun negative_fieldNameMustBeAToken() =
        runTest(timeout = 20.seconds) {
            for (line in listOf(
                "X-\u00e9: a",
                "\u00e9: a",
                "X\u00a0A: a",
                "X A: a",
                "X-A : a",
                "X-A\t: a",
                "X\"A: a",
                "(X): a",
                "X/A: a",
                "X@A: a",
                "X{A}: a",
                ": a",
                "X-A",
            )) {
                val wire = Wire()
                server(wire) { send -> send("HTTP/1.1 200 OK\r\n$line\r\nContent-Length: 0\r\n\r\n") }
                assertFailsWith<ParserException>(line) { exchange(wire, get) }
            }
        }

    /** Every tchar (RFC 9110 section 5.6.2) is a field-name character. */
    @Test fun everyTcharIsAFieldNameCharacter() =
        runTest(timeout = 20.seconds) {
            val wire = Wire()
            val name = "!#$%&'*+-.^_`|~09azAZ"
            server(wire) { send -> send("HTTP/1.1 200 OK\r\n$name: v\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") }
            assertEquals("v", exchange(wire, get).headers[name])
        }

    /** HTAB and obs-text (bytes above 0x7F) are field-value characters (RFC 9110 section 5.5) and pass. */
    @Test fun htabAndObsTextInFieldValuePass() =
        runTest(timeout = 20.seconds) {
            val wire = Wire()
            server(wire) { send -> send("HTTP/1.1 200 OK\r\nX-A: a\tb\u00e9\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") }
            val value = exchange(wire, get).headers["X-A"]
            assertEquals("a\tb", value?.substring(0, 3))
        }

    /**
     * A user agent MUST replace each obs-fold in a response with SP (RFC 9112 section 5.2): a field line that starts with
     * SP or HTAB continues the previous one. Before, Ktor's parser failed the response.
     */
    @Test fun obsFoldInResponseIsUnfolded() =
        runTest(timeout = 20.seconds) {
            val wire = Wire()
            server(wire) { send ->
                send("HTTP/1.1 200 OK\r\nX-A: a\r\n b\r\nX-B: one  \r\n\t two\r\n   three\r\n")
                send("Content-Length: 0\r\nConnection: close\r\n\r\n")
            }
            val headers = exchange(wire, get).headers
            assertEquals("a b", headers["X-A"])
            assertEquals("one two three", headers["X-B"])
        }

    /**
     * A line that starts with whitespace right after the status line continues no field: the response is rejected (RFC
     * 9112 section 2.2: reject it, or consume such lines without processing them).
     */
    @Test fun negative_foldRightAfterTheStatusLineFails() =
        runTest(timeout = 20.seconds) {
            val wire = Wire()
            server(wire) { send -> send("HTTP/1.1 200 OK\r\n X-A: a\r\nContent-Length: 0\r\n\r\n") }
            assertFailsWith<ParserException> { exchange(wire, get) }
        }

    /**
     * The status code is exactly three digits (RFC 9112 section 4: `status-code = 3DIGIT`): a shorter or longer code
     * fails the response. Before, `HTTP/1.1 20` or `HTTP/1.1 2000` without a reason phrase were taken as statuses 20 and
     * 2000.
     */
    @Test fun negative_statusCodeNotThreeDigitsFails() =
        runTest(timeout = 20.seconds) {
            for (line in listOf("HTTP/1.1 20", "HTTP/1.1 2000", "HTTP/1.1 20 OK", "HTTP/1.1 2x0 X")) {
                val wire = Wire()
                server(wire) { send -> send("$line\r\nContent-Length: 0\r\n\r\n") }
                assertFailsWith<ParserException>(line) { exchange(wire, get) }
            }
        }

    /**
     * Three digits outside 100..599 are an invalid status code, and "A client that receives a response with an invalid
     * status code SHOULD process the response as if it had a 5xx (Server Error) status code" (RFC 9110 section 15): the
     * response is a 500 whose description keeps the code and reason the server sent, its body is read by its framing,
     * and a 0xx is not taken for an interim response. Before 0.2.1's checks such codes were passed on as they were;
     * then they failed the response.
     */
    @Test fun invalidStatusCodeIsProcessedAs5xx() =
        runTest(timeout = 20.seconds) {
            for ((line, description) in listOf(
                "HTTP/1.1 600 Six" to "600 Six",
                "HTTP/1.1 999 Nine" to "999 Nine",
                "HTTP/1.1 099 X" to "099 X",
                "HTTP/1.1 000" to "000",
                "HTTP/1.1 042 " to "042",
            )) {
                val wire = Wire()
                server(wire) { send -> send("$line\r\nContent-Length: 3\r\n\r\nabc") }
                exchange(wire, get) { response ->
                    assertEquals(500, response.statusCode.value, line)
                    assertEquals(description, response.statusCode.description, line)
                    assertEquals("abc", (response.body as ByteReadChannel).readBuffer().readString(), line)
                }
            }
        }

    /**
     * OWS is only SP and HTAB (RFC 9110 section 5.6.3) and obs-text is field content a recipient SHOULD treat as opaque
     * data (section 5.5), but Ktor's parser skips any Unicode whitespace before a value. A value that starts with
     * U+00A0 (or another Unicode space, sent as obs-text) is kept as sent, as the server does for requests: the
     * application sees it, and a Content-Length or Transfer-Encoding with it is invalid (RFC 9112 section 6.3 items 4 and
     * 5: the framing is unknown, the response is discarded and the connection closed). Before, `Transfer-Encoding:
     * <U+00A0>chunked` framed the body as chunked while a recipient that reads OWS as SP and HTAB only sees no coding it
     * knows, and `Content-Length: <U+00A0>5` framed 5 bytes.
     */
    @Test fun negative_unicodeSpaceBeforeAFramingValueIsInvalid() =
        runTest(timeout = 20.seconds) {
            for (field in listOf("Transfer-Encoding: \u00a0chunked", "Content-Length: \u00a05", "Content-Length: \u20035")) {
                val wire = Wire()
                server(wire) { send -> send("HTTP/1.1 200 OK\r\n$field\r\n\r\n5\r\nhello\r\n0\r\n\r\n") }
                assertFailsWith<ParserException>(field) { exchange(wire, get) }
            }
        }

    /** Any other value that starts with a Unicode space reaches the application as sent. */

    /**
     * obs-text that is not UTF-8 reaches the application byte for byte (RFC 9110 section 5.5: opaque data), each byte as
     * the char of the same code (ISO-8859-1), instead of U+FFFD from Ktor's UTF-8 decode; UTF-8 obs-text stays UTF-8.
     */
    @Test fun obsTextThatIsNotUtf8IsPassedOnByteForByte() =
        runTest(timeout = 20.seconds) {
            val wire = Wire()
            backgroundScope.launch {
                while (wire.toServer.readLineStrict()?.isNotEmpty() == true) continue
                wire.fromServer.writeFully(
                    "HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=\"caf".encodeToByteArray() + byteArrayOf(0xE9.toByte()) +
                        "\"\r\nX-B: \u00e9t\u00e9\r\nContent-Length: 0\r\n\r\n".encodeToByteArray(),
                )
                wire.fromServer.flush()
            }
            val response = exchange(wire, get)
            assertEquals("attachment; filename=\"caf\u00e9\"", response.headers["Content-Disposition"])
            assertEquals("\u00e9t\u00e9", response.headers["X-B"])
        }

    @Test fun unicodeSpaceBeforeAFieldValueIsKept() =
        runTest(timeout = 20.seconds) {
            val wire = Wire()
            server(wire) { send -> send("HTTP/1.1 200 OK\r\nX-A: b\r\nX-A: \u00a0a \r\nX-B: \u3000c\r\nContent-Length: 0\r\n\r\n") }
            val response = exchange(wire, get)
            assertEquals(listOf("b", "\u00a0a"), response.headers.getAll("X-A"))
            assertEquals("\u3000c", response.headers["x-b"])
        }

    /**
     * The head is read a line at a time from what is buffered: a head that arrives one byte per write, and one that
     * arrives with its body in a single write, are read the same, and the body bytes after the head stay for the body.
     */
    @Test fun headIsReadWhateverItsChunks() =
        runTest(timeout = 20.seconds) {
            val wire = "HTTP/1.1 200 OK\r\nX-A: a\r\n b\r\nContent-Length: 5\r\n\r\nhello"
            for (split in listOf(true, false)) {
                val w = Wire()
                server(w) { send -> if (split) wire.forEach { send(it.toString()) } else send(wire) }
                exchange(w, get) { response ->
                    assertEquals("a b", response.headers["X-A"], "split=$split")
                    assertEquals("hello", (response.body as ByteReadChannel).readBuffer().readString(), "split=$split")
                }
            }
        }

    /**
     * "Any Content-Length field value greater than or equal to zero is valid ... a recipient MUST anticipate potentially
     * large decimal numerals and prevent parsing errors due to integer conversion overflows" (RFC 9110 section 8.6):
     * leading zeros count for nothing, so `0000000000000000000005` is 5 and equals `5` in a list. A length of 10^18 or
     * more is valid but more than this client reads: the response fails with a ParserException that says so, not as an
     * invalid length. Before, any value of more than 18 characters was invalid.
     */
    @Test fun longContentLengthValuesAreRead() =
        runTest(timeout = 20.seconds) {
            for (cl in listOf("0000000000000000000005", "05, 5", "5, 000000000000000000000005")) {
                val wire = Wire()
                server(wire) { send -> send("HTTP/1.1 200 OK\r\nContent-Length: $cl\r\n\r\nhello") }
                exchange(wire, get) { response ->
                    assertEquals("hello", (response.body as ByteReadChannel).readBuffer().readString(), cl)
                }
            }
            for (cl in listOf("1000000000000000000", "99999999999999999999")) {
                val wire = Wire()
                server(wire) { send -> send("HTTP/1.1 200 OK\r\nContent-Length: $cl\r\n\r\nhello") }
                val e = assertFailsWith<ParserException>(cl) { exchange(wire, get) }
                assertTrue(e.message!!.contains("larger than this client reads"), "$cl: ${e.message}")
            }
        }

    /** A status line without a reason phrase is accepted, with or without the SP before it (as Go and OkHttp). */
    @Test fun statusLineWithoutReasonPhraseIsAccepted() =
        runTest(timeout = 20.seconds) {
            for (line in listOf("HTTP/1.1 204", "HTTP/1.1 204 ")) {
                val wire = Wire()
                server(wire) { send -> send("$line\r\nConnection: close\r\n\r\n") }
                assertEquals(204, exchange(wire, get).statusCode.value, line)
            }
        }

    /**
     * A higher minor version is processed as HTTP/1.1, the highest this client conforms to (RFC 9110 section 6.2 SHOULD);
     * before, `HTTP/1.2` failed the response. Another major version fails it.
     */
    @Test fun higherMinorVersionIsProcessedAsHttp11() =
        runTest(timeout = 20.seconds) {
            val wire = Wire()
            server(wire) { send -> send("HTTP/1.2 200 OK\r\nContent-Length: 0\r\n\r\n") }
            val response = exchange(wire, get)
            assertEquals(200, response.statusCode.value)
            assertEquals(HttpProtocolVersion.HTTP_1_1, response.version)
            for (line in listOf("HTTP/2.0 200 OK", "HTTP/0.9 200 OK", "http/1.1 200 OK")) {
                val other = Wire()
                server(other) { send -> send("$line\r\nContent-Length: 0\r\n\r\n") }
                assertFailsWith<ParserException>(line) { exchange(other, get) }
            }
        }

    /**
     * Interim responses to the CONNECT are bounded as those to a request ([MAX_INTERIM_HEAD_BYTES] in all): many of them
     * are skipped, a proxy that streams them without end fails the tunnel; a 101 is no answer to a CONNECT and fails it
     * as a refusal.
     */
    @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
    @Test
    fun negative_endlessInterimResponsesToTheConnectFail() =
        runTest(timeout = 20.seconds) {
            val many = ByteChannel()
            repeat(200) { many.writeStringUtf8("HTTP/1.1 103 Early Hints\r\n\r\n") }
            many.writeStringUtf8("HTTP/1.1 200 Connection established\r\n\r\n")
            many.flush()
            startTunnel(Url("https://origin.test/"), null, null, ByteChannel(), many)
            val input = ByteChannel()
            backgroundScope.launch {
                runCatching {
                    while (true) {
                        input.writeStringUtf8("HTTP/1.1 103 Early Hints\r\n\r\n")
                        input.flush()
                    }
                }
            }
            val e = assertFailsWith<ParserException> { startTunnel(Url("https://origin.test/"), null, null, ByteChannel(), input) }
            assertTrue(e.message!!.contains("interim") && e.message!!.contains("$MAX_INTERIM_HEAD_BYTES"), e.message)
            input.cancel(null)
            val upgrade = ByteChannel()
            upgrade.writeStringUtf8("HTTP/1.1 101 Switching Protocols\r\n\r\n")
            upgrade.flush()
            val refused =
                assertFailsWith<io.kuicksilver.ktor.client.ProxyException> {
                    startTunnel(Url("https://origin.test/"), null, null, ByteChannel(), upgrade)
                }
            assertEquals(101, refused.replyCode)
        }

    private companion object {
        /** `MAX_RESPONSE_FIELD_LINES`: 64 KiB of field section at the 32 bytes HTTP/2 and HTTP/3 count per field. */
        const val MAX_LINES = 2_048
    }
}
