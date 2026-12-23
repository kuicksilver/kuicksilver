// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.fuzz

import com.code_intelligence.jazzer.junit.FuzzTest
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.header
import io.ktor.client.request.setBody
import io.ktor.client.request.url
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpProtocolVersion
import io.ktor.http.cio.ParserException
import io.ktor.http.content.TextContent
import io.ktor.util.date.GMTDate
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.availableForRead
import io.ktor.utils.io.readBuffer
import io.kuicksilver.ktor.client.h1.AfterResponse
import io.kuicksilver.ktor.client.h1.HeadLimitedInput
import io.kuicksilver.ktor.client.h1.ResponseFraming
import io.kuicksilver.ktor.client.h1.ResponseHead
import io.kuicksilver.ktor.client.h1.readResponse
import io.kuicksilver.ktor.client.h1.readResponseHead
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.runBlocking
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlinx.io.readByteArray
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.TestInfo
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Fuzz target `h1Response`: input = [mode byte][what an HTTP/1.1 server sends on one connection]. Mode bits 0-1 choose the
 * request the responses answer (GET, HEAD, a POST with `Expect: 100-continue` whose body waits for a 100, GET again);
 * bits 2-7, when not 0, cut the server's bytes into pieces of that many bytes, each handed over on its own when the engine
 * waits for more (a line or a chunk split anywhere; [PiecedInput], which knows exactly how many bytes the engine took),
 * else they come at once.
 *
 * The client engine's own reading of a response runs on them ([readResponse]: the head with the interim 1xx heads before
 * it, their byte bound, the fields as sent, the framing, the refusals of a faulty or too large framing, and
 * the body reader), with a 4 KiB head limit; while it says the connection can be reused ([AfterResponse.Reuse]) the next
 * response is read from the same bytes, as a kept-alive connection does. Only the engine's own failures of a server's
 * bytes may come out (a [ParserException] or an [IOException], with no other exception as a cause: [engineFailure]).
 * Each body is exactly what its framing says, compared with the bytes it took: a Content-Length body is those N bytes, a
 * chunked one what a small reference decoder ([dechunk]) makes of them, a body read until the close is the rest of the
 * input, and the answer to HEAD, a 204 or a 304 takes nothing; the engine never takes more than there is. Then the heads
 * alone, from the whole input: each takes at most the limit from the connection, what it gives is what the engine and the
 * application may rely on ([checkHead]), and the engine's framing agrees with a reading of Transfer-Encoding from
 * the ABNF alone ([checkFraming]).
 */
class H1ResponseFuzzTest {
    @BeforeEach fun nameTheCase(case: TestInfo) = fuzzCase(case)

    @OptIn(InternalAPI::class)
    @FuzzTest(maxDuration = "60s")
    fun h1Response(data: ByteArray) {
        if (data.isEmpty()) return
        val mode = data[0].toInt() and 0xFF
        val wire = data.copyOfRange(1, data.size)
        val kind = mode and 3
        val piece = mode ushr 2
        val request = request(kind)
        runBlocking {
            val source = PiecedInput(wire, piece)
            val input = HeadLimitedInput(source, MAX_HEAD)
            // the bytes the engine has taken from the connection: those handed over, less those still in either buffer
            val taken = { source.taken - (input.readBuffer as Buffer).size.toInt() }
            val callJob = Job()
            try {
                while (true) {
                    val after = CompletableDeferred<AfterResponse>()
                    val response =
                        readResponse(
                            GMTDate(),
                            request,
                            input,
                            ByteChannel(),
                            coroutineContext + callJob,
                            head = input,
                            continueBody = if (kind == 2) ({ }) else null,
                        ) { after.complete(it) }
                    val headEnd = taken()
                    val body = (response.body as ByteReadChannel).readBuffer().readByteArray()
                    val outcome = after.await()
                    val end = taken()
                    assertTrue(end <= wire.size, "the engine took $end of ${wire.size} bytes")
                    val took = wire.copyOfRange(headEnd, end)
                    val status = response.statusCode.value
                    val te = response.headers.getAll(HttpHeaders.TransferEncoding)
                    val cl = response.headers[HttpHeaders.ContentLength]
                    // whether chunked is the final coding: the engine's own reading of the field (empty list elements and
                    // quoted parameters included), the one place that decides it
                    val framing =
                        ResponseFraming.of(
                            response.headers.entries().associate { it.key to it.value },
                            http10 = response.version == HttpProtocolVersion.HTTP_1_0,
                        )
                    when {
                        request.method == HttpMethod.Head || status == 204 || status == 304 -> {
                            assertEquals(0, body.size + took.size, "a body for HEAD, a 204 or a 304 (status $status)")
                        }

                        // chunked when it is the final coding (RFC 9112 section 6.3 item 4); any other final coding is
                        // read until the close, as is every coding in HTTP/1.0
                        te != null && framing.delimited -> {
                            val reference = dechunk(took)
                            assertTrue(reference != null && reference.contentEquals(body), "a chunked body that is not what its chunks say")
                        }

                        cl != null -> {
                            val n = cl.substringBefore(',').trim().toLong()
                            assertTrue(
                                n == body.size.toLong() && took.contentEquals(body),
                                "a body of ${body.size} bytes for Content-Length $cl",
                            )
                        }

                        else -> {
                            assertTrue(end == wire.size && took.contentEquals(body), "a body read until the close that is not the rest")
                        }
                    }
                    if (outcome != AfterResponse.Reuse) break
                }
            } catch (e: ParserException) {
                engineFailure(e)
            } catch (e: IOException) {
                engineFailure(e)
            } finally {
                callJob.cancel()
            }
        }
        runBlocking {
            val input = ByteReadChannel(wire)
            try {
                while (true) {
                    val before = input.availableForRead
                    val head = readResponseHead(input, MAX_HEAD) ?: break
                    val took = before - input.availableForRead
                    assertTrue(took <= MAX_HEAD, "a head that took $took bytes")
                    assertEquals(took, head.size)
                    checkHead(head)
                    checkFraming(head)
                }
            } catch (_: ParserException) {
            } catch (_: IOException) {
            }
        }
    }

    /**
     * [e] came out of the engine for a server's bytes: it and every cause under it must be a parse error or an I/O error.
     * A body reader that fails otherwise (an exception of the engine's own) closes the body's channel with it, and its
     * reader sees an I/O error that carries it as a cause.
     */
    private fun engineFailure(e: Throwable) {
        val odd = generateSequence(e) { it.cause }.firstOrNull { it !is IOException && it !is ParserException }
        if (odd != null) throw AssertionError("an engine failure that is not a parse or I/O error: $odd", e)
    }

    /**
     * The engine's framing of a response head ([ResponseFraming.of] on the fields as sent) against [transferCodingVerdict],
     * which reads Transfer-Encoding from the ABNF alone: invalid, chunked as the final coding, or another final coding
     * (read until the close). A disagreement is where a peer and the engine would split the stream differently.
     */
    private fun checkFraming(head: ResponseHead) {
        val te =
            head.fields
                .filterKeys { it.equals(HttpHeaders.TransferEncoding, ignoreCase = true) }
                .values
                .flatten()
        if (te.isEmpty() || head.version == HttpProtocolVersion.HTTP_1_0) return
        val framing = ResponseFraming.of(head.fields)
        val engine =
            when {
                framing.invalidEncoding -> TransferCodingVerdict.INVALID
                framing.delimited -> TransferCodingVerdict.CHUNKED_FINAL
                else -> TransferCodingVerdict.OTHER
            }
        assertEquals(transferCodingVerdict(te), engine, "Transfer-Encoding $te")
    }

    private fun request(kind: Int): HttpRequestData =
        HttpRequestBuilder()
            .apply {
                url("http://example.com/")
                method =
                    when (kind) {
                        1 -> HttpMethod.Head
                        2 -> HttpMethod.Post
                        else -> HttpMethod.Get
                    }
                if (kind == 2) {
                    header(HttpHeaders.Expect, "100-continue")
                    setBody(TextContent("body", ContentType.Text.Plain))
                }
            }.build()

    /**
     * A chunked body (RFC 9112 section 7.1) decoded from exactly [b]: the chunks' data, or null when [b] is not one whole
     * chunked body (sizes in hex with any extension, CRLF line ends, the last chunk and a trailer section to its empty line,
     * whose lines may end with a bare LF).
     */
    private fun dechunk(b: ByteArray): ByteArray? {
        var p = 0
        val out = java.io.ByteArrayOutputStream()

        fun line(): String? {
            var i = p
            while (i + 1 < b.size && !(b[i] == CR && b[i + 1] == LF)) i++
            if (i + 1 >= b.size) return null
            return String(b, p, i - p, Charsets.ISO_8859_1).also { p = i + 2 }
        }
        while (true) {
            val sizeLine = line() ?: return null
            val size = sizeLine.takeWhile { it in HEX }.toLongOrNull(16) ?: return null
            if (size == 0L) break
            if (size > b.size - p - 2L) return null
            out.write(b, p, size.toInt())
            p += size.toInt()
            if (b[p] != CR || b[p + 1] != LF) return null
            p += 2
        }
        // the trailer section to its empty line; its lines may end with a bare LF (RFC 9112 section 2.2), never a bare CR
        var length = 0
        while (true) {
            if (p >= b.size) return null
            val c = b[p++]
            when {
                c == CR -> if (p >= b.size || b[p] != LF) return null
                c == LF -> if (length == 0) break else length = 0
                else -> length++
            }
        }
        return if (p == b.size) out.toByteArray() else null
    }

    /**
     * What a head given by the parser holds: HTTP/1.0 or HTTP/1.1, a code in 100..599, field names that are tokens, each
     * once whatever its case, values without whitespace around them, and no control character but HTAB anywhere.
     */
    private fun checkHead(head: ResponseHead) {
        assertTrue(head.version == HttpProtocolVersion.HTTP_1_0 || head.version == HttpProtocolVersion.HTTP_1_1, "${head.version}")
        assertTrue(head.status in 100..599, "status ${head.status}")
        assertTrue(head.fields.keys.all { TOKEN.matches(it) }, "names ${head.fields.keys}")
        assertEquals(
            head.fields.size,
            head.fields.keys
                .distinctBy { it.lowercase() }
                .size,
            "names ${head.fields.keys}",
        )
        for (text in head.fields.values.flatten() + head.reason) {
            assertTrue(text.none { (it < ' ' && it != '\t') || it == '\u007F' }, "a control character in \"$text\"")
        }
        for (value in head.fields.values.flatten()) assertEquals(value.trim(' ', '\t'), value, "whitespace around a value")
    }

    private companion object {
        const val MAX_HEAD = 4_096
        const val CR: Byte = 0x0D
        const val LF: Byte = 0x0A
        const val HEX = "0123456789abcdefABCDEF"
        val TOKEN = Regex("[!#$%&'*+.^_`|~0-9A-Za-z-]+")
    }
}
