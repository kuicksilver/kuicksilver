// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network.http1

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readBuffer
import io.kuicksilver.io.ConnectionEndedException
import kotlinx.coroutines.test.runTest
import kotlinx.io.IOException
import kotlinx.io.readByteArray
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * The chunk-size line grammar of RFC 9112 section 7.1, strictly: `1*HEXDIG [ chunk-ext ] CRLF`. One decoder for both
 * engines: the client reads response bodies with it, the server request bodies.
 */
class ChunkedBodyTest {
    private suspend fun decode(
        wire: String,
        allowBareLf: Boolean = false,
        acceptObsFold: Boolean = false,
    ): String {
        val out = ByteChannel()
        decodeChunkedBody(ByteReadChannel(wire.encodeToByteArray()), out, allowBareLf = allowBareLf, acceptObsFold = acceptObsFold)
        return out.readBuffer().readByteArray().decodeToString()
    }

    private fun accepted(
        wire: String,
        body: String,
        allowBareLf: Boolean = false,
        acceptObsFold: Boolean = false,
    ) = runTest { assertEquals(body, decode(wire, allowBareLf, acceptObsFold), wire.visible()) }

    /**
     * [wire] is refused for its grammar. A body that only ended early (a [PeerTruncation]) is another failure: a size the
     * decoder took, though it should not have, also ends in one.
     */
    private fun rejected(
        wire: String,
        allowBareLf: Boolean = false,
        acceptObsFold: Boolean = false,
    ) = runTest { assertFailsWith<MalformedChunkedBodyException>(wire.visible()) { decode(wire, allowBareLf, acceptObsFold) } }

    private fun String.visible() = replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")

    @Test fun plainChunks() {
        accepted("5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n", "hello world")
        accepted("A\r\n0123456789\r\n0\r\n\r\n", "0123456789")
        accepted("00005\r\nhello\r\n000\r\n\r\n", "hello")
    }

    /** chunk-ext = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] ), chunk-ext-val = token / quoted-string. */
    @Test fun chunkExtensionsAreSkipped() {
        accepted("5;a\r\nhello\r\n0\r\n\r\n", "hello")
        accepted("5;a=b;c=\"d;e\\\"f\\\\\"\r\nhello\r\n0;last\r\n\r\n", "hello")
        accepted("5 ; a = b\t;\tc\r\nhello\r\n0\r\n\r\n", "hello")
        accepted("5;a=\"\"\r\nhello\r\n0\r\n\r\n", "hello")
    }

    /**
     * Whitespace right before the CRLF that ends the line is not in the grammar (RFC 9112 section 7.1: BWS only before a
     * `;` and around the `=` of an extension) and fails the body; before, it was tolerated, so the parser accepted lines
     * a stricter recipient in front of it rejects or reads differently (request smuggling hardening).
     */
    @Test fun negative_whitespaceBeforeTheLineEndIsRejected() {
        rejected("5 \r\nhello\r\n0\r\n\r\n")
        rejected("5\t \r\nhello\r\n0\r\n\r\n")
        rejected("5\r\nhello\r\n0 \r\n\r\n")
        rejected("5;a=b \r\nhello\r\n0\r\n\r\n")
        rejected("5;a \r\nhello\r\n0\r\n\r\n")
        rejected("5;a=\"x\"\t\r\nhello\r\n0\r\n\r\n")
        rejected("5 \rhello\r\n0\r\n\r\n")
        rejected("5 \nhello\r\n0\r\n\r\n")
        accepted("5 ;a\r\nhello\r\n0\t; a\t=\t\"x\"\r\n\r\n", "hello")
    }

    /**
     * The failure names what is wrong, so the operator of a peer that writes `5 \r\n` (some servlet containers and
     * hand-written servers do; Go's net/http and nginx tolerate it on reading) can tell it from a broken body.
     */
    @Test fun whitespaceBeforeTheLineEndFailsWithAClearMessage() =
        runTest {
            for (wire in listOf("5 \r\nhello\r\n0\r\n\r\n", "5;a\t\r\nhello\r\n0\r\n\r\n", "5;a=b \r\nhello\r\n0\r\n\r\n")) {
                val e = assertFailsWith<IOException>(wire.visible()) { decode(wire) }
                assertEquals(
                    "Whitespace before the end of a chunk size line (RFC 9112 section 7.1 allows it only before the \";\" " +
                        "and around the \"=\" of a chunk extension)",
                    e.message,
                    wire.visible(),
                )
            }
        }

    /**
     * RFC 9112 section 2.2: a bare CR MUST be treated as invalid. Before, the parser skipped a CR anywhere in the line, so
     * `1\r0` was read as 0x10 where a recipient that ends the line at the CR reads 1, and `\r\r\n` was a last chunk.
     */
    @Test fun negative_bareCrInChunkSizeLineIsRejected() {
        rejected("1\r0\r\n0123456789abcdef\r\n0\r\n\r\n")
        rejected("\r\r\n0123456789abcdef\r\n0\r\n\r\n")
        rejected("5\r\rhello\r\n0\r\n\r\n")
        rejected("5;a\rb\r\nhello\r\n0\r\n\r\n")
        rejected("5;a=\"\r\"\r\nhello\r\n0\r\n\r\n")
        rejected("5\r\nhello\r\n0\r\r\n\r\n")
    }

    /**
     * A bare LF does not end a chunk-size line. RFC 9112 section 2.2 lets a recipient accept a bare LF in the start line
     * and field lines only; on a chunk line a lenient recipient behind a strict one (or the reverse) frames the body
     * differently, the "funky chunks" request smuggling class, so the line is rejected, as Ktor 3.6.0 already did.
     */
    @Test fun negative_bareLfInChunkSizeLineIsRejected() {
        rejected("5\nhello\r\n0\r\n\r\n")
        rejected("5;a\nhello\r\n0\r\n\r\n")
        rejected("5;a=\"\n\"\r\nhello\r\n0\r\n\r\n")
        rejected("5\r\nhello\r\n0\n\r\n")
    }

    /** chunk-size = 1*HEXDIG: no empty size, no sign, no prefix, no whitespace before the digits or inside an extension. */
    @Test fun negative_malformedChunkSizeIsRejected() {
        for (line in listOf(
            "",
            ";a",
            " 5",
            "+5",
            "-5",
            "0x5",
            "5 x",
            "5;a= ",
            "5; ",
            "g",
            "5;",
            "5;a=",
            "5;=b",
            "5;a b",
            "5;a=b c",
            "5;a=\"b\"c",
            "5;a@=b",
        )) {
            rejected("$line\r\nhello\r\n0\r\n\r\n")
            // where a size read as 0 is a whole, empty body, and nothing after the line fails in its place
            rejected("$line\r\n\r\n")
        }
    }

    /** A quote outside a chunk extension is invalid. Before, it switched on a quoted mode that swallowed CR and LF. */
    @Test fun negative_quoteOutsideAnExtensionIsRejected() {
        rejected("5\"\r\n\"\r\nhello\r\n0\r\n\r\n")
        rejected("\"5\"\r\nhello\r\n0\r\n\r\n")
        rejected("5;a=b\"\r\nhello\r\n0\r\n\r\n")
    }

    /**
     * A size that does not fit a signed 64-bit length is rejected rather than wrapped. Before, 16 hex digits starting with
     * 8 or above became a negative size. RFC 9112 section 7.1: "recipients MUST anticipate potentially large hexadecimal
     * numerals and prevent parsing errors due to integer conversion overflows". Each body below is a whole one to a decoder
     * that wraps: a negative size copies nothing, and the bits past the 64th are lost. The line is limited to 128 bytes, so
     * neither leading zeros nor extensions run on.
     */
    @Test fun negative_overlongChunkSizeIsRejected() {
        for (negative in listOf("8000000000000000", "FFFFFFFFFFFFFFFF")) {
            rejected("$negative\r\nhello\r\n0\r\n\r\n")
            rejected("$negative\r\n\r\n0\r\n\r\n")
        }
        rejected("10000000000000000\r\nhello\r\n0\r\n\r\n")
        rejected("10000000000000000\r\n\r\n") // wraps to 0
        rejected("10000000000000005\r\nhello\r\n0\r\n\r\n") // wraps to 5
        rejected("0".repeat(200) + "5\r\nhello\r\n0\r\n\r\n")
        rejected("5;" + "a".repeat(200) + "\r\nhello\r\n0\r\n\r\n")
        // The largest size that fits is a valid line; the body then ends inside that chunk.
        runTest { assertFailsWith<PeerTruncation> { decode("7FFFFFFFFFFFFFFF\r\nhello\r\n0\r\n\r\n") } }
    }

    /**
     * The trailer section is `*( field-line CRLF )` (RFC 9112 section 7.1.2) with the head's field-line grammar (RFC 9110
     * section 5.1: `field-name = token` right before the colon; section 5.5: no control character but HTAB in a value):
     * valid lines are read and discarded.
     */
    @Test fun validTrailerFieldLinesAreDiscarded() {
        accepted("5\r\nhello\r\n0\r\nX-Checksum: 1\r\nServer-Timing: x;dur=1\r\nX-B:\t two \r\nX-E:\r\n\r\n", "hello")
        accepted("5\r\nhello\r\n0\r\n!#$%&'*+-.^_`|~9aZ: \u00e9\u0080\r\n\r\n", "hello")
    }

    /**
     * A trailer line outside that grammar fails the body (RFC 9112 section 2.2: a server SHOULD answer octets that do not
     * match the grammar with 400; a client fails the response), as Go's net/http and curl hold. Before, every line but
     * one with a bare CR was skipped unread, so a NUL, a line without a colon or a non-token name passed.
     */
    @Test fun negative_malformedTrailerLinesAreRejected() {
        for (line in listOf(
            "X-A: a\u0000b",
            "X-A: a\u0001b",
            "X-A: a\u007fb",
            "X-A: a\u000bb",
            "X-A",
            "X-A : 1",
            "X-A\t: 1",
            ": 1",
            "X/A: 1",
            "X\"A: 1",
            "\u00e9: 1",
            "X\u0001A: 1",
            " X-A: 1",
            "\tX-A: 1",
        )) {
            rejected("5\r\nhello\r\n0\r\n$line\r\n\r\n")
            rejected("5\r\nhello\r\n0\r\nX-Ok: 1\r\n$line\r\n\r\n")
        }
    }

    /**
     * An obs-fold (a trailer line that starts with SP or HTAB) is refused unless [acceptObsFold] (the client: a user agent
     * MUST replace an obs-fold in a response with SP, RFC 9112 section 5.2, and the trailers are discarded anyway); the
     * server rejects it, as in its head. A fold with nothing before it continues no field and fails either way.
     */
    @Test fun negative_obsFoldInTrailersOnlyWhereAccepted() {
        val folded = "5\r\nhello\r\n0\r\nX-A: a\r\n b\r\n\t c\r\n\r\n"
        rejected(folded)
        accepted(folded, "hello", acceptObsFold = true)
        rejected("5\r\nhello\r\n0\r\n b\r\n\r\n", acceptObsFold = true)
        rejected("5\r\nhello\r\n0\r\nX-A: a\r\n b\u0000\r\n\r\n", acceptObsFold = true)
    }

    /**
     * A bare LF ends a trailer line only where [allowBareLf] (RFC 9112 section 2.2 MAY): the client always, the server
     * with `allowBareLf` (the client engine's `h1AllowBareLf`, the server engine's `http1 { allowBareLf }`). A bare CR is invalid either way.
     */
    @Test fun negative_bareLfInTrailersOnlyWhereAllowed() {
        for (wire in listOf("5\r\nhello\r\n0\r\nX-A: 1\n\r\n", "5\r\nhello\r\n0\r\nX-A: 1\r\n\n", "5\r\nhello\r\n0\r\n\n")) {
            rejected(wire)
            accepted(wire, "hello", allowBareLf = true)
        }
        rejected("5\r\nhello\r\n0\r\nX-A: 1\rX\r\n\r\n", allowBareLf = true)
    }

    /** The trailer section is still bounded: [MAX_TRAILER_SECTION] bytes, valid lines or not. */
    @Test fun negative_trailerSectionOverTheLimitIsRejected() {
        val line = "X-Pad: " + "p".repeat(1_000) + "\r\n"
        rejected("5\r\nhello\r\n0\r\n" + line.repeat(MAX_TRAILER_SECTION / line.length + 1) + "\r\n")
        accepted("5\r\nhello\r\n0\r\n" + line.repeat(MAX_TRAILER_SECTION / line.length - 1) + "\r\n", "hello")
    }

    /**
     * RFC 9112 section 8: a chunked message whose last chunk never came is incomplete. On either engine the peer's clean end
     * is a [PeerTruncation] (an EOFException, so what catches one still does) whose cause is a
     * [ConnectionEndedException.PeerClosed], and the body's reader sees the same failure, never a complete body. Before, the
     * server's copy threw a bare EOFException, so a server could not tell the client's end from its own close.
     */
    @Test fun negative_truncatedBodyIsThePeersEnd() =
        runTest {
            // the cuts after a chunk's data and inside the trailer section too: the CRLF after the data and the trailer lines
            // are read by nextByte, whose end is the peer's (Ktor's readByte had thrown an EOFException without a cause)
            val cuts =
                listOf(
                    "5\r\nhel",
                    "5\r\nhello",
                    "5\r\nhello\r",
                    "5\r\nhello\r\n",
                    "5\r\nhello\r\n0\r\n",
                    "5\r\nhello\r\n0\r\nA: 1\r\n",
                    "",
                )
            for (wire in cuts) {
                val out = ByteChannel()
                val e =
                    assertFailsWith<PeerTruncation>(wire.visible()) { decodeChunkedBody(ByteReadChannel(wire.encodeToByteArray()), out) }
                assertIs<ConnectionEndedException.PeerClosed>(e.cause, wire.visible())
                assertTrue(out.isClosedForWrite, wire.visible())
                val seen = generateSequence(out.closedCause) { it.cause }.toList()
                assertTrue(seen.any { it is PeerTruncation }, "the reader sees the truncation: ${wire.visible()}: $seen")
            }
        }

    /** A grammar error stays the peer's malformed message, never a truncation (a server answers 400, not "client gone"). */
    @Test fun negative_malformedBodyIsNoTruncation() =
        runTest {
            val e = assertFailsWith<IOException> { decode("5\r\nhelloXX0\r\n\r\n") }
            assertIs<MalformedChunkedBodyException>(e)
        }

    /** [decodeChunkedBody]'s onComplete runs once, after the last chunk and the trailers, and not for a truncated body. */
    @Test fun onCompleteRunsOnceForACompleteBodyOnly() =
        runTest {
            var complete = 0
            decodeChunkedBody(
                ByteReadChannel("5\r\nhello\r\n0\r\na: b\r\n\r\n".encodeToByteArray()),
                ByteChannel(),
                onComplete = { complete++ },
            )
            assertEquals(1, complete)
            assertFailsWith<PeerTruncation> {
                decodeChunkedBody(ByteReadChannel("5\r\nhello\r\n".encodeToByteArray()), ByteChannel(), onComplete = { complete++ })
            }
            assertEquals(1, complete)
        }
}
