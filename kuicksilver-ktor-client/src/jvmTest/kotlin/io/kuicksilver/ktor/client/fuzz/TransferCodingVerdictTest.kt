// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.ktor.client.fuzz

import kotlin.test.Test
import kotlin.test.assertEquals

/** The fuzz oracle for Transfer-Encoding (RFC 9112 sections 6.1 and 7.3, RFC 9110 sections 5.6.1-5.6.4). */
class TransferCodingVerdictTest {
    private fun v(vararg lines: String) = transferCodingVerdict(lines.toList())

    @Test fun theListGrammarDecides() {
        assertEquals(TransferCodingVerdict.CHUNKED_FINAL, v("gzip, chunked"))
        assertEquals(TransferCodingVerdict.CHUNKED_FINAL, v("gzip;q=\"a\\\"b\"", " , CHUNKED"))
        assertEquals(TransferCodingVerdict.OTHER, v("chunked, gzip"))
        assertEquals(TransferCodingVerdict.OTHER, v(""))
        assertEquals(TransferCodingVerdict.INVALID, v("chunked;x=1"))
        assertEquals(TransferCodingVerdict.INVALID, v("chunked", "chunked"))
        assertEquals(TransferCodingVerdict.INVALID, v("gzip;x=\"open"))
        assertEquals(TransferCodingVerdict.INVALID, v("gzip;=1"))
        assertEquals(TransferCodingVerdict.INVALID, v("gzip x"))
        assertEquals(TransferCodingVerdict.INVALID, v("\"chunked\""))
    }

    /**
     * A long quoted-string and many parameters are read without recursion: the regex the oracle used recursed once per
     * character of a quoted-string and overflowed the fuzz target's stack (a false finding of http1 client fuzzing).
     */
    @Test fun negative_aLongQuotedStringAndManyParametersDoNotOverflow() {
        val long = "\"" + "a\\\"".repeat(200_000) + "\""
        assertEquals(TransferCodingVerdict.CHUNKED_FINAL, v("gzip;p=$long, chunked"))
        assertEquals(TransferCodingVerdict.OTHER, v("gzip" + ";p=1".repeat(100_000)))
    }
}
